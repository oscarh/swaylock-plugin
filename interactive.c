#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pwd.h>
#include <security/pam_appl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/pidfd.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "interactive.h"
#include "log.h"
#include "loop.h"
#include "password-buffer.h"
#include "swaylock.h"

// The lock screen and a worker talk over a SOCK_SEQPACKET socket, so every
// message arrives whole and the lock screen never blocks on a partial one.
// Worker to lock screen: a type byte, then the text. Lock screen to worker:
// first a go byte once it holds the worker's pidfd, then one answer per
// prompt.
enum worker_msg {
	MSG_PROMPT_ECHO_OFF = 1,
	MSG_PROMPT_ECHO_ON,
	MSG_INFO,
	MSG_ERROR,
	MSG_RESULT,
};

#define MAX_TEXT 1024
#define MAX_ANSWER 4096
// Characters of a message shown on the lock screen.
#define MAX_SHOWN 120
// User activity does not start a new conversation sooner than this after
// the last one ended, and Space, Escape or Enter do not restart one sooner
// than this after it started, so that neither a failing PAM stack nor a
// held key can make it loop.
#define THROTTLE_MS 2000

// Worker side

static int worker_sock = -1;

static bool send_msg(uint8_t type, const char *text) {
	size_t len = text ? strnlen(text, MAX_TEXT) : 0;
	char buf[1 + MAX_TEXT];
	buf[0] = type;
	if (len > 0) {
		memcpy(&buf[1], text, len);
	}
	ssize_t n;
	do {
		n = send(worker_sock, buf, 1 + len, MSG_NOSIGNAL);
	} while (n < 0 && errno == EINTR);
	return n == (ssize_t)(1 + len);
}

// One whole message; returns its length, or -1 on error, end of file or
// when it does not fit.
static ssize_t recv_msg(char *buf, size_t size) {
	ssize_t n;
	do {
		n = recv(worker_sock, buf, size, MSG_TRUNC);
	} while (n < 0 && errno == EINTR);
	if (n <= 0 || (size_t)n > size) {
		return -1;
	}
	return n;
}

static char *read_answer(void) {
	char *buf = password_buffer_create(MAX_ANSWER + 1);
	if (!buf) {
		return NULL;
	}
	char *answer = NULL;
	ssize_t n = recv_msg(buf, MAX_ANSWER);
	if (n > 0) {
		buf[n] = '\0';
		answer = strdup(buf); // PAM clears and frees this
	}
	password_buffer_destroy(buf, MAX_ANSWER + 1);
	return answer;
}

static int handle_conversation(int num_msg, const struct pam_message **msg,
		struct pam_response **resp, void *data) {
	struct pam_response *reply = calloc(num_msg, sizeof(*reply));
	if (!reply) {
		return PAM_BUF_ERR;
	}
	for (int i = 0; i < num_msg; ++i) {
		switch (msg[i]->msg_style) {
		case PAM_PROMPT_ECHO_OFF:
		case PAM_PROMPT_ECHO_ON:;
			uint8_t type = msg[i]->msg_style == PAM_PROMPT_ECHO_ON ?
				MSG_PROMPT_ECHO_ON : MSG_PROMPT_ECHO_OFF;
			if (!send_msg(type, msg[i]->msg) ||
					!(reply[i].resp = read_answer())) {
				goto fail;
			}
			break;
		case PAM_ERROR_MSG:
			if (!send_msg(MSG_ERROR, msg[i]->msg)) {
				goto fail;
			}
			break;
		case PAM_TEXT_INFO:
			if (!send_msg(MSG_INFO, msg[i]->msg)) {
				goto fail;
			}
			break;
		}
	}
	*resp = reply;
	return PAM_SUCCESS;

fail:
	for (int i = 0; i < num_msg; ++i) {
		if (reply[i].resp) {
			explicit_bzero(reply[i].resp, strlen(reply[i].resp));
			free(reply[i].resp);
		}
	}
	free(reply);
	return PAM_CONV_ERR;
}

static void run_worker(const char *service, int sock, pid_t parent) {
	// Do not outlive the lock screen, even if it crashes, also not if it
	// did so before this took effect.
	prctl(PR_SET_PDEATHSIG, SIGKILL);
	if (getppid() != parent) {
		_exit(EXIT_FAILURE);
	}
	struct sigaction sa = {0};
	sa.sa_handler = SIG_DFL;
	sigaction(SIGTERM, &sa, NULL);
	sigaction(SIGCHLD, &sa, NULL);
	sigaction(SIGPIPE, &sa, NULL);
	// meant for the lock screen, e.g. to end the grace period
	sa.sa_handler = SIG_IGN;
	sigaction(SIGUSR1, &sa, NULL);
	sigaction(SIGUSR2, &sa, NULL);
	// Neither the Wayland connection nor the other workers' sockets.
	if ((sock > 3 && close_range(3, sock - 1, 0) != 0) ||
			close_range(sock + 1, ~0U, 0) != 0) {
		_exit(EXIT_FAILURE);
	}
	worker_sock = sock;

	char go;
	if (recv_msg(&go, 1) != 1) {
		_exit(EXIT_FAILURE);
	}

	struct passwd *passwd = getpwuid(getuid());
	if (!passwd) {
		send_msg(MSG_RESULT, "0");
		_exit(EXIT_FAILURE);
	}

	const struct pam_conv conv = {
		.conv = handle_conversation,
	};
	pam_handle_t *handle = NULL;
	int status = pam_start(service, passwd->pw_name, &conv, &handle);
	if (status == PAM_SUCCESS) {
		status = pam_authenticate(handle, 0);
		if (status == PAM_SUCCESS) {
			pam_setcred(handle, PAM_REFRESH_CRED);
		} else {
			swaylock_log(LOG_DEBUG, "Interactive authentication failed: %s",
				pam_strerror(handle, status));
		}
		pam_end(handle, status);
	} else {
		swaylock_log(LOG_ERROR, "pam_start for '%s' failed", service);
	}
	send_msg(MSG_RESULT, status == PAM_SUCCESS ? "1" : "0");
	_exit(status == PAM_SUCCESS ? EXIT_SUCCESS : EXIT_FAILURE);
}

// Lock screen side

#define DEFAULT_SERVICE "swaylock-plugin-interactive"

static const char *service_name(struct swaylock_state *state, int i) {
	if (state->args.pam_interactive_service_count == 0) {
		return DEFAULT_SERVICE;
	}
	return state->args.pam_interactive_services[i];
}

static int worker_count(struct swaylock_state *state) {
	int n = state->args.pam_interactive_service_count;
	return n == 0 ? 1 : n;
}

static long ms_since(const struct timespec *then) {
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (now.tv_sec - then->tv_sec) * 1000 +
		(now.tv_nsec - then->tv_nsec) / 1000000;
}

// Decodes one UTF-8 character; returns its length, or 0 if invalid.
static int utf8_char(const unsigned char *s, uint32_t *cp) {
	int len;
	uint32_t min;
	if (s[0] < 0x80) {
		*cp = s[0];
		return 1;
	} else if ((s[0] & 0xE0) == 0xC0) {
		len = 2, min = 0x80, *cp = s[0] & 0x1F;
	} else if ((s[0] & 0xF0) == 0xE0) {
		len = 3, min = 0x800, *cp = s[0] & 0x0F;
	} else if ((s[0] & 0xF8) == 0xF0) {
		len = 4, min = 0x10000, *cp = s[0] & 0x07;
	} else {
		return 0;
	}
	for (int i = 1; i < len; ++i) {
		if ((s[i] & 0xC0) != 0x80) {
			return 0;
		}
		*cp = (*cp << 6) | (s[i] & 0x3F);
	}
	if (*cp < min || *cp > 0x10FFFF || (*cp >= 0xD800 && *cp <= 0xDFFF)) {
		return 0;
	}
	return len;
}

// PAM modules may send anything; cairo stops drawing for good after
// invalid UTF-8, and a very long text would not fit on the screen.
static char *sanitize(const char *label, const char *text) {
	size_t size = (label ? strlen(label) + 2 : 0) + strlen(text);
	char *out = malloc(size * 3 + 4); // each byte may become U+FFFD
	if (!out) {
		return NULL;
	}
	char *o = out;
	int shown = 0;
	for (int part = label ? 0 : 1; part < 2; ++part) {
		const unsigned char *s =
			(const unsigned char *)(part == 0 ? label : text);
		while (*s && shown < MAX_SHOWN) {
			uint32_t cp;
			int len = utf8_char(s, &cp);
			if (len == 0) {
				memcpy(o, "\xEF\xBF\xBD", 3);
				o += 3;
				s += 1;
			} else if (cp < 0x20 || (cp >= 0x7F && cp < 0xA0)) {
				*o++ = ' ';
				s += len;
			} else {
				memcpy(o, s, len);
				o += len;
				s += len;
			}
			++shown;
		}
		if (part == 0) {
			memcpy(o, ": ", 2);
			o += 2;
		} else if (*s) {
			memcpy(o, "\xE2\x80\xA6", 3); // the rest is cut off
			o += 3;
		}
	}
	*o = '\0';
	return out;
}

static void set_message(struct swaylock_interactive_worker *w, const char *text) {
	free(w->message);
	w->message = text && text[0] ? sanitize(w->label, text) : NULL;
}

static void end_worker(struct swaylock_interactive_worker *w) {
	if (w->pid <= 0) {
		return;
	}
	// Through the pidfd, this can only reach the worker, which may have
	// exited already. It is reaped automatically, since SIGCHLD is ignored.
	pidfd_send_signal(w->pidfd, SIGKILL, NULL, 0);
	loop_remove_fd(w->state->eventloop, w->sock);
	loop_remove_fd(w->state->eventloop, w->pidfd);
	close(w->sock);
	close(w->pidfd);
	w->pid = -1;
	w->sock = -1;
	w->pidfd = -1;
	w->prompting = false;
	w->verifying = false;
	clock_gettime(CLOCK_MONOTONIC, &w->ended);
}

static void fail_worker(struct swaylock_interactive_worker *w) {
	end_worker(w);
	set_message(w, NULL);
	damage_state(w->state);
}

// Handles one message; returns whether the worker still runs and another
// message may follow.
static bool handle_msg(struct swaylock_interactive_worker *w) {
	struct swaylock_state *state = w->state;
	char buf[1 + MAX_TEXT + 1];
	ssize_t n;
	do {
		n = recv(w->sock, buf, 1 + MAX_TEXT, MSG_DONTWAIT | MSG_TRUNC);
	} while (n < 0 && errno == EINTR);
	if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
		return false;
	}
	if (n <= 0) {
		swaylock_log(LOG_ERROR, "Interactive authentication (%s) ended unexpectedly",
			w->service);
		fail_worker(w);
		return false;
	}
	if (n > 1 + MAX_TEXT) {
		swaylock_log(LOG_ERROR, "Bad message from interactive authentication");
		fail_worker(w);
		return false;
	}
	buf[n] = '\0';
	const char *text = &buf[1];

	switch (buf[0]) {
	case MSG_PROMPT_ECHO_OFF:
	case MSG_PROMPT_ECHO_ON:
		// Text typed before the prompt appeared stays a password: it
		// could otherwise reach a YubiKey as its PIN.
		if (state->password.len > 0 && !state->args.no_password &&
				state->args.show_indicator) {
			state->interactive.password_mode = true;
		}
		w->prompting = true;
		w->verifying = false;
		++w->prompt_seq;
		set_message(w, text);
		break;
	case MSG_ERROR:
		w->attempted = true;
		set_message(w, text);
		break;
	case MSG_INFO:
		set_message(w, text);
		break;
	case MSG_RESULT:;
		bool success = strcmp(text, "1") == 0;
		bool attempted = w->attempted;
		end_worker(w);
		set_message(w, NULL);
		if (success) {
			state->run_display = false;
		} else if (attempted && state->auth_state != AUTH_STATE_VALIDATING) {
			state->auth_state = AUTH_STATE_INVALID;
			schedule_auth_idle(state);
			++state->failed_attempts;
		}
		break;
	default:
		swaylock_log(LOG_ERROR, "Unknown message from interactive authentication");
		fail_worker(w);
		return false;
	}
	damage_state(state);
	return w->pid > 0;
}

static void worker_in_cb(int fd, short mask, void *data) {
	struct swaylock_interactive_worker *w = data;
	if (!handle_msg(w) && w->pid > 0 && !(mask & POLLIN)) {
		// hung up or failed without a message
		fail_worker(w);
	}
}

// The worker exited. Its socket may stay open in a process it forked, so
// end the conversation here, after the messages it sent.
static void worker_exit_cb(int fd, short mask, void *data) {
	struct swaylock_interactive_worker *w = data;
	while (handle_msg(w)) {
	}
	if (w->pid > 0) {
		swaylock_log(LOG_ERROR, "Interactive authentication (%s) exited",
			w->service);
		fail_worker(w);
	}
}

static bool start_worker(struct swaylock_state *state, int i) {
	struct swaylock_interactive_worker *w = &state->interactive.workers[i];
	end_worker(w);
	set_message(w, NULL);
	w->state = state;
	// Until it runs, a failed start counts as an ended conversation, for
	// the throttle.
	clock_gettime(CLOCK_MONOTONIC, &w->ended);
	w->service = service_name(state, i);
	w->label = state->args.pam_interactive_service_count > 0 ?
		state->args.pam_interactive_labels[i] : NULL;
	clock_gettime(CLOCK_MONOTONIC, &w->started);

	int sv[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
		swaylock_log_errno(LOG_ERROR, "socketpair failed");
		return false;
	}
	pid_t parent = getpid();
	pid_t pid = fork();
	if (pid < 0) {
		swaylock_log_errno(LOG_ERROR, "fork failed");
		close(sv[0]);
		close(sv[1]);
		return false;
	}
	if (pid == 0) {
		close(sv[0]);
		// only the worker's copy
		clear_password_buffer(&state->password);
		run_worker(w->service, sv[1], parent);
	}
	close(sv[1]);

	// The worker waits for the go byte, so unless something else killed
	// it, it has not exited and its pid has not been reused.
	int pidfd = pidfd_open(pid, 0);
	if (pidfd < 0) {
		swaylock_log_errno(LOG_ERROR, "pidfd_open failed");
		// Without the go byte, the worker exits.
		close(sv[0]);
		return false;
	}
	if (!loop_add_fd(state->eventloop, sv[0], POLLIN, worker_in_cb, w)) {
		pidfd_send_signal(pidfd, SIGKILL, NULL, 0);
		close(pidfd);
		close(sv[0]);
		return false;
	}
	w->pid = pid;
	w->pidfd = pidfd;
	w->sock = sv[0];
	w->prompting = false;
	w->verifying = false;
	w->attempted = false;
	if (!loop_add_fd(state->eventloop, w->pidfd, POLLIN, worker_exit_cb, w) ||
			send(w->sock, "g", 1, MSG_NOSIGNAL | MSG_DONTWAIT) != 1) {
		swaylock_log(LOG_ERROR, "Failed to start interactive authentication");
		end_worker(w);
		return false;
	}
	swaylock_log(LOG_DEBUG, "Started interactive authentication (%s)", w->service);
	return true;
}

static bool can_start(struct swaylock_state *state) {
	return state->args.pam_interactive && state->interactive.enabled;
}

bool interactive_start(struct swaylock_state *state) {
	if (!can_start(state)) {
		return false;
	}
	for (int i = 0; i < worker_count(state); ++i) {
		struct swaylock_interactive_worker *w = &state->interactive.workers[i];
		long ms = ms_since(w->pid > 0 ? &w->started : &w->ended);
		if (ms >= THROTTLE_MS) {
			start_worker(state, i);
		}
	}
	damage_state(state);
	return true;
}

void interactive_cancel(struct swaylock_state *state) {
	for (int i = 0; i < MAX_PAM_INTERACTIVE; ++i) {
		struct swaylock_interactive_worker *w = &state->interactive.workers[i];
		if (w->pid > 0 || w->message) {
			fail_worker(w);
		}
	}
}

void interactive_wake(struct swaylock_state *state) {
	if (!can_start(state)) {
		return;
	}
	bool started = false;
	for (int i = 0; i < worker_count(state); ++i) {
		struct swaylock_interactive_worker *w = &state->interactive.workers[i];
		if (w->pid <= 0 && ms_since(&w->ended) >= THROTTLE_MS) {
			started |= start_worker(state, i);
		}
	}
	if (started) {
		damage_state(state);
	}
}

bool interactive_prompting(struct swaylock_state *state) {
	for (int i = 0; i < MAX_PAM_INTERACTIVE; ++i) {
		if (state->interactive.workers[i].prompting) {
			return true;
		}
	}
	return false;
}

bool interactive_verifying(struct swaylock_state *state) {
	for (int i = 0; i < MAX_PAM_INTERACTIVE; ++i) {
		if (state->interactive.workers[i].verifying) {
			return true;
		}
	}
	return false;
}

bool interactive_supported(void) {
	return true;
}

void interactive_target_prompt(struct swaylock_state *state) {
	state->interactive.target = -1;
	for (int i = 0; i < MAX_PAM_INTERACTIVE; ++i) {
		struct swaylock_interactive_worker *w = &state->interactive.workers[i];
		if (w->prompting) {
			state->interactive.target = i;
			state->interactive.target_seq = w->prompt_seq;
			return;
		}
	}
}

bool interactive_respond(struct swaylock_state *state,
		struct swaylock_password *pw) {
	struct swaylock_interactive_worker *w = NULL;
	int t = state->interactive.target;
	state->interactive.target = -1;
	// The prompt may have ended, or another one come first, since the
	// text was typed.
	if (t >= 0 && state->interactive.workers[t].prompting &&
			state->interactive.workers[t].prompt_seq ==
				state->interactive.target_seq) {
		w = &state->interactive.workers[t];
	}
	if (!w || pw->len == 0 || pw->len > MAX_ANSWER) {
		clear_password_buffer(pw);
		return false;
	}
	ssize_t n;
	do {
		n = send(w->sock, pw->buffer, pw->len, MSG_NOSIGNAL | MSG_DONTWAIT);
	} while (n < 0 && errno == EINTR);
	bool ok = n == (ssize_t)pw->len;
	clear_password_buffer(pw);
	if (!ok) {
		swaylock_log_errno(LOG_ERROR, "Failed to answer the PAM prompt");
		fail_worker(w);
		return false;
	}
	w->prompting = false;
	w->verifying = true;
	w->attempted = true;
	damage_state(state);
	return true;
}

int interactive_messages(struct swaylock_state *state, const char **messages,
		int max) {
	int n = 0;
	bool password_shown = false;
	for (int i = 0; i < MAX_PAM_INTERACTIVE && n < max; ++i) {
		struct swaylock_interactive_worker *w = &state->interactive.workers[i];
		if (w->prompting && state->interactive.password_mode &&
				!password_shown) {
			messages[n++] = "Password:";
			password_shown = true;
		} else if (w->message && !(w->prompting &&
				state->interactive.password_mode)) {
			messages[n++] = w->message;
		}
	}
	if (state->interactive.password_mode && !password_shown && n < max) {
		messages[n++] = "Password:";
	}
	return n;
}
