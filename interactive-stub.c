// --pam-interactive for builds without PAM or not on Linux: it is refused
// at startup (see interactive_supported), so none of these do anything.
#include "interactive.h"
#include "swaylock.h"

bool interactive_supported(void) {
	return false;
}

bool interactive_start(struct swaylock_state *state) {
	return false;
}

void interactive_cancel(struct swaylock_state *state) {
}

void interactive_wake(struct swaylock_state *state) {
}

bool interactive_prompting(struct swaylock_state *state) {
	return false;
}

bool interactive_verifying(struct swaylock_state *state) {
	return false;
}

void interactive_target_prompt(struct swaylock_state *state) {
}

int interactive_messages(struct swaylock_state *state, const char **messages,
		int max) {
	return 0;
}

bool interactive_respond(struct swaylock_state *state,
		struct swaylock_password *pw) {
	clear_password_buffer(pw);
	return false;
}
