#ifndef _SWAYLOCK_INTERACTIVE_H
#define _SWAYLOCK_INTERACTIVE_H

#include <stdbool.h>

struct swaylock_state;
struct swaylock_password;

// Interactive PAM authentication (--pam-interactive): one worker process per
// PAM service runs a conversation, all at the same time, so that for example
// a fingerprint and a security key can each unlock. Their prompts and
// messages are shown on the lock screen and prompts are answered from the
// password buffer. Typed passwords (while no prompt is shown, or after Tab)
// keep going through the regular password backend.

// Starts new conversations, cancelling running ones unless they started
// moments ago. Returns whether --pam-interactive is active.
bool interactive_start(struct swaylock_state *state);
// Ends all running conversations.
void interactive_cancel(struct swaylock_state *state);
// In response to user activity, starts the conversations that are not
// running, unless they ended moments ago.
void interactive_wake(struct swaylock_state *state);
// Whether a conversation waits for an answer.
bool interactive_prompting(struct swaylock_state *state);
// Whether an answer is being checked.
bool interactive_verifying(struct swaylock_state *state);
// Whether --pam-interactive works in this build.
bool interactive_supported(void);
// The text typed from now on answers the first waiting prompt.
void interactive_target_prompt(struct swaylock_state *state);
// Answers the prompt the text was typed for, if it still waits and the
// answer is not empty. The password is always cleared.
bool interactive_respond(struct swaylock_state *state,
	struct swaylock_password *pw);
// The messages to show, at most max of them (MAX_PAM_INTERACTIVE + 1 is
// enough); returns how many.
int interactive_messages(struct swaylock_state *state, const char **messages,
	int max);

#endif
