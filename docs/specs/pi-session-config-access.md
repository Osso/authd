# Config Guard approval in Pi

When a process of a Pi session opens a protected file, the Config Guard question appears in Pi Desktop (user request, 2026-12-22: "config-guard should show an approval dialog in pi").

## What it must do

- [x] When Config Guard names the blocked process (PID and start time) and the local pi server attests it to an active Pi session tree, ask through `@pi-approve-<uid>` instead of the session-lock dialog. Options: `Allow`, `Deny`. The message starts with the attested session label and keeps the text of Config Guard, which states how long the answer applies.
- [x] A root process, such as `install` under authsudo, counts for the user of its nearest non-root ancestor. This UID only selects the pi server; that server must attest the process itself.
- [x] An authsudo grant does not answer the question, and the answer saves no grant.
- [x] `Allow` returns `Success` and `Deny` returns `ConfirmationDeclined`. A timeout, cancel, unknown answer or exit of the process returns `ConfirmationUnavailable`, without a fallback to the session-lock dialog.
- [x] A process that the pi server does not attest keeps the session-lock dialog.
- [x] Only a Config Guard caller with UID 0 can name a process.
- [x] The feature uses the same configuration as [authsudo approval](pi-session-authsudo.md): `/etc/authd/pi-sessions.toml`.

## Known limits

- The trust model is that of [authsudo approval](pi-session-authsudo.md#known-limits): a process of the same user that replaces the pi binary can answer.

## Implementation inventory

- `protocol/src/lib.rs`: `AuthRequest::prompt_process`.
- `pi-session/src/lib.rs` (`ask_access`), `pi-session/src/process.rs` (`invoking_uid`).
- `authd/src/pi_sessions.rs` (`confirm_access`), `authd/src/main.rs` (`pi_access_response`).

## Tests asserting this spec

- `pi-session/src/tests.rs::an_access_question_offers_allow_and_deny_and_accepts_nothing_else`
- `pi-session/src/process.rs::a_process_of_a_user_works_for_that_user_and_init_for_nobody`
- `authd/src/pi_sessions/tests.rs::config_access_is_asked_every_time_apart_from_authsudo_grants`
- `authd/src/pi_sessions/tests.rs::config_access_without_an_answer_is_unavailable_and_unattested_gets_the_lock_dialog`
- `authd/src/main/tests.rs::only_the_root_config_guard_may_name_the_process_of_a_question`
