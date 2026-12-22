# Config Guard approval in Pi

When a process of a Pi session opens a protected file, the Config Guard question appears in Pi Desktop (user request, 2026-12-22: "config-guard should show an approval dialog in pi").

## What it must do

- [x] When Config Guard names the blocked process (PID and start time) and the local pi server attests it to an active Pi session tree, ask through `@pi-approve-<uid>` instead of the session-lock dialog. Options, as for authsudo: `Allow once`, `Allow for this pi session`, `Deny`. The question shows the session label and root, the program, the reason and the path.
- [x] `Allow once` and `Deny` cover the asking process. `Allow for this pi session` covers every program of the asking session tree and all paths that Config Guard protects (user decision, 2026-12-22: "the demanding pi session, not just this session!"). Other session trees are asked separately.
- [x] Session grants follow the [authsudo rules](pi-session-authsudo.md) for restart, archive and generation. They are saved in `/var/lib/authd/pi-config-access-grants.json` (root, 0600).
- [x] A root process, such as `install` under authsudo, counts for the user of its nearest non-root ancestor. This UID only selects the pi server; that server must attest the process itself.
- [x] An authsudo grant does not answer a Config Guard question, and a Config Guard grant does not answer an authsudo question.
- [x] An allowed process gets `ProcessAllowed` and a denied one `ProcessDenied`, so Config Guard does not reuse the answer for another process. A timeout, cancel, unknown answer or exit of the process returns `ConfirmationUnavailable`, without a fallback to the session-lock dialog.
- [x] The verified local Pi server can send `PiGrant` with `ListConfigAccess` or `RevokeConfigAccess` for the session menu (user decision, 2026-12-22). They work as `List` and `Revoke` do for authsudo, on the Config Guard grants only. There is no action that adds a grant from the menu.
- [x] A process that the pi server does not attest keeps the session-lock dialog.
- [x] Only a Config Guard caller with UID 0 can name a process.
- [x] The feature uses the same configuration as [authsudo approval](pi-session-authsudo.md): `/etc/authd/pi-sessions.toml`.

## Known limits

- [ ] The Pi session menu does not yet call `ListConfigAccess` and `RevokeConfigAccess`. Until then, archive the session to end a Config Guard grant.
- The trust model is that of [authsudo approval](pi-session-authsudo.md#known-limits): a process of the same user that replaces the pi binary can answer.

## Implementation inventory

- `protocol/src/lib.rs`: `AuthRequest::prompt_process`.
- `pi-session/src/process.rs` (`invoking_uid`).
- `authd/src/pi_sessions.rs` (`confirm_access`), `authd/src/main.rs` (`pi_access_response`).

## Tests asserting this spec

- `pi-session/src/process.rs::a_process_of_a_user_works_for_that_user_and_init_for_nobody`
- `authd/src/pi_sessions/tests.rs::config_access_allowed_once_or_denied_is_asked_again_even_with_an_authsudo_grant`
- `authd/src/pi_sessions/tests.rs::config_access_for_the_asking_session_covers_no_other_session_and_no_authsudo`
- `authd/src/pi_sessions/tests.rs::the_menu_reads_and_revokes_config_access_apart_from_authsudo`
- `authd/src/pi_sessions/tests.rs::config_access_without_an_answer_is_unavailable_and_unattested_gets_the_lock_dialog`
- `authd/src/main/tests.rs::only_the_root_config_guard_may_name_the_process_of_a_question`
- `aso` live check, 2026-12-22: one `Allow for this pi session` answer; a second process and another program of the session read a protected file without a question; the grant file names only that root session.
