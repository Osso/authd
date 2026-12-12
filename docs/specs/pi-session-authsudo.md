# authsudo approval per Pi session

Pi Desktop asks for confirmation of authsudo calls from an attested Pi session. The user can allow one call or the active session tree (user request, 2026-12-11: "re-use the same ask dialogs similar the secrets brokers so that I can allow authsudo access to a particular session").

## What it must do

- [x] When authsudo needs confirmation (`auth = "confirm"`) and the local pi server attests the authsudo process to an active Pi session tree, authd asks Pi Desktop through the pi server's `@pi-approve-<uid>` socket instead of the session-lock dialog. Options: `Allow once`, `Allow for this pi session`, `Deny`.
- [x] `Allow once` runs this call only. `Allow for this pi session` runs this call and every later authsudo call of the same session tree (any command, any target user; user decision 2026-12-11) without asking. Policy `deny` and unknown targets are decided by authsudo before authd is asked and stay refused.
- [x] Another session tree is asked separately.
- [x] On `aso`, Pyrun has no automatic approval. Keep `auth = "none"` rules for Pi and Pyrun out of both `Provisioning/system/authd/` and `/etc/authd/policies.d/`. The installed `pi.toml` was local to `aso`; the tracked `wheel.toml` requires confirmation. Other hosts keep their own policies.
- [x] `Deny` fails the call (`confirmation declined`). A timeout, cancel, unknown answer, unreachable or unverified pi server, or the authsudo process exiting fails it (`confirmation unavailable`); there is no fallback to the lock dialog for an attested session.
- [x] A process the pi server does not attest (a terminal, a TUI session not run by `pi server`, an archived or deleted tree, or any process when the pi server is unreachable at attestation) keeps the session-lock dialog unchanged (user decision 2026-12-11: "Keep the lock dialog for them"). Once attested, a failure cannot send the caller back to the lock dialog.
- [x] Session grants are saved in `/var/lib/authd/pi-session-grants.json` (root, 0600) as `"<uid> <root_ref>"`, so they survive authd, pi server and worker restarts. A grant is used only while the pi server attests the caller's tree as active; saving a grant drops that user's grants whose tree is no longer active.
- [x] The feature is on only with `/etc/authd/pi-sessions.toml` (`pi_binary`, optional `approval_timeout_secs`, default 120); see `etc/authd/pi-sessions.toml.example`.

## How it works

- Attestation and the question use the pi server's sockets as the Secrets Broker does (`@pi-attest-<uid>`, `@pi-approve-<uid>`). The peer must be `pi_binary` running `server` as the caller's real UID, checked before the request and after the reply. A pi server whose binary was replaced on disk after it started (`/proc/<pid>/exe` ends in ` (deleted)`) still matches its installed path, as in the Secrets Broker.
- The question shows the session label and the authsudo command line as typed (from `/proc/<pid>/cmdline`, including `-u <user>`).

## Known limits

- The pi server and Pi Desktop run as the user. A process of the same user that replaces `pi_binary` and runs its own `server` can answer the question; this is the Secrets Broker's trust model too. The session-lock dialog, which a user process cannot answer, remains for non-Pi callers.

## Implementation inventory

- `pi-session/`: client of the pi server attestation and approval sockets.
- `authd/src/pi_sessions.rs`: configuration, the question, saved grants.
- `authd/src/main.rs`: `pi_session_response` before the lock dialog for authsudo confirm requests.

## Tests asserting this spec

- `aso` deployment check: compare tracked and installed rules, then run `authsudo id -u` from Pyrun in a fresh Pi session. Deny the Desktop request and verify the command does not run.
- `pi-session/src/tests.rs`: attestation replies, root state, the three options and wire request, failure replies, an unverified peer, withdrawal when the requester exits.
- `authd/src/pi_sessions/tests.rs`: once asks every time; session grant reused by a new authd instance, saved 0600, other tree still asked; failures deny; unattested and archived callers get the lock dialog; stale grants dropped; config on/off.
