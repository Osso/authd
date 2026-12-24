# authsudo approval per Pi session

Pi Desktop asks for confirmation of authsudo calls from an attested Pi session. The user can allow one call or the active session tree (user request, 2026-12-11: "re-use the same ask dialogs similar the secrets brokers so that I can allow authsudo access to a particular session").

## What it must do

- [x] When authsudo needs confirmation (`auth = "confirm"`) and the local pi server attests the authsudo process to an active Pi session tree, authd asks Pi Desktop through the pi server's `@pi-approve-<uid>` socket instead of the session-lock dialog. Options: `Allow once`, `Allow for this pi session`, `Deny`.
- [x] `Allow once` runs this call only. `Allow for this pi session` runs this call and every later authsudo call of the same session tree (any command, any target user; user decision 2026-12-11) without asking. Policy `deny` and unknown targets are decided by authsudo before authd is asked and stay refused.
- [x] Another session tree is asked separately.
- [x] On `aso`, Pyrun has no automatic approval. Keep `auth = "none"` rules for Pi and Pyrun out of both `Provisioning/system/authd/` and `/etc/authd/policies.d/`. The installed `pi.toml` was local to `aso`; the tracked `wheel.toml` requires confirmation. Other hosts keep their own policies.
- [x] `Deny` fails the call (`confirmation declined`). A timeout, cancel, unknown answer, unreachable or unverified pi server, or the authsudo process exiting fails it (`confirmation unavailable`); there is no fallback to the lock dialog for an attested session.
- [x] On desktop hosts, a process the pi server does not attest (a terminal, a TUI session not run by `pi server`, an archived or deleted tree, or any process when the pi server is unreachable at attestation) keeps the session-lock dialog unchanged (user decision 2026-12-11: "Keep the lock dialog for them"). Once attested, a failure cannot send the caller back to the lock dialog.
- [x] Session grants are saved in `/var/lib/authd/pi-session-grants.json` (root, 0600) as `"<uid> <root_ref>"` mapped to the approved `authsudoGeneration`, so they survive authd, pi server and worker restarts. A grant is used only while the pi server attests the caller's tree as active; saving a grant drops that user's grants if the server cannot confirm that their tree is active in the approved generation.
- [x] Archiving a local root invalidates both menu and command grants, including pending session approvals, even if authd is offline. A restored session and its descendants need fresh approval. Pi reports the root's `authsudoGeneration` in process and root attestation. A known active session without a valid generation cannot use or receive a grant. Pre-generation grants count only for generation zero.
- [x] The feature is on only with `/etc/authd/pi-sessions.toml` (`pi_binary`, optional `approval_timeout_secs`, default 120); see `etc/authd/pi-sessions.toml.example`.

- [x] With `local_host` configured, reject authsudo confirmation requests and grant management for roots on any other host. An approval for an `agent-server` root applies on `agent-server` only. A tool dispatched from another host cannot inherit a grant there.
- [ ] On `agent-server`, route both immediate (`auth = "none"`) and confirmation decisions through `PiConfirm`. Run a policy-permitted command only after Pi attests the caller to an active local Pi session tree and the caller has a valid session grant or receives approval for the call.
- [ ] On `agent-server`, deny explicit `unknown` results, classification errors, and Pi outages. Do not fall back to immediate execution or the session-lock dialog. Use password-based `sudo` for SSH administration on `agent-server`; it is independent of authsudo policy.

### Explicit grant from the Pi session menu

- [x] authd accepts `PiGrant` requests only from a verified local Pi server connected to the authd Unix socket. authd checks the peer PID and UID from the socket credentials against the configured `pi_binary` running `server`. It uses the authenticated peer UID for all grant operations; the request cannot select a UID.
- [x] The `PiGrant` action `List` reports whether the authenticated UID has a grant for the selected active `root_ref` and its current generation. It reports an error if that generation cannot be verified. The `Revoke` action removes only that saved grant. Neither operation requires a live worker.
- [x] The `PiGrant` action `Grant` requires a registered, live Pi worker identified by its PID and process start time. Pi Desktop offers `Allow for this pi session` and `Deny`, without a one-time option. Before asking for user confirmation and again after approval, authd must obtain attestation from the verified local Pi server that the same worker belongs to the exact selected `root_ref` and that the tree is active. Without approval or either valid attestation, authd must not save a grant.
- [x] An explicit grant uses the same durable store, UID and root key, and scope as `Allow for this pi session`. It applies to later authsudo calls for the attested active tree, including any command and any target user that existing policy permits. No `PiGrant` operation executes a command or changes authsudo policy.

## How it works

- Attestation and the question use the pi server's sockets as the Secrets Broker does (`@pi-attest-<uid>`, `@pi-approve-<uid>`). The peer must be `pi_binary` running `server` as the caller's real UID, checked before the request and after the reply. A pi server whose binary was replaced on disk after it started (`/proc/<pid>/exe` ends in ` (deleted)`) still matches its installed path, as in the Secrets Broker.
- For a command, the question shows the session label and the authsudo command line as typed (from `/proc/<pid>/cmdline`, including `-u <user>`).

## Known limits

- The pi server and Pi Desktop run as the user. A process of the same user that replaces `pi_binary` and runs its own `server` can answer the question; this is the Secrets Broker's trust model too. The session-lock dialog remains for non-Pi callers on desktop hosts only. A user process can answer it too; see [the limits](dialog-display.md#known-limits).

## Implementation inventory

- `pi-session/src/lib.rs` and `pi-session/src/process.rs`: Pi server socket client, peer verification, process identity, and session attestation.
- `protocol/src/lib.rs`: `PiGrant` request, actions, and reply.
- `authd/src/pi_sessions.rs`: configuration, authsudo call confirmation, and management of the shared grant store.
- `authd/src/main.rs`: dispatches `PiGrant` using the authenticated socket peer credentials; handles authsudo confirmation separately before the lock dialog.

## Tests asserting this spec

- `aso` deployment check: compare tracked and installed rules, then run `authsudo id -u` from Pyrun in a fresh Pi session. Deny the Desktop request and verify the command does not run.
- `pi-session/src/tests.rs`: attestation replies, root state, the three options and wire request, failure replies, an unverified peer, withdrawal when the requester exits.
- `authd/src/pi_sessions/tests.rs`: once asks every time; session grant reused by a new authd instance, saved 0600, other tree still asked; failures deny; desktop callers without attestation get the lock dialog; headless classification failures deny access; stale grants dropped; config on/off. Menu tests cover non-server peer rejection, list and revoke scoped to the selected UID and root, and grant rejection before confirmation for unknown, wrong, or archived trees.
- `protocol/src/lib.rs`: wire test for a `PiGrant` request that names the root and worker but not the UID, and for the grant state reply.
- `authd/src/pi_sessions/tests.rs`: durable reuse after menu approval, denial, cancellation, timeout, invalid one-time approval, and archive during confirmation.
- `authd/src/pi_sessions/tests/archive.rs`: restore after menu or command approval, and archive during approval.
- `pi-session/src/tests.rs`: the menu offers only the session grant and denial.
