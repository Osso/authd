# Confirmation dialog lifecycle

Authd owns the complete lifecycle of `session-dialog` prompts, including caller disconnects, hard timeouts, abnormal exits, and dead-lock recovery. Operational behavior is summarized in [README.md](../../README.md#confirmation-lifecycle).

## What it must do

- [x] Configure normal confirmation dialogs with a 15-second child timeout.
- [x] Continue an in-flight dialog future after its caller disconnects.
- [x] Classify a dialog Deny or Cancelled result as an explicit user decline.
- [x] Classify a normal child timeout as unavailable without launching recovery or attributing a user decision.
- [x] Cancel a child that exceeds authd's hard watchdog, invoke recovery, and classify successful recovery as unavailable.
- [x] Invoke recovery immediately after an abnormal child exit and classify successful recovery as unavailable.
- [x] Return distinct legacy Exec protocol responses for explicit confirmation decline and unavailable confirmation while keeping policy denial separate.
- [x] Require the validated `XDG_SESSION_ID` needed to inspect and verify the affected logind session.
- [x] Include `XDG_SESSION_ID` in authd protocol Wayland environment collection.
- [x] Post-deploy request `1702707-4` proved that a killed lock-owning child is replaced and `LockedHint` returns to `no`.
- [x] Post-deploy request `1702707-5` proved hard-timeout recovery after a stopped lock-owning child, with recovery verified before config-guard's 35-second timeout and no remaining dialog or lock.
- [x] Post-deploy caller-disconnect request `1636428-3` proved that the in-flight dialog continued and ended unlocked.
- [ ] Prove live 15-second soft-timeout behavior. Request `1702707-6` was confirmed at `1383 ms`, so it is not timeout evidence.
- [ ] Prove concurrent confirmation requests serialize through recovery.

## How it works

- [Confirmation lifecycle](../../README.md#confirmation-lifecycle)
- [Session validation](../../README.md#secrets-broker-confirmation)

## Implementation inventory

- `authd/src/dialog.rs` — timeout configuration, child supervision, serialization, logind lock-state inspection, replacement dialog recovery, and unlock verification.
- `authd/src/main.rs` — caller-disconnect monitoring that allows response/cleanup futures to finish.
- `protocol/src/lib.rs` — validated Wayland/logind session environment collection and confirmation-outcome response variants.

## Tests asserting this spec

- `authd/src/dialog/tests.rs::dialog_config_uses_fifteen_second_soft_timeout`
- `authd/src/dialog/tests.rs::dialog_result_preserves_user_decline_and_unavailability`
- `authd/src/dialog/tests.rs::normal_dialog_timeout_does_not_recover_session`
- `authd/src/dialog/tests.rs::hard_timeout_cancels_dialog_and_recovers_session`
- `authd/src/dialog/tests.rs::abnormal_dialog_exit_recovers_session`
- `authd/src/main/tests.rs::exec_confirmation_dialog_results_preserve_provenance`
- `authd/src/main/tests.rs::target_session_dialog_results_map_to_protocol_responses`
- `protocol/src/lib.rs::tests::auth_response_variants_roundtrip`
- `authd/src/dialog/tests.rs::session_env_requires_display_runtime_and_session_id`
- `authd/src/main/tests.rs::confirm_session_disconnect_waits_for_inflight_cleanup`
- `protocol/src/lib.rs::tests::wayland_environment_includes_session_id`

## Known gaps (current cycle)

- [ ] Obtain live evidence for the 15-second soft timeout; the post-deploy recovery cases above do not establish it.

## Out of scope

- Distinguishing a deny-button click from Escape; both are explicit refusal gestures.
- Replacing `ext-session-lock-v1` with a different prompt mechanism.
- Config-guard policy decisions after its independent service watchdog expires.
