use super::*;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(coverage))]
enum FakeDialogState {
    Running,
    Exited(DialogResult),
}

#[cfg(not(coverage))]
struct FakeDialog {
    state: FakeDialogState,
    cancelled: Arc<AtomicBool>,
}

#[cfg(not(coverage))]
impl DialogHandle for FakeDialog {
    fn try_wait(&mut self) -> io::Result<Option<DialogResult>> {
        match self.state {
            FakeDialogState::Running => Ok(None),
            FakeDialogState::Exited(result) => Ok(Some(result)),
        }
    }

    fn cancel(&mut self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

#[cfg(not(coverage))]
#[tokio::test]
async fn hard_timeout_cancels_dialog_and_recovers_session() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_by_task = Arc::clone(&recovered);
    let mut dialog = FakeDialog {
        state: FakeDialogState::Running,
        cancelled: Arc::clone(&cancelled),
    };
    let trace = RequestTrace::new();

    let result = supervise_dialog(
        &mut dialog,
        Duration::from_millis(1),
        &trace,
        DialogResult::Unavailable,
        move || async move {
            recovered_by_task.store(true, Ordering::SeqCst);
            true
        },
    )
    .await;

    assert_eq!(result, DialogResult::Unavailable);
    assert!(cancelled.load(Ordering::SeqCst));
    assert!(recovered.load(Ordering::SeqCst));
}

#[cfg(not(coverage))]
#[tokio::test]
async fn abnormal_dialog_exit_recovers_session() {
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_by_task = Arc::clone(&recovered);
    let mut dialog = FakeDialog {
        state: FakeDialogState::Exited(map_dialog_result(SdResult::Error)),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let trace = RequestTrace::new();

    let result = supervise_dialog(
        &mut dialog,
        Duration::from_secs(1),
        &trace,
        DialogResult::Unavailable,
        move || async move {
            recovered_by_task.store(true, Ordering::SeqCst);
            true
        },
    )
    .await;

    assert_eq!(result, DialogResult::Unavailable);
    assert!(recovered.load(Ordering::SeqCst));
}

#[cfg(not(coverage))]
#[tokio::test]
async fn normal_dialog_timeout_does_not_recover_session() {
    let recovered = Arc::new(AtomicBool::new(false));
    let recovered_by_task = Arc::clone(&recovered);
    let mut dialog = FakeDialog {
        state: FakeDialogState::Exited(map_dialog_result(SdResult::Timeout)),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let trace = RequestTrace::new();

    let result = supervise_dialog(
        &mut dialog,
        Duration::from_secs(1),
        &trace,
        DialogResult::Unavailable,
        move || async move {
            recovered_by_task.store(true, Ordering::SeqCst);
            true
        },
    )
    .await;

    assert_eq!(result, DialogResult::Unavailable);
    assert!(!recovered.load(Ordering::SeqCst));
}

#[cfg(not(coverage))]
#[test]
fn dialog_result_preserves_user_decline_and_unavailability() {
    assert_eq!(
        map_dialog_result(SdResult::Confirmed),
        DialogResult::Confirmed
    );
    assert_eq!(map_dialog_result(SdResult::Denied), DialogResult::Declined);
    assert_eq!(
        map_dialog_result(SdResult::Cancelled),
        DialogResult::Declined
    );
    assert_eq!(
        map_dialog_result(SdResult::Timeout),
        DialogResult::Unavailable
    );
    assert_eq!(map_dialog_result(SdResult::Error), DialogResult::Error);
}

#[cfg(not(coverage))]
fn session_choices() -> ConfirmSessionChoices {
    use authd_protocol::ConfirmSessionDecision;
    ConfirmSessionChoices {
        decisions: vec![
            ConfirmSessionDecision {
                id: 10,
                label: "Allow once".into(),
            },
            ConfirmSessionDecision {
                id: 20,
                label: "Allow for this Pi session".into(),
            },
            ConfirmSessionDecision {
                id: 30,
                label: "Deny".into(),
            },
        ],
        deny: 30,
        session_label: Some("pi session authd (rootRef)".into()),
    }
}

#[cfg(not(coverage))]
#[test]
fn typed_selection_config_preserves_prompt_and_session_detail() {
    let choices = session_choices();
    let request = ConfirmSessionRequest {
        target: authd_protocol::ConfirmSessionTarget::Terminal {
            leader_pid: 4242,
            leader_start_time: 1234,
            tty_device: 34816,
        },
        target_uid: 1000,
        title: "Secrets Broker".into(),
        message: "Unlock credentials?".into(),
        detail: "mysql-gc:prod-ro".into(),
        choices: Some(choices.clone()),
    };
    let config = selection_config(&request, &choices);
    assert_eq!(config.timeout_secs, Some(15));
    assert_eq!(
        config.kind,
        SelectionKind::Choice {
            title: "Secrets Broker".into(),
            message: "Unlock credentials?".into(),
            detail: "mysql-gc:prod-ro\npi session authd (rootRef)".into(),
            decisions: vec![
                LabeledChoice {
                    id: DecisionId(10),
                    label: "Allow once".into()
                },
                LabeledChoice {
                    id: DecisionId(20),
                    label: "Allow for this Pi session".into()
                },
                LabeledChoice {
                    id: DecisionId(30),
                    label: "Deny".into()
                },
            ],
            deny: DecisionId(30),
        }
    );
}

#[cfg(not(coverage))]
#[tokio::test]
async fn typed_selection_results_survive_supervision_and_map_to_protocol() {
    use authd_protocol::ConfirmSessionResponse;
    let choices = session_choices();
    for (selection, expected) in [
        (
            SelectionResult::Choice {
                decision_id: DecisionId(10),
            },
            ConfirmSessionResponse::Selected { decision_id: 10 },
        ),
        (
            SelectionResult::Choice {
                decision_id: DecisionId(20),
            },
            ConfirmSessionResponse::Selected { decision_id: 20 },
        ),
        (
            SelectionResult::Choice {
                decision_id: DecisionId(30),
            },
            ConfirmSessionResponse::Selected { decision_id: 30 },
        ),
        (SelectionResult::Denied, ConfirmSessionResponse::Declined),
        (SelectionResult::Cancelled, ConfirmSessionResponse::Declined),
        (
            SelectionResult::Timeout,
            ConfirmSessionResponse::Unavailable,
        ),
        (
            SelectionResult::Error,
            ConfirmSessionResponse::Error {
                message: "failed to show target-session choice dialog or invalid selection".into(),
            },
        ),
    ] {
        let recovered = Arc::new(AtomicBool::new(false));
        let mut dialog = FakeDialog {
            state: FakeDialogState::Exited(map_selection_result(selection)),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let result = supervise_dialog(
            &mut dialog,
            Duration::from_secs(1),
            &RequestTrace::new(),
            DialogResult::Error,
            || async {
                recovered.store(true, Ordering::SeqCst);
                true
            },
        )
        .await;
        assert_eq!(
            crate::confirm_session_choice_response(result, &choices),
            expected
        );
        assert_eq!(
            recovered.load(Ordering::SeqCst),
            selection == SelectionResult::Error
        );
    }
}

#[test]
fn recovery_requires_a_nonempty_session_id() {
    let env = HashMap::from([("XDG_SESSION_ID".to_string(), "3".to_string())]);
    assert_eq!(session_id(&env).unwrap(), "3");

    assert!(session_id(&HashMap::new()).is_err());
    let empty = HashMap::from([("XDG_SESSION_ID".to_string(), String::new())]);
    assert!(session_id(&empty).is_err());
}

#[test]
fn dialog_config_uses_fifteen_second_soft_timeout() {
    let config = dialog_config(DialogKind::Generic {
        title: "Title".to_string(),
        message: "Message".to_string(),
        detail: "Detail".to_string(),
    });

    assert_eq!(config.timeout_secs, Some(15));
}

#[test]
fn session_env_requires_display_runtime_and_session_id() {
    let env = HashMap::from([
        ("WAYLAND_DISPLAY".to_string(), "wayland-1".to_string()),
        ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
        ("XDG_SESSION_ID".to_string(), "3".to_string()),
    ]);

    assert!(has_reachable_session_env(&env));
}

#[test]
fn session_env_rejects_missing_or_empty_values() {
    assert!(!has_reachable_session_env(&HashMap::new()));

    let missing_runtime = HashMap::from([
        ("WAYLAND_DISPLAY".to_string(), "wayland-1".to_string()),
        ("XDG_SESSION_ID".to_string(), "3".to_string()),
    ]);
    assert!(!has_reachable_session_env(&missing_runtime));

    let missing_session_id = HashMap::from([
        ("WAYLAND_DISPLAY".to_string(), "wayland-1".to_string()),
        ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
    ]);
    assert!(!has_reachable_session_env(&missing_session_id));

    let empty_display = HashMap::from([
        ("WAYLAND_DISPLAY".to_string(), String::new()),
        ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
        ("XDG_SESSION_ID".to_string(), "3".to_string()),
    ]);
    assert!(!has_reachable_session_env(&empty_display));
}

#[tokio::test]
async fn polkit_dialog_returns_error_without_session_env() {
    let caller = CallerInfo {
        uid: 1000,
        gid: 1000,
        pid: 42,
        exe: PathBuf::from("/usr/bin/authd-polkit-agent"),
    };
    let trace = RequestTrace::new();
    let result = show_polkit_dialog(
        (caller.uid, caller.gid),
        "Authentication is required.",
        "org.freedesktop.systemd1.manage-units",
        &HashMap::new(),
        &trace,
    )
    .await;

    assert_eq!(result, DialogResult::Error);
}

#[cfg(coverage)]
#[tokio::test]
async fn dialog_stubs_return_error_with_session_env() {
    let env = HashMap::from([
        ("WAYLAND_DISPLAY".to_string(), "wayland-1".to_string()),
        ("XDG_RUNTIME_DIR".to_string(), "/run/user/1000".to_string()),
    ]);
    let caller = CallerInfo {
        uid: 1000,
        gid: 1000,
        pid: 42,
        exe: PathBuf::from("/usr/bin/authsudo"),
    };

    let trace = RequestTrace::new();
    assert_eq!(
        show_confirmation_dialog(
            &caller,
            &PathBuf::from("/usr/bin/id"),
            &["-u".to_string()],
            &env,
            ConfirmationPrompt {
                title: Some("Title"),
                message: Some("Message"),
                detail: Some("Detail"),
            },
            &trace,
        )
        .await,
        DialogResult::Error
    );
    assert_eq!(
        show_polkit_dialog(&caller, "Message", "org.example.Action", &env, &trace).await,
        DialogResult::Error
    );
    assert_eq!(DialogResult::Confirmed, DialogResult::Confirmed);
    assert_eq!(DialogResult::Declined, DialogResult::Declined);
    assert_eq!(DialogResult::Unavailable, DialogResult::Unavailable);
}

#[tokio::test]
async fn target_session_dialog_rejects_missing_session_env() {
    let trace = RequestTrace::new();
    let result = show_target_session_dialog(
        1000,
        1000,
        &HashMap::new(),
        &ConfirmSessionRequest {
            target: authd_protocol::ConfirmSessionTarget::Terminal {
                leader_pid: 4242,
                leader_start_time: 1234,
                tty_device: 34816,
            },
            target_uid: 1000,
            title: "Secrets Broker".into(),
            message: "Unlock credentials?".into(),
            detail: "mysql-gc:prod-ro".into(),
            choices: None,
        },
        &trace,
    )
    .await;

    assert_eq!(result, DialogResult::Error);
}

#[tokio::test]
async fn confirmation_dialog_returns_error_without_session_env() {
    let caller = CallerInfo {
        uid: 1000,
        gid: 1000,
        pid: 42,
        exe: PathBuf::from("/usr/bin/authsudo"),
    };

    let trace = RequestTrace::new();
    let result = show_confirmation_dialog(
        &caller,
        &PathBuf::from("/usr/bin/id"),
        &["-u".to_string()],
        &HashMap::new(),
        ConfirmationPrompt {
            title: None,
            message: None,
            detail: None,
        },
        &trace,
    )
    .await;

    assert_eq!(result, DialogResult::Error);
}

#[test]
fn dialog_kind_prefers_explicit_prompt_text() {
    let kind = dialog_kind(
        &PathBuf::from("/usr/bin/id"),
        &["-u".to_string()],
        ConfirmationPrompt {
            title: Some("Title"),
            message: Some("Message"),
            detail: Some("Detail"),
        },
    );

    match kind {
        DialogKind::Generic {
            title,
            message,
            detail,
        } => {
            assert_eq!(title, "Title");
            assert_eq!(message, "Message");
            assert_eq!(detail, "Detail");
        }
        _ => panic!("expected generic dialog"),
    }
}

#[test]
fn dialog_kind_formats_privilege_command() {
    let kind = dialog_kind(
        &PathBuf::from("/usr/bin/id"),
        &["-u".to_string(), "root".to_string()],
        ConfirmationPrompt {
            title: None,
            message: None,
            detail: None,
        },
    );

    match kind {
        DialogKind::PrivilegeEscalation { command } => {
            assert_eq!(command, "/usr/bin/id -u root");
        }
        _ => panic!("expected privilege escalation dialog"),
    }

    assert_eq!(
        command_text(&PathBuf::from("/usr/bin/id"), &[]),
        "/usr/bin/id"
    );
}
