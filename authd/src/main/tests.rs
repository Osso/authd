use super::*;
#[cfg(coverage)]
use authd_protocol::{AuthRequirement, PolicyRule};
#[cfg(not(coverage))]
use std::io::{Read, Write};
#[cfg(not(coverage))]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
#[cfg(not(coverage))]
use std::sync::Arc;
#[cfg(not(coverage))]
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
#[cfg(not(coverage))]
use std::time::Duration;

#[cfg(not(coverage))]
static SOCKET_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(not(coverage))]
fn unique_socket_path() -> String {
    let id = SOCKET_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!(
        "/tmp/authd-disconnect-test-{}-{id}.sock",
        std::process::id()
    )
}

fn pi_agent_target() -> authd_protocol::ConfirmSessionTarget {
    authd_protocol::ConfirmSessionTarget::Agent {
        name: "Pi".into(),
        executable_rule: authd_protocol::AgentExecutableRule {
            executable_names: vec!["pi".into(), "pi-dev".into()],
            requires_terminal: false,
        },
        pid: 4242,
        start_time: 987_654,
        executable_device: 51,
        executable_inode: 47_145_061,
        terminal: None,
    }
}

#[cfg(not(coverage))]
fn confirm_session_request() -> DaemonRequest {
    DaemonRequest::ConfirmSession(ConfirmSessionRequest {
        target: pi_agent_target(),
        target_uid: 1000,
        title: "Secrets Broker".into(),
        message: "Unlock credentials?".into(),
        detail: "mysql-gc:prod-ro".into(),
        choices: None,
    })
}

#[cfg(not(coverage))]
fn request_until_timeout(socket_path: String) -> std::io::ErrorKind {
    let mut stream = UnixStream::connect(socket_path).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let request = rmp_serde::to_vec(&confirm_session_request()).unwrap();
    stream.write_all(&request).unwrap();

    let mut response = [0u8; 1];
    stream.read(&mut response).unwrap_err().kind()
}

fn caller(exe: &str, uid: u32) -> CallerInfo {
    CallerInfo {
        uid,
        gid: uid,
        pid: 123,
        exe: PathBuf::from(exe),
    }
}

#[cfg(coverage)]
fn request(target: &str) -> AuthRequest {
    AuthRequest {
        target: PathBuf::from(target),
        args: Vec::new(),
        env: HashMap::new(),
        password: String::new(),
        confirm_only: false,
        prompt_title: None,
        prompt_message: None,
        prompt_detail: None,
        prompt_process: None,
    }
}

#[cfg(coverage)]
fn state_with_rule(auth: AuthRequirement) -> AppState {
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        target: PathBuf::from("/usr/bin/id"),
        allow_users: Vec::new(),
        allow_groups: Vec::new(),
        allow_callers: vec![PathBuf::from("/usr/bin/authsudo")],
        auth,
        cache_timeout: 300,
    });
    AppState { policy }
}

#[cfg(not(coverage))]
fn spawn_disconnect_test_server(
    server: Server,
    cleanup_completed: Arc<AtomicBool>,
    cleanup_gate: tokio::sync::oneshot::Receiver<()>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (connection, _) = server.accept().await.unwrap();
        let (mut reader, _writer) = connection.split();
        let _: DaemonRequest = reader.read().await.unwrap();
        let response = async move {
            cleanup_gate.await.unwrap();
            cleanup_completed.store(true, Ordering::SeqCst);
            ConfirmSessionResponse::Denied {
                reason: "cancelled".into(),
            }
        };

        let result = await_response_or_disconnect(&mut reader, response).await;
        assert!(matches!(
            result,
            Ok(ResponseCompletion::Disconnected(
                ConfirmSessionResponse::Denied { .. }
            ))
        ));
    })
}

#[cfg(not(coverage))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_session_disconnect_waits_for_inflight_cleanup() {
    let socket_path = unique_socket_path();
    let server = Server::bind(&socket_path).unwrap();
    let cleanup_completed = Arc::new(AtomicBool::new(false));
    let (finish_cleanup, cleanup_gate) = tokio::sync::oneshot::channel();
    let server_task =
        spawn_disconnect_test_server(server, Arc::clone(&cleanup_completed), cleanup_gate);

    tokio::time::sleep(Duration::from_millis(10)).await;
    let client_path = socket_path.clone();
    let client_task = tokio::task::spawn_blocking(move || request_until_timeout(client_path));

    assert!(matches!(
        client_task.await.unwrap(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert!(!server_task.is_finished());

    finish_cleanup.send(()).unwrap();
    server_task.await.unwrap();
    assert!(cleanup_completed.load(Ordering::SeqCst));
    let _ = std::fs::remove_file(socket_path);
}

#[tokio::test]
async fn confirm_session_rejects_untrusted_consumer() {
    let trace = RequestTrace::new();
    let request = ConfirmSessionRequest {
        target: pi_agent_target(),
        target_uid: 1000,
        title: "Secrets Broker".into(),
        message: "Unlock credentials?".into(),
        detail: "mysql-gc:prod-ro".into(),
        choices: None,
    };

    let response =
        confirm_session_response(&caller("/tmp/secrets-broker", 1000), &request, &trace).await;

    assert!(matches!(response, ConfirmSessionResponse::Denied { .. }));
}

#[tokio::test]
async fn malformed_choices_are_rejected_with_error_before_dialog() {
    let request = ConfirmSessionRequest {
        target: pi_agent_target(),
        target_uid: 1000,
        title: "Secrets Broker".into(),
        message: "Unlock credentials?".into(),
        detail: "mysql-gc:prod-ro".into(),
        choices: Some(ConfirmSessionChoices {
            decisions: vec![],
            deny: 7,
            session_label: None,
        }),
    };
    let response = confirm_session_response(
        &caller("/usr/bin/secrets-broker", 981),
        &request,
        &RequestTrace::new(),
    )
    .await;
    assert_eq!(
        response,
        ConfirmSessionResponse::Error {
            message: "expected two to four confirmation decisions".into()
        }
    );
}

#[test]
fn typed_choices_fail_closed_for_unknown_ids_and_legacy_confirmation() {
    let choices = ConfirmSessionChoices {
        decisions: vec![
            authd_protocol::ConfirmSessionDecision {
                id: 20,
                label: "Allow once".into(),
            },
            authd_protocol::ConfirmSessionDecision {
                id: 30,
                label: "Deny".into(),
            },
        ],
        deny: 30,
        session_label: None,
    };
    assert!(matches!(
        confirm_session_choice_response(DialogResult::Confirmed, &choices),
        ConfirmSessionResponse::Error { .. }
    ));
    assert!(matches!(
        confirm_session_choice_response(DialogResult::Selected(999), &choices),
        ConfirmSessionResponse::Error { .. }
    ));
    assert!(matches!(
        confirm_session_dialog_response(DialogResult::Selected(20)),
        ConfirmSessionResponse::Error { .. }
    ));
}

#[test]
fn trusted_confirm_consumers_are_named_tools() {
    assert!(is_trusted_confirm_consumer(&caller(
        "/usr/bin/authsudo",
        1000
    )));
    assert!(is_trusted_confirm_consumer(&caller(
        "/opt/bin/config-guard",
        1000
    )));
    assert!(is_trusted_confirm_consumer(&caller(
        "/usr/bin/secrets-broker",
        981
    )));
    assert!(!is_trusted_confirm_consumer(&caller(
        "/tmp/secrets-broker",
        1000
    )));
    assert!(!is_trusted_confirm_consumer(&caller("/usr/bin/curl", 1000)));
}

#[test]
fn only_the_root_config_guard_may_name_the_process_of_a_question() {
    assert!(is_config_guard(&caller("/opt/bin/config-guard", 0)));
    assert!(!is_config_guard(&caller("/opt/bin/config-guard", 1000)));
    assert!(!is_config_guard(&caller("/usr/bin/authsudo", 0)));
}

#[test]
fn target_session_dialog_results_map_to_protocol_responses() {
    assert!(matches!(
        confirm_session_dialog_response(DialogResult::Confirmed),
        ConfirmSessionResponse::Confirmed
    ));
    assert!(matches!(
        confirm_session_dialog_response(DialogResult::Declined),
        ConfirmSessionResponse::Denied { .. }
    ));
    assert!(matches!(
        confirm_session_dialog_response(DialogResult::Unavailable),
        ConfirmSessionResponse::Denied { .. }
    ));
    assert!(matches!(
        confirm_session_dialog_response(DialogResult::Error),
        ConfirmSessionResponse::Error { .. }
    ));
}

#[test]
fn exec_confirmation_dialog_results_preserve_provenance() {
    assert!(matches!(
        confirmation_dialog_response(DialogResult::Confirmed),
        AuthResponse::Success { pid: 0 }
    ));
    assert!(matches!(
        confirmation_dialog_response(DialogResult::Declined),
        AuthResponse::ConfirmationDeclined
    ));
    assert!(matches!(
        confirmation_dialog_response(DialogResult::Unavailable),
        AuthResponse::ConfirmationUnavailable
    ));
    assert!(matches!(
        confirmation_dialog_response(DialogResult::Error),
        AuthResponse::Error { .. }
    ));
}

#[cfg(coverage)]
#[tokio::test]
async fn policy_response_maps_terminal_decisions() {
    let trace = RequestTrace::new();
    let unknown = AppState {
        policy: PolicyEngine::new(),
    };
    assert!(matches!(
        policy_response(
            &caller("/usr/bin/authsudo", 1000),
            &request("/usr/bin/none"),
            &unknown,
            &trace,
        )
        .await,
        Some(AuthResponse::UnknownTarget)
    ));

    let deny = state_with_rule(AuthRequirement::Deny);
    assert!(matches!(
        policy_response(
            &caller("/usr/bin/authsudo", 1000),
            &request("/usr/bin/id"),
            &deny,
            &trace,
        )
        .await,
        Some(AuthResponse::Denied { .. })
    ));

    let allow = state_with_rule(AuthRequirement::None);
    assert!(
        policy_response(
            &caller("/usr/bin/authsudo", 1000),
            &request("/usr/bin/id"),
            &allow,
            &trace,
        )
        .await
        .is_none()
    );
}

#[test]
fn success_confirmation_outcome_means_no_error() {
    assert!(AuthResponse::Success { pid: 42 }.into_error().is_none());
    assert!(matches!(
        AuthResponse::Denied {
            reason: "no".into()
        }
        .into_error(),
        Some(AuthResponse::Denied { .. })
    ));
}

#[cfg(coverage)]
#[test]
fn coverage_main_stub_is_callable() {
    main();
}
