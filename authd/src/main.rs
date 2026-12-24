mod dialog;
#[cfg(not(coverage))]
mod display;
mod pi_sessions;
mod polkit;
mod session;

use authd_policy::{PolicyDecision, PolicyEngine};
use authd_protocol::{
    AuthRequest, AuthResponse, ConfirmSessionChoices, ConfirmSessionRequest, ConfirmSessionResponse,
};
#[cfg(not(coverage))]
use authd_protocol::{
    DaemonRequest, PiGrantAction, PiGrantReply, PolkitReply, PolkitRequest, SOCKET_PATH,
};
#[cfg(not(coverage))]
use dialog::{ConfirmationPrompt, show_confirmation_dialog, show_polkit_dialog};
use dialog::{DialogResult, show_target_session_dialog};
#[cfg(coverage)]
use peercred_ipc::CallerInfo;
#[cfg(not(coverage))]
use peercred_ipc::{CallerInfo, Connection, ConnectionReader, ConnectionWriter, IpcError, Server};
use session::{ValidatedSession, validate_confirm_session};
use std::collections::HashMap;
#[cfg(not(coverage))]
use std::future::Future;
use std::path::Path;
#[cfg(not(coverage))]
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
#[cfg(not(coverage))]
use tracing::{error, info};
#[cfg(not(coverage))]
use zbus::zvariant::Value;

#[cfg(not(coverage))]
const PK_SERVICE: &str = "org.freedesktop.PolicyKit1";
#[cfg(not(coverage))]
const PK_AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
#[cfg(not(coverage))]
const PK_AUTHORITY_IFACE: &str = "org.freedesktop.PolicyKit1.Authority";

const SECRETS_BROKER_EXECUTABLE: &str = "/usr/bin/secrets-broker";

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

struct RequestTrace {
    id: String,
    started_at: Instant,
}

impl RequestTrace {
    fn new() -> Self {
        let sequence = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            id: format!("{}-{sequence}", std::process::id()),
            started_at: Instant::now(),
        }
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn log(&self, stage: &str) {
        #[cfg(not(coverage))]
        info!(
            "request_id={} elapsed_ms={} stage={}",
            self.id,
            self.started_at.elapsed().as_millis(),
            stage
        );
        #[cfg(coverage)]
        let _ = stage;
    }
}

struct AppState {
    policy: PolicyEngine,
    /// System-bus connection used to assert polkit authentication responses.
    #[cfg(not(coverage))]
    bus: zbus::Connection,
    /// authsudo questions for attested Pi sessions go to Pi Desktop.
    #[cfg(not(coverage))]
    pi_sessions: Option<Arc<pi_sessions::PiSessions>>,
}

#[cfg(not(coverage))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // Load policies
    let mut policy = PolicyEngine::new();
    if let Err(e) = policy.load() {
        error!("failed to load policies: {}", e);
    }

    let bus = zbus::Connection::system()
        .await
        .map_err(|e| anyhow::anyhow!("connect system bus: {e}"))?;

    let pi_sessions = pi_sessions::PiSessions::load(
        Path::new(pi_sessions::CONFIG_PATH),
        pi_sessions::STATE_PATH.into(),
    )?
    .map(Arc::new);
    info!(
        "pi session approval: {}",
        if pi_sessions.is_some() { "on" } else { "off" }
    );
    let state = Arc::new(AppState {
        policy,
        bus,
        pi_sessions,
    });

    let socket_path = std::env::var("AUTHD_SOCKET").unwrap_or_else(|_| SOCKET_PATH.to_string());
    let server = Server::bind(&socket_path)?;
    info!("authd listening on {}", socket_path);

    loop {
        match server.accept().await {
            Ok((conn, caller)) => {
                let state = Arc::clone(&state);
                tokio::spawn(handle_connection(conn, caller, state));
            }
            Err(e) => {
                error!("accept error: {}", e);
            }
        }
    }
}

#[cfg(coverage)]
fn main() {}

#[cfg(not(coverage))]
async fn handle_connection(conn: Connection, caller: CallerInfo, state: Arc<AppState>) {
    let trace = RequestTrace::new();
    trace.log("connection_accepted");
    info!(
        "request_id={} caller_uid={} caller_pid={} caller_exe={:?}",
        trace.id(),
        caller.uid,
        caller.pid,
        caller.exe
    );

    let (mut reader, mut writer) = conn.split();
    let Some(request) = read_daemon_request(&mut reader, &mut writer, &trace).await else {
        return;
    };
    trace.log("request_decoded");

    trace.log("operation_started");
    match request {
        DaemonRequest::Exec(request) => {
            let response = process_request(&caller, &request, &state, &trace);
            complete_response(reader, writer, response, &trace).await;
        }
        DaemonRequest::Polkit(request) => {
            let response = handle_polkit(&caller, &request, &state, &trace);
            complete_response(reader, writer, response, &trace).await;
        }
        DaemonRequest::ConfirmSession(request) => {
            let response = confirm_session_response(&caller, &request, &trace);
            complete_response(reader, writer, response, &trace).await;
        }
        DaemonRequest::PiConfirm => {
            let response = headless_confirmation(&caller, &state);
            complete_response(reader, writer, response, &trace).await;
        }
        DaemonRequest::PiGrant(root, action) => {
            let response = pi_grant_response(&caller, root, action, &state);
            complete_response(reader, writer, response, &trace).await;
        }
        DaemonRequest::PolkitConfirm(question) => {
            let response = polkit::confirm(&caller, &question, &trace);
            complete_response(reader, writer, response, &trace).await;
        }
    }
}

#[cfg(not(coverage))]
async fn headless_confirmation(caller: &CallerInfo, state: &AppState) -> AuthResponse {
    let Some(sessions) = state.pi_sessions.clone() else {
        return AuthResponse::ConfirmationUnavailable;
    };
    let pid = caller.pid;
    if !is_authsudo(caller) {
        return AuthResponse::ConfirmationDeclined;
    }
    let Ok(command) = authsudo_command_line(pid) else {
        return AuthResponse::ConfirmationUnavailable;
    };
    tokio::task::spawn_blocking(move || sessions.confirm_headless(pid, &command))
        .await
        .unwrap_or(AuthResponse::ConfirmationUnavailable)
}

#[cfg(not(coverage))]
async fn pi_grant_response(
    caller: &CallerInfo,
    root: String,
    action: PiGrantAction,
    state: &AppState,
) -> PiGrantReply {
    let Some(sessions) = state.pi_sessions.clone() else {
        return PiGrantReply::Unavailable;
    };
    let (uid, pid) = (caller.uid, caller.pid);
    let task = tokio::task::spawn_blocking(move || sessions.manage(uid, pid, &root, action));
    match task.await {
        Ok(Ok(granted)) => PiGrantReply::State(granted),
        Ok(Err(error)) => PiGrantReply::Error(error.to_string()),
        Err(error) => {
            error!("authsudo grant operation failed: {error}");
            PiGrantReply::Error("authsudo grant operation failed".into())
        }
    }
}

#[cfg(not(coverage))]
async fn read_daemon_request(
    reader: &mut ConnectionReader,
    writer: &mut ConnectionWriter,
    trace: &RequestTrace,
) -> Option<DaemonRequest> {
    match reader.read().await {
        Ok(request) => Some(request),
        Err(error) => {
            error!("request_id={} invalid request: {}", trace.id(), error);
            let response = AuthResponse::Error {
                message: "invalid request".into(),
            };
            let _ = writer.write(&response).await;
            None
        }
    }
}

#[cfg(not(coverage))]
enum ResponseCompletion<T> {
    Connected(T),
    Disconnected(T),
}

#[cfg(not(coverage))]
async fn complete_response<T>(
    mut reader: ConnectionReader,
    mut writer: ConnectionWriter,
    response: impl Future<Output = T>,
    trace: &RequestTrace,
) where
    T: serde::Serialize,
{
    match await_response_or_disconnect(&mut reader, response).await {
        Ok(ResponseCompletion::Connected(response)) => {
            trace.log("operation_completed");
            let stage = if writer.write(&response).await.is_ok() {
                "response_written"
            } else {
                "response_write_failed"
            };
            trace.log(stage);
        }
        Ok(ResponseCompletion::Disconnected(_)) => {
            trace.log("caller_disconnected");
            trace.log("operation_completed");
        }
        Err(error) => log_disconnect_monitor_error(trace, error),
    }
}

#[cfg(not(coverage))]
fn log_disconnect_monitor_error(trace: &RequestTrace, error: IpcError) {
    error!(
        "request_id={} disconnect monitoring failed: {}",
        trace.id(),
        error
    );
}

#[cfg(not(coverage))]
async fn await_response_or_disconnect<T>(
    reader: &mut ConnectionReader,
    response: impl Future<Output = T>,
) -> Result<ResponseCompletion<T>, IpcError> {
    tokio::pin!(response);
    tokio::select! {
        biased;
        disconnect = reader.wait_for_disconnect() => match disconnect {
            Ok(()) => Ok(ResponseCompletion::Disconnected(response.await)),
            Err(error) => {
                let _ = response.await;
                Err(error)
            }
        },
        response = &mut response => Ok(ResponseCompletion::Connected(response)),
    }
}

/// Handle a polkit `BeginAuthentication` forwarded by `authd-polkit-agent`:
/// confirm with the user, then assert the response to polkitd over the system bus.
#[cfg(not(coverage))]
async fn handle_polkit(
    caller: &CallerInfo,
    request: &PolkitRequest,
    state: &AppState,
    trace: &RequestTrace,
) -> PolkitReply {
    info!(
        "polkit request: action={} uid={} agent_uid={}",
        request.action_id, request.uid, caller.uid
    );

    match show_polkit_dialog(
        (caller.uid, caller.gid),
        &request.message,
        &request.action_id,
        &request.env,
        trace,
    )
    .await
    {
        DialogResult::Confirmed => match assert_polkit_response(state, request).await {
            Ok(()) => {
                info!("polkit response asserted for {}", request.action_id);
                PolkitReply::Allowed
            }
            Err(e) => {
                error!("polkit response failed: {e}");
                PolkitReply::Error { message: e }
            }
        },
        DialogResult::Declined | DialogResult::Unavailable => PolkitReply::Denied,
        DialogResult::Error | DialogResult::Selected(_) => PolkitReply::Error {
            message: "failed to show confirmation dialog".into(),
        },
    }
}

/// Assert `AuthenticationAgentResponse2(uid, cookie, unix-user:uid)` to polkitd.
/// Trusted because authd runs as root.
#[cfg(not(coverage))]
async fn assert_polkit_response(state: &AppState, request: &PolkitRequest) -> Result<(), String> {
    let mut attrs: HashMap<&str, Value> = HashMap::new();
    attrs.insert("uid", Value::from(request.uid));
    let identity = ("unix-user", attrs);

    state
        .bus
        .call_method(
            Some(PK_SERVICE),
            PK_AUTHORITY_PATH,
            Some(PK_AUTHORITY_IFACE),
            "AuthenticationAgentResponse2",
            &(request.uid, request.cookie.as_str(), identity),
        )
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

#[cfg(not(coverage))]
async fn process_request(
    caller: &CallerInfo,
    request: &AuthRequest,
    state: &AppState,
    trace: &RequestTrace,
) -> AuthResponse {
    info!("request_id={} auth target={:?}", trace.id(), request.target);
    if request.confirm_only
        && let Some(response) = pi_response(caller, request, state, trace).await
    {
        return response;
    }
    if request.confirm_only && is_trusted_confirm_consumer(caller) {
        return confirmation_response(caller, request, trace).await;
    }

    if let Some(response) = policy_response(caller, request, state, trace).await {
        return response;
    }

    if request.confirm_only {
        return AuthResponse::Success { pid: 0 };
    }

    match spawn_process(request).await {
        Ok(pid) => AuthResponse::Success { pid },
        Err(e) => AuthResponse::Error { message: e },
    }
}

async fn confirm_session_response(
    caller: &CallerInfo,
    request: &ConfirmSessionRequest,
    trace: &RequestTrace,
) -> ConfirmSessionResponse {
    if let Err(response) = require_secrets_broker_caller(caller) {
        return response;
    }
    if let Some(choices) = &request.choices
        && let Err(message) = choices.validate()
    {
        return ConfirmSessionResponse::Error {
            message: message.into(),
        };
    }
    let session = match read_validated_confirm_session(request) {
        Ok(session) => session,
        Err(response) => return response,
    };
    show_confirm_session_dialog(&session, request, trace).await
}

fn require_secrets_broker_caller(caller: &CallerInfo) -> Result<(), ConfirmSessionResponse> {
    if is_secrets_broker(caller) {
        Ok(())
    } else {
        Err(ConfirmSessionResponse::Denied {
            reason: "caller is not the trusted Secrets Broker".into(),
        })
    }
}

fn read_validated_confirm_session(
    request: &ConfirmSessionRequest,
) -> Result<ValidatedSession, ConfirmSessionResponse> {
    validate_confirm_session(request).map_err(|error| {
        eprintln!("authd: ConfirmSession validation failed: {error}");
        ConfirmSessionResponse::Denied {
            reason: error.to_string(),
        }
    })
}

async fn show_confirm_session_dialog(
    session: &ValidatedSession,
    request: &ConfirmSessionRequest,
    trace: &RequestTrace,
) -> ConfirmSessionResponse {
    let result =
        show_target_session_dialog(session.uid, session.gid, &session.env, request, trace).await;
    match &request.choices {
        Some(choices) => confirm_session_choice_response(result, choices),
        None => confirm_session_dialog_response(result),
    }
}

fn confirm_session_choice_response(
    result: DialogResult,
    choices: &ConfirmSessionChoices,
) -> ConfirmSessionResponse {
    match result {
        DialogResult::Selected(id)
            if choices.decisions.iter().any(|decision| decision.id == id) =>
        {
            ConfirmSessionResponse::Selected { decision_id: id }
        }
        DialogResult::Declined => ConfirmSessionResponse::Declined,
        DialogResult::Unavailable => ConfirmSessionResponse::Unavailable,
        _ => ConfirmSessionResponse::Error {
            message: "failed to show target-session choice dialog or invalid selection".into(),
        },
    }
}

fn confirm_session_dialog_response(result: DialogResult) -> ConfirmSessionResponse {
    match result {
        DialogResult::Confirmed => ConfirmSessionResponse::Confirmed,
        DialogResult::Declined | DialogResult::Unavailable => ConfirmSessionResponse::Denied {
            reason: "user denied confirmation".into(),
        },
        DialogResult::Error | DialogResult::Selected(_) => ConfirmSessionResponse::Error {
            message: "failed to show target-session confirmation dialog".into(),
        },
    }
}

fn is_trusted_confirm_consumer(caller: &CallerInfo) -> bool {
    is_secrets_broker(caller)
        || caller
            .exe
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| matches!(name, "authsudo" | "config-guard"))
}

fn is_authsudo(caller: &CallerInfo) -> bool {
    caller.exe.file_name().and_then(|name| name.to_str()) == Some("authsudo")
}

/// Config Guard runs as root; only then may it name the process a question is about.
fn is_config_guard(caller: &CallerInfo) -> bool {
    caller.uid == 0 && caller.exe.file_name().and_then(|name| name.to_str()) == Some("config-guard")
}

/// Pi Desktop's answer to an authsudo or Config Guard confirmation; `None` keeps the
/// session-lock dialog.
#[cfg(not(coverage))]
async fn pi_response(
    caller: &CallerInfo,
    request: &AuthRequest,
    state: &AppState,
    trace: &RequestTrace,
) -> Option<AuthResponse> {
    if is_authsudo(caller) {
        return pi_session_response(caller, state, trace).await;
    }
    if is_config_guard(caller) {
        return pi_access_response(request, state, trace).await;
    }
    None
}

#[cfg(not(coverage))]
async fn pi_access_response(
    request: &AuthRequest,
    state: &AppState,
    trace: &RequestTrace,
) -> Option<AuthResponse> {
    let sessions = Arc::clone(state.pi_sessions.as_ref()?);
    let process = request.prompt_process?;
    let (program, args) = (request.target.clone(), request.args.clone());
    let response =
        tokio::task::spawn_blocking(move || sessions.confirm_access(process, &program, &args))
            .await
            .unwrap_or(Some(AuthResponse::ConfirmationUnavailable));
    if response.is_some() {
        trace.log("pi_access_answered");
    }
    response
}

/// Pi Desktop's answer when the authsudo caller runs in an attested Pi session; `None` keeps
/// the session-lock dialog.
#[cfg(not(coverage))]
async fn pi_session_response(
    caller: &CallerInfo,
    state: &AppState,
    trace: &RequestTrace,
) -> Option<AuthResponse> {
    let sessions = Arc::clone(state.pi_sessions.as_ref()?);
    let pid = caller.pid;
    let Ok(command) = authsudo_command_line(pid) else {
        return Some(AuthResponse::ConfirmationUnavailable);
    };
    let response = tokio::task::spawn_blocking(move || sessions.confirm(pid, &command))
        .await
        .unwrap_or(Some(AuthResponse::ConfirmationUnavailable));
    if response.is_some() {
        trace.log("pi_session_answered");
    }
    response
}

/// The authsudo invocation as typed, such as `authsudo -u allison id`.
#[cfg(not(coverage))]
fn authsudo_command_line(pid: u32) -> std::io::Result<String> {
    let bytes = std::fs::read(format!("/proc/{pid}/cmdline"))?;
    let args = bytes
        .split(|byte| *byte == 0)
        .skip(1)
        .filter(|arg| !arg.is_empty())
        .map(String::from_utf8_lossy);
    Ok(std::iter::once("authsudo".into())
        .chain(args)
        .collect::<Vec<_>>()
        .join(" "))
}

fn is_secrets_broker(caller: &CallerInfo) -> bool {
    caller.exe == Path::new(SECRETS_BROKER_EXECUTABLE)
}

async fn policy_response(
    caller: &CallerInfo,
    request: &AuthRequest,
    state: &AppState,
    trace: &RequestTrace,
) -> Option<AuthResponse> {
    let decision = state
        .policy
        .check_with_caller(&request.target, caller.uid, Some(&caller.exe));

    match decision {
        PolicyDecision::Unknown => Some(AuthResponse::UnknownTarget),
        PolicyDecision::Denied(reason) => Some(AuthResponse::Denied { reason }),
        PolicyDecision::AllowImmediate => None,
        PolicyDecision::AllowWithConfirm => confirmation_response(caller, request, trace)
            .await
            .into_error(),
    }
}

#[cfg(not(coverage))]
async fn confirmation_response(
    caller: &CallerInfo,
    request: &AuthRequest,
    trace: &RequestTrace,
) -> AuthResponse {
    let result = show_confirmation_dialog(
        caller,
        &request.target,
        &request.args,
        &request.env,
        ConfirmationPrompt {
            title: request.prompt_title.as_deref(),
            message: request.prompt_message.as_deref(),
            detail: request.prompt_detail.as_deref(),
        },
        trace,
    )
    .await;
    if matches!(result, DialogResult::Confirmed) {
        info!("user confirmed");
    }

    confirmation_dialog_response(result)
}

fn confirmation_dialog_response(result: DialogResult) -> AuthResponse {
    match result {
        DialogResult::Confirmed => AuthResponse::Success { pid: 0 },
        DialogResult::Declined => AuthResponse::ConfirmationDeclined,
        DialogResult::Unavailable => AuthResponse::ConfirmationUnavailable,
        DialogResult::Error | DialogResult::Selected(_) => AuthResponse::Error {
            message: "failed to show confirmation dialog".into(),
        },
    }
}

#[cfg(coverage)]
async fn confirmation_response(
    _caller: &CallerInfo,
    _request: &AuthRequest,
    _trace: &RequestTrace,
) -> AuthResponse {
    AuthResponse::Error {
        message: "confirmation dialog unavailable in coverage build".into(),
    }
}

trait ConfirmationOutcome {
    fn into_error(self) -> Option<AuthResponse>;
}

impl ConfirmationOutcome for AuthResponse {
    fn into_error(self) -> Option<AuthResponse> {
        match self {
            AuthResponse::Success { .. } => None,
            other => Some(other),
        }
    }
}

#[cfg(not(coverage))]
async fn spawn_process(request: &AuthRequest) -> Result<u32, String> {
    use tokio::process::Command;

    let mut cmd = Command::new("systemd-run");
    cmd.args(["--scope", "--quiet", "--collect"]);

    // Pass environment variables (for Wayland access)
    for (key, val) in &request.env {
        cmd.args(["--setenv", &format!("{}={}", key, val)]);
    }

    cmd.arg("--");
    cmd.arg(&request.target);
    cmd.args(&request.args);

    let child = cmd.spawn().map_err(|e| format!("spawn: {}", e))?;
    let pid = child.id().unwrap_or(0);

    // Don't wait for the process to complete
    Ok(pid)
}

#[cfg(test)]
#[path = "main/tests.rs"]
mod tests;
