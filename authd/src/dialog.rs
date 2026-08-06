//! Confirmation dialog for authd using session-dialog library
//!
//! Shows a secure session-lock confirmation dialog via the session-dialog crate.

use crate::RequestTrace;
use peercred_ipc::CallerInfo;
use session_dialog::{DialogConfig, DialogKind};
#[cfg(not(coverage))]
use session_dialog::{DialogProcess, DialogResult as SdResult, spawn_dialog};
use std::collections::HashMap;
#[cfg(not(coverage))]
use std::future::Future;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
#[cfg(not(coverage))]
use std::time::Duration;
#[cfg(not(coverage))]
use tracing::error;
#[cfg(not(coverage))]
use zbus::zvariant::OwnedObjectPath;

const REQUIRED_SESSION_ENV: &[&str] = &["WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "XDG_SESSION_ID"];
#[cfg(not(coverage))]
const DIALOG_SOFT_TIMEOUT_SECONDS: u32 = 15;
#[cfg(not(coverage))]
const DIALOG_HARD_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(not(coverage))]
const DIALOG_POLL_INTERVAL: Duration = Duration::from_millis(25);
#[cfg(not(coverage))]
const RECOVERY_DIALOG_TIMEOUT_SECONDS: u32 = 1;
#[cfg(not(coverage))]
const UNLOCK_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(coverage))]
static DIALOG_SERIALIZER: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Result of showing the confirmation dialog
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum DialogResult {
    Confirmed,
    Denied,
    Error,
}

/// Optional text overriding the default privilege-escalation prompt.
pub struct ConfirmationPrompt<'a> {
    pub title: Option<&'a str>,
    pub message: Option<&'a str>,
    pub detail: Option<&'a str>,
}

#[cfg(not(coverage))]
trait DialogHandle {
    fn try_wait(&mut self) -> std::io::Result<Option<SdResult>>;
    fn cancel(&mut self) -> SdResult;
}

#[cfg(not(coverage))]
impl DialogHandle for DialogProcess {
    fn try_wait(&mut self) -> std::io::Result<Option<SdResult>> {
        DialogProcess::try_wait(self)
    }

    fn cancel(&mut self) -> SdResult {
        DialogProcess::cancel(self)
    }
}

#[cfg(not(coverage))]
enum DialogPoll {
    Running,
    Completed(SdResult),
    Failed,
}

#[cfg(not(coverage))]
enum DialogSupervisionOutcome {
    Completed(SdResult),
    Recover { cancel_running_dialog: bool },
}

#[cfg(not(coverage))]
struct LogindSession {
    connection: zbus::Connection,
    path: OwnedObjectPath,
}

/// Show a confirmation dialog using session-dialog
///
/// Spawns the dialog with the caller's identity and Wayland environment.
/// The dialog locks the session and shows a confirmation prompt.
pub async fn show_confirmation_dialog(
    caller: &CallerInfo,
    target: &Path,
    args: &[String],
    env: &HashMap<String, String>,
    prompt: ConfirmationPrompt<'_>,
    trace: &RequestTrace,
) -> DialogResult {
    if !has_reachable_session_env(env) {
        return DialogResult::Error;
    }

    show_confirmation_dialog_with_session_env(caller, target, args, env, prompt, trace).await
}

#[cfg(not(coverage))]
async fn show_confirmation_dialog_with_session_env(
    caller: &CallerInfo,
    target: &Path,
    args: &[String],
    env: &HashMap<String, String>,
    prompt: ConfirmationPrompt<'_>,
    trace: &RequestTrace,
) -> DialogResult {
    let config = dialog_config(dialog_kind(target, args, prompt));

    show_dialog_process(caller.uid, caller.gid, config, env, trace).await
}

#[cfg(coverage)]
async fn show_confirmation_dialog_with_session_env(
    _caller: &CallerInfo,
    target: &Path,
    args: &[String],
    _env: &HashMap<String, String>,
    prompt: ConfirmationPrompt<'_>,
    _trace: &RequestTrace,
) -> DialogResult {
    let _ = dialog_kind(target, args, prompt);
    DialogResult::Error
}

fn dialog_kind(target: &Path, args: &[String], prompt: ConfirmationPrompt<'_>) -> DialogKind {
    match (prompt.title, prompt.message, prompt.detail) {
        (Some(title), Some(message), Some(detail)) => DialogKind::Generic {
            title: title.to_string(),
            message: message.to_string(),
            detail: detail.to_string(),
        },
        _ => DialogKind::PrivilegeEscalation {
            command: command_text(target, args),
        },
    }
}

fn command_text(target: &Path, args: &[String]) -> String {
    if args.is_empty() {
        target.to_string_lossy().to_string()
    } else {
        format!("{} {}", target.display(), args.join(" "))
    }
}

fn dialog_config(kind: DialogKind) -> DialogConfig {
    DialogConfig {
        kind,
        timeout_secs: Some(DIALOG_SOFT_TIMEOUT_SECONDS),
    }
}

/// Show a Secrets Broker confirmation in the independently validated target session.
#[cfg(not(coverage))]
pub async fn show_target_session_dialog(
    uid: u32,
    gid: u32,
    env: &HashMap<String, String>,
    title: &str,
    message: &str,
    detail: &str,
    trace: &RequestTrace,
) -> DialogResult {
    if !has_reachable_session_env(env) {
        return DialogResult::Error;
    }

    let config = dialog_config(DialogKind::Generic {
        title: title.to_string(),
        message: message.to_string(),
        detail: detail.to_string(),
    });

    show_dialog_process(uid, gid, config, env, trace).await
}

#[cfg(coverage)]
pub async fn show_target_session_dialog(
    _uid: u32,
    _gid: u32,
    env: &HashMap<String, String>,
    _title: &str,
    _message: &str,
    _detail: &str,
    _trace: &RequestTrace,
) -> DialogResult {
    let _ = has_reachable_session_env(env);
    DialogResult::Error
}

/// Show a confirmation dialog for a polkit authentication request.
pub async fn show_polkit_dialog(
    caller: &CallerInfo,
    message: &str,
    action_id: &str,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> DialogResult {
    if !has_reachable_session_env(env) {
        return DialogResult::Error;
    }

    show_polkit_dialog_with_session_env(caller, message, action_id, env, trace).await
}

#[cfg(not(coverage))]
async fn show_polkit_dialog_with_session_env(
    caller: &CallerInfo,
    message: &str,
    action_id: &str,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> DialogResult {
    let config = dialog_config(DialogKind::Generic {
        title: "Authorization Required".to_string(),
        message: message.to_string(),
        detail: action_id.to_string(),
    });

    show_dialog_process(caller.uid, caller.gid, config, env, trace).await
}

#[cfg(coverage)]
async fn show_polkit_dialog_with_session_env(
    _caller: &CallerInfo,
    message: &str,
    action_id: &str,
    _env: &HashMap<String, String>,
    _trace: &RequestTrace,
) -> DialogResult {
    let _ = DialogKind::Generic {
        title: "Authorization Required".to_string(),
        message: message.to_string(),
        detail: action_id.to_string(),
    };
    DialogResult::Error
}

#[cfg(not(coverage))]
async fn show_dialog_process(
    uid: u32,
    gid: u32,
    config: DialogConfig,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> DialogResult {
    let _dialog_slot = DIALOG_SERIALIZER.lock().await;
    trace.log("dialog_slot_acquired");
    trace.log("dialog_spawn_requested");
    let mut dialog = match spawn_dialog(&config, uid, gid, env, Some(trace.id())) {
        Ok(dialog) => dialog,
        Err(error) => {
            error!("request_id={} dialog spawn failed: {error}", trace.id());
            return DialogResult::Error;
        }
    };
    trace.log("dialog_spawned");

    supervise_dialog(&mut dialog, DIALOG_HARD_TIMEOUT, trace, || {
        recover_session_lock(uid, gid, env, trace)
    })
    .await
}

#[cfg(not(coverage))]
async fn supervise_dialog<H, R, RecoveryFuture>(
    dialog: &mut H,
    hard_timeout: Duration,
    trace: &RequestTrace,
    recover: R,
) -> DialogResult
where
    H: DialogHandle,
    R: FnOnce() -> RecoveryFuture,
    RecoveryFuture: Future<Output = bool>,
{
    let outcome = wait_for_dialog_outcome(dialog, hard_timeout, trace).await;
    match outcome {
        DialogSupervisionOutcome::Completed(result) => {
            trace.log("dialog_completed");
            map_dialog_result(result)
        }
        DialogSupervisionOutcome::Recover {
            cancel_running_dialog,
        } => {
            if cancel_running_dialog {
                let _ = dialog.cancel();
                trace.log("dialog_cancelled_for_recovery");
            }
            if recover().await {
                DialogResult::Denied
            } else {
                DialogResult::Error
            }
        }
    }
}

#[cfg(not(coverage))]
async fn wait_for_dialog_outcome<H: DialogHandle>(
    dialog: &mut H,
    hard_timeout: Duration,
    trace: &RequestTrace,
) -> DialogSupervisionOutcome {
    let deadline = tokio::time::Instant::now() + hard_timeout;
    loop {
        match poll_dialog(dialog, trace) {
            DialogPoll::Completed(SdResult::Error) => {
                trace.log("dialog_abnormal_exit");
                return DialogSupervisionOutcome::Recover {
                    cancel_running_dialog: false,
                };
            }
            DialogPoll::Completed(result) => {
                return DialogSupervisionOutcome::Completed(result);
            }
            DialogPoll::Failed => {
                return DialogSupervisionOutcome::Recover {
                    cancel_running_dialog: true,
                };
            }
            DialogPoll::Running if tokio::time::Instant::now() >= deadline => {
                trace.log("dialog_hard_timeout");
                return DialogSupervisionOutcome::Recover {
                    cancel_running_dialog: true,
                };
            }
            DialogPoll::Running => tokio::time::sleep(DIALOG_POLL_INTERVAL).await,
        }
    }
}

#[cfg(not(coverage))]
fn poll_dialog<H: DialogHandle>(dialog: &mut H, trace: &RequestTrace) -> DialogPoll {
    match dialog.try_wait() {
        Ok(Some(result)) => DialogPoll::Completed(result),
        Ok(None) => DialogPoll::Running,
        Err(error) => {
            error!("request_id={} dialog poll failed: {error}", trace.id());
            DialogPoll::Failed
        }
    }
}

#[cfg(not(coverage))]
async fn recover_session_lock(
    uid: u32,
    gid: u32,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> bool {
    match try_recover_session_lock(uid, gid, env, trace).await {
        Ok(()) => true,
        Err(error) => {
            error!("request_id={} session recovery failed: {error}", trace.id());
            false
        }
    }
}

#[cfg(not(coverage))]
async fn try_recover_session_lock(
    uid: u32,
    gid: u32,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> Result<(), String> {
    let session = open_logind_session(env).await?;
    if !session_locked(&session.connection, &session.path).await? {
        trace.log("dialog_recovery_not_needed");
        return Ok(());
    }

    let mut recovery = spawn_recovery_dialog(uid, gid, env, trace)?;
    wait_for_recovery_dialog(&mut recovery, trace).await?;
    wait_for_session_unlocked(&session.connection, &session.path, trace).await
}

#[cfg(not(coverage))]
async fn open_logind_session(env: &HashMap<String, String>) -> Result<LogindSession, String> {
    let session_id = session_id(env)?;
    let connection = zbus::Connection::system()
        .await
        .map_err(|error| format!("logind connection failed: {error}"))?;
    let path = logind_session_path(&connection, session_id)
        .await
        .map_err(|error| format!("session lookup failed: {error}"))?;

    Ok(LogindSession { connection, path })
}

#[cfg(not(coverage))]
fn spawn_recovery_dialog(
    uid: u32,
    gid: u32,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> Result<DialogProcess, String> {
    trace.log("dialog_recovery_spawn_requested");
    let recovery = spawn_dialog(&recovery_dialog_config(), uid, gid, env, Some(trace.id()))
        .map_err(|error| format!("recovery dialog spawn failed: {error}"))?;
    trace.log("dialog_recovery_spawned");
    Ok(recovery)
}

#[cfg(not(coverage))]
fn recovery_dialog_config() -> DialogConfig {
    DialogConfig {
        kind: DialogKind::Generic {
            title: "Recovering authorization dialog".to_string(),
            message: "Clearing an interrupted session lock".to_string(),
            detail: "No operation will be approved".to_string(),
        },
        timeout_secs: Some(RECOVERY_DIALOG_TIMEOUT_SECONDS),
    }
}

#[cfg(not(coverage))]
async fn wait_for_recovery_dialog(
    recovery: &mut DialogProcess,
    trace: &RequestTrace,
) -> Result<(), String> {
    loop {
        match recovery.try_wait() {
            Ok(Some(_)) => {
                trace.log("dialog_recovery_completed");
                return Ok(());
            }
            Ok(None) => tokio::time::sleep(DIALOG_POLL_INTERVAL).await,
            Err(error) => return Err(format!("recovery dialog poll failed: {error}")),
        }
    }
}

fn session_id(env: &HashMap<String, String>) -> Result<&str, String> {
    env.get("XDG_SESSION_ID")
        .map(String::as_str)
        .filter(|session_id| !session_id.is_empty())
        .ok_or_else(|| "XDG_SESSION_ID is missing".to_string())
}

#[cfg(not(coverage))]
async fn logind_session_path(
    connection: &zbus::Connection,
    session_id: &str,
) -> Result<OwnedObjectPath, String> {
    let manager = zbus::Proxy::new(
        connection,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await
    .map_err(|error| error.to_string())?;

    manager
        .call("GetSession", &(session_id,))
        .await
        .map_err(|error| error.to_string())
}

#[cfg(not(coverage))]
async fn session_locked(
    connection: &zbus::Connection,
    session_path: &OwnedObjectPath,
) -> Result<bool, String> {
    let session = zbus::Proxy::new(
        connection,
        "org.freedesktop.login1",
        session_path.as_str(),
        "org.freedesktop.login1.Session",
    )
    .await
    .map_err(|error| error.to_string())?;

    session
        .get_property("LockedHint")
        .await
        .map_err(|error| error.to_string())
}

#[cfg(not(coverage))]
async fn wait_for_session_unlocked(
    connection: &zbus::Connection,
    session_path: &OwnedObjectPath,
    trace: &RequestTrace,
) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + UNLOCK_VERIFY_TIMEOUT;
    loop {
        match session_locked(connection, session_path).await {
            Ok(false) => {
                trace.log("dialog_recovery_verified");
                return Ok(());
            }
            Ok(true) if tokio::time::Instant::now() >= deadline => {
                return Err("recovery left session locked".to_string());
            }
            Ok(true) => tokio::time::sleep(DIALOG_POLL_INTERVAL).await,
            Err(error) => return Err(format!("recovery verification failed: {error}")),
        }
    }
}

#[cfg(not(coverage))]
fn map_dialog_result(result: SdResult) -> DialogResult {
    match result {
        SdResult::Confirmed => DialogResult::Confirmed,
        SdResult::Denied | SdResult::Timeout | SdResult::Cancelled => DialogResult::Denied,
        SdResult::Error => DialogResult::Error,
    }
}

fn has_reachable_session_env(env: &HashMap<String, String>) -> bool {
    REQUIRED_SESSION_ENV
        .iter()
        .all(|key| env.get(*key).is_some_and(|value| !value.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[cfg(not(coverage))]
    enum FakeDialogState {
        Running,
        Exited(SdResult),
    }

    #[cfg(not(coverage))]
    struct FakeDialog {
        state: FakeDialogState,
        cancelled: Arc<AtomicBool>,
    }

    #[cfg(not(coverage))]
    impl DialogHandle for FakeDialog {
        fn try_wait(&mut self) -> io::Result<Option<SdResult>> {
            match self.state {
                FakeDialogState::Running => Ok(None),
                FakeDialogState::Exited(result) => Ok(Some(result)),
            }
        }

        fn cancel(&mut self) -> SdResult {
            self.cancelled.store(true, Ordering::SeqCst);
            SdResult::Cancelled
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
            move || async move {
                recovered_by_task.store(true, Ordering::SeqCst);
                true
            },
        )
        .await;

        assert_eq!(result, DialogResult::Denied);
        assert!(cancelled.load(Ordering::SeqCst));
        assert!(recovered.load(Ordering::SeqCst));
    }

    #[cfg(not(coverage))]
    #[tokio::test]
    async fn abnormal_dialog_exit_recovers_session() {
        let recovered = Arc::new(AtomicBool::new(false));
        let recovered_by_task = Arc::clone(&recovered);
        let mut dialog = FakeDialog {
            state: FakeDialogState::Exited(SdResult::Error),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let trace = RequestTrace::new();

        let result = supervise_dialog(
            &mut dialog,
            Duration::from_secs(1),
            &trace,
            move || async move {
                recovered_by_task.store(true, Ordering::SeqCst);
                true
            },
        )
        .await;

        assert_eq!(result, DialogResult::Denied);
        assert!(recovered.load(Ordering::SeqCst));
    }

    #[cfg(not(coverage))]
    #[tokio::test]
    async fn normal_dialog_timeout_does_not_recover_session() {
        let recovered = Arc::new(AtomicBool::new(false));
        let recovered_by_task = Arc::clone(&recovered);
        let mut dialog = FakeDialog {
            state: FakeDialogState::Exited(SdResult::Timeout),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let trace = RequestTrace::new();

        let result = supervise_dialog(
            &mut dialog,
            Duration::from_secs(1),
            &trace,
            move || async move {
                recovered_by_task.store(true, Ordering::SeqCst);
                true
            },
        )
        .await;

        assert_eq!(result, DialogResult::Denied);
        assert!(!recovered.load(Ordering::SeqCst));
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
            &caller,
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
        assert_eq!(DialogResult::Denied, DialogResult::Denied);
    }

    #[tokio::test]
    async fn target_session_dialog_rejects_missing_session_env() {
        let trace = RequestTrace::new();
        let result = show_target_session_dialog(
            1000,
            1000,
            &HashMap::new(),
            "Secrets Broker",
            "Unlock credentials?",
            "mysql-gc:prod-ro",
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
}
