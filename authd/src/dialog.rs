//! Confirmation dialog for authd using session-dialog library
//!
//! Shows a secure session-lock confirmation dialog via the session-dialog crate.

use crate::RequestTrace;
#[cfg(not(coverage))]
use crate::display;
#[cfg(not(coverage))]
use authd_protocol::ConfirmSessionChoices;
use authd_protocol::ConfirmSessionRequest;
use peercred_ipc::CallerInfo;
#[cfg(not(coverage))]
use session_dialog::{
    DecisionId, DialogProcess, DialogResult as SdResult, LabeledChoice, SelectionConfig,
    SelectionKind, SelectionProcess, SelectionResult, spawn_dialog, spawn_selection_dialog,
};
use session_dialog::{DialogConfig, DialogKind};
use std::collections::HashMap;
#[cfg(not(coverage))]
use std::future::Future;
#[cfg(not(coverage))]
use std::os::fd::OwnedFd;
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
    Selected(u32),
    Declined,
    Unavailable,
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
    fn try_wait(&mut self) -> std::io::Result<Option<DialogResult>>;
    fn cancel(&mut self);
}

#[cfg(not(coverage))]
impl DialogHandle for DialogProcess {
    fn try_wait(&mut self) -> std::io::Result<Option<DialogResult>> {
        DialogProcess::try_wait(self).map(|result| result.map(map_dialog_result))
    }

    fn cancel(&mut self) {
        DialogProcess::cancel(self);
    }
}

#[cfg(not(coverage))]
impl DialogHandle for SelectionProcess {
    fn try_wait(&mut self) -> std::io::Result<Option<DialogResult>> {
        SelectionProcess::try_wait(self).map(|result| result.map(map_selection_result))
    }

    fn cancel(&mut self) {
        SelectionProcess::cancel(self);
    }
}

#[cfg(not(coverage))]
enum DialogPoll {
    Running,
    Completed(DialogResult),
    Failed,
}

#[cfg(not(coverage))]
enum DialogSupervisionOutcome {
    Completed(DialogResult),
    Recover { cancel_running_dialog: bool },
}

#[cfg(not(coverage))]
struct LogindSession {
    connection: zbus::Connection,
    path: OwnedObjectPath,
}

/// Show a confirmation dialog using session-dialog
///
/// Spawns the dialog with the caller's identity, on the screen session of that user only.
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
    request: &ConfirmSessionRequest,
    trace: &RequestTrace,
) -> DialogResult {
    if !has_reachable_session_env(env) {
        return DialogResult::Error;
    }
    if let Some(choices) = &request.choices {
        let config = selection_config(request, choices);
        return spawn_and_supervise_dialog(uid, gid, env, trace, DialogResult::Error, |display| {
            spawn_selection_dialog(&config, uid, gid, env, Some(display), Some(trace.id()))
        })
        .await;
    }
    let config = dialog_config(DialogKind::Generic {
        title: request.title.clone(),
        message: request.message.clone(),
        detail: request.detail.clone(),
    });
    show_dialog_process(uid, gid, config, env, trace).await
}

#[cfg(not(coverage))]
fn selection_config(
    request: &ConfirmSessionRequest,
    choices: &ConfirmSessionChoices,
) -> SelectionConfig {
    let detail = match &choices.session_label {
        Some(session_label) => format!("{}\n{session_label}", request.detail),
        None => request.detail.clone(),
    };
    SelectionConfig {
        kind: SelectionKind::Choice {
            title: request.title.clone(),
            message: request.message.clone(),
            detail,
            decisions: choices
                .decisions
                .iter()
                .map(|decision| LabeledChoice {
                    id: DecisionId(decision.id),
                    label: decision.label.clone(),
                })
                .collect(),
            deny: DecisionId(choices.deny),
        },
        timeout_secs: Some(DIALOG_SOFT_TIMEOUT_SECONDS),
    }
}

#[cfg(coverage)]
pub async fn show_target_session_dialog(
    _uid: u32,
    _gid: u32,
    env: &HashMap<String, String>,
    _request: &ConfirmSessionRequest,
    _trace: &RequestTrace,
) -> DialogResult {
    let _ = has_reachable_session_env(env);
    DialogResult::Error
}

/// Show a confirmation dialog for a polkit authentication request.
pub async fn show_polkit_dialog(
    (uid, gid): (u32, u32),
    message: &str,
    action_id: &str,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
) -> DialogResult {
    if !has_reachable_session_env(env) {
        return DialogResult::Error;
    }

    show_polkit_dialog_with_session_env((uid, gid), message, action_id, env, trace).await
}

#[cfg(not(coverage))]
async fn show_polkit_dialog_with_session_env(
    (uid, gid): (u32, u32),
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

    show_dialog_process(uid, gid, config, env, trace).await
}

#[cfg(coverage)]
async fn show_polkit_dialog_with_session_env(
    _user: (u32, u32),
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
    spawn_and_supervise_dialog(uid, gid, env, trace, DialogResult::Unavailable, |display| {
        spawn_dialog(&config, uid, gid, env, Some(display), Some(trace.id()))
    })
    .await
}

#[cfg(not(coverage))]
async fn spawn_and_supervise_dialog<H: DialogHandle>(
    uid: u32,
    gid: u32,
    env: &HashMap<String, String>,
    trace: &RequestTrace,
    abnormal_exit_result: DialogResult,
    spawn: impl FnOnce(OwnedFd) -> std::io::Result<H>,
) -> DialogResult {
    let _dialog_slot = DIALOG_SERIALIZER.lock().await;
    trace.log("dialog_slot_acquired");
    let display = match display::connect(uid, env).await {
        Ok(display) => display,
        Err(error) => {
            error!("request_id={} no dialog: {error}", trace.id());
            return DialogResult::Error;
        }
    };
    let session_id = display.session_id;
    trace.log("dialog_spawn_requested");
    let mut dialog = match spawn(display.socket) {
        Ok(dialog) => dialog,
        Err(error) => {
            error!("request_id={} dialog spawn failed: {error}", trace.id());
            return DialogResult::Error;
        }
    };
    trace.log("dialog_spawned");

    supervise_dialog(
        &mut dialog,
        DIALOG_HARD_TIMEOUT,
        trace,
        abnormal_exit_result,
        || recover_session_lock(uid, gid, env, &session_id, trace),
    )
    .await
}

#[cfg(not(coverage))]
async fn supervise_dialog<H, R, RecoveryFuture>(
    dialog: &mut H,
    hard_timeout: Duration,
    trace: &RequestTrace,
    abnormal_exit_result: DialogResult,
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
            result
        }
        DialogSupervisionOutcome::Recover {
            cancel_running_dialog,
        } => {
            if cancel_running_dialog {
                dialog.cancel();
                trace.log("dialog_cancelled_for_recovery");
            }
            if !recover().await {
                return DialogResult::Error;
            }
            if cancel_running_dialog {
                DialogResult::Unavailable
            } else {
                abnormal_exit_result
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
            DialogPoll::Completed(DialogResult::Error) => {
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
    session_id: &str,
    trace: &RequestTrace,
) -> bool {
    match try_recover_session_lock(uid, gid, env, session_id, trace).await {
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
    session_id: &str,
    trace: &RequestTrace,
) -> Result<(), String> {
    let session = open_logind_session(session_id).await?;
    if !session_locked(&session.connection, &session.path).await? {
        trace.log("dialog_recovery_not_needed");
        return Ok(());
    }

    let display = display::connect(uid, env).await?;
    let mut recovery = spawn_recovery_dialog(uid, gid, env, display.socket, trace)?;
    wait_for_recovery_dialog(&mut recovery, trace).await?;
    wait_for_session_unlocked(&session.connection, &session.path, trace).await
}

#[cfg(not(coverage))]
async fn open_logind_session(session_id: &str) -> Result<LogindSession, String> {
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
    display: OwnedFd,
    trace: &RequestTrace,
) -> Result<DialogProcess, String> {
    trace.log("dialog_recovery_spawn_requested");
    let recovery = spawn_dialog(
        &recovery_dialog_config(),
        uid,
        gid,
        env,
        Some(display),
        Some(trace.id()),
    )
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
        SdResult::Denied | SdResult::Cancelled => DialogResult::Declined,
        SdResult::Timeout => DialogResult::Unavailable,
        SdResult::Error => DialogResult::Error,
    }
}

#[cfg(not(coverage))]
fn map_selection_result(result: SelectionResult) -> DialogResult {
    match result {
        SelectionResult::Choice { decision_id } => DialogResult::Selected(decision_id.0),
        SelectionResult::Denied | SelectionResult::Cancelled => DialogResult::Declined,
        SelectionResult::Timeout => DialogResult::Unavailable,
        SelectionResult::Error | SelectionResult::Selected { .. } => DialogResult::Error,
    }
}

fn has_reachable_session_env(env: &HashMap<String, String>) -> bool {
    REQUIRED_SESSION_ENV
        .iter()
        .all(|key| env.get(*key).is_some_and(|value| !value.is_empty()))
}

#[cfg(test)]
mod tests;
