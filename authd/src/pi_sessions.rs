//! authsudo confirmation for Pi sessions: when the local pi server attests the authsudo
//! process to an active Pi session tree, the question goes to Pi Desktop (Allow once /
//! Allow for this pi session / Deny) instead of the session-lock dialog. "This pi session"
//! lets every later authsudo call of that tree run without asking until the tree is archived
//! or deleted. Config Guard questions about a process in an attested tree go to Pi Desktop
//! too, with separate grants. Enabled by `/etc/authd/pi-sessions.toml`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use authd_protocol::{AuthResponse, PiGrantAction};
use pi_session::{Choice, PiServer, PiSession, PidMonitor, Prompt};
use serde::Deserialize;

pub const CONFIG_PATH: &str = "/etc/authd/pi-sessions.toml";
pub const STATE_PATH: &str = "/var/lib/authd/pi-session-grants.json";
const CONFIG_ACCESS_STATE: &str = "pi-config-access-grants.json";
const TITLE: &str = "Authorization Required";
const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The installed pi binary whose `server` answers for the requester's UID.
    pi_binary: PathBuf,
    /// When set, only roots on this execution host may receive or use grants.
    local_host: Option<String>,
    #[serde(default = "default_timeout_secs")]
    approval_timeout_secs: u64,
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

pub struct PiSessions {
    local_host: Option<String>,
    grants: Grants,
    /// Sessions whose programs may open every path that Config Guard protects.
    config_grants: Grants,
    /// The pi server of a UID; tests replace it with a fake.
    server: Box<dyn Fn(u32) -> PiServer + Send + Sync>,
}

impl PiSessions {
    /// The configuration at `config`; `Ok(None)` when the file does not exist.
    ///
    /// # Errors
    ///
    /// Returns an error for an unreadable or invalid configuration.
    pub fn load(config: &Path, state: PathBuf) -> anyhow::Result<Option<Self>> {
        let text = match fs::read_to_string(config) {
            Ok(text) => text,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(anyhow::anyhow!("read {}: {error}", config.display())),
        };
        let config: Config = toml::from_str(&text)
            .map_err(|error| anyhow::anyhow!("parse {}: {error}", config.display()))?;
        if !(1..=600).contains(&config.approval_timeout_secs) {
            anyhow::bail!("approval_timeout_secs must be 1 to 600");
        }
        let timeout = Duration::from_secs(config.approval_timeout_secs);
        Ok(Some(Self {
            config_grants: Grants::new(state.with_file_name(CONFIG_ACCESS_STATE)),
            local_host: config.local_host,
            grants: Grants::new(state),
            server: Box::new(move |uid| PiServer::for_user(uid, config.pi_binary.clone(), timeout)),
        }))
    }

    /// Both uid and server_pid come from socket peer credentials, never from the menu.
    pub fn manage(
        &self,
        uid: u32,
        server_pid: u32,
        root: &str,
        action: PiGrantAction,
    ) -> anyhow::Result<bool> {
        let server = (self.server)(uid);
        anyhow::ensure!(
            server.is_server_process(server_pid),
            "Only the local Pi server can manage session grants"
        );
        self.manage_for_server(&server, uid, root, action)
    }

    fn local_root(&self, root: &str) -> bool {
        self.local_host.as_ref().is_none_or(|host| {
            root.split_once('/')
                .is_some_and(|(origin, _)| origin == host)
        })
    }

    fn manage_for_server(
        &self,
        server: &PiServer,
        uid: u32,
        root: &str,
        action: PiGrantAction,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(self.local_root(root), "The Pi root belongs to another host");
        match action {
            PiGrantAction::List => Self::has_grant(&self.grants, server, uid, root),
            PiGrantAction::ListConfigAccess => {
                Self::has_grant(&self.config_grants, server, uid, root)
            }
            PiGrantAction::RevokeConfigAccess => {
                self.config_grants.revoke(uid, root)?;
                Ok(false)
            }
            PiGrantAction::Revoke => {
                self.grants.revoke(uid, root)?;
                Ok(false)
            }
            PiGrantAction::Grant(pid, start_time) => {
                self.request_grant(server, uid, root, pid, start_time)?;
                Ok(true)
            }
        }
    }

    fn has_grant(grants: &Grants, server: &PiServer, uid: u32, root: &str) -> anyhow::Result<bool> {
        let generation = server
            .active_generation(root)
            .ok_or_else(|| anyhow::anyhow!("Cannot verify active Pi session"))?;
        grants.contains(uid, root, generation)
    }

    fn request_grant(
        &self,
        server: &PiServer,
        uid: u32,
        root: &str,
        pid: u32,
        start_time: u64,
    ) -> anyhow::Result<()> {
        let worker = PidMonitor::open(pid).ok_or_else(|| anyhow::anyhow!("Pi worker exited"))?;
        let session = server
            .attest(pid, start_time)
            .filter(|session| session.root_ref == root && session.authsudo_generation.is_some())
            .ok_or_else(|| anyhow::anyhow!("Pi cannot verify the selected session"))?;
        confirm_grant(server, &session, pid, start_time, &worker)?;
        Self::save_approval(&self.grants, server, uid, &session, pid, start_time)
    }

    fn save_approval(
        grants: &Grants,
        server: &PiServer,
        uid: u32,
        session: &PiSession,
        pid: u32,
        start_time: u64,
    ) -> anyhow::Result<()> {
        let generation = server
            .attest(pid, start_time)
            .filter(|current| {
                current.root_ref == session.root_ref
                    && current.authsudo_generation == session.authsudo_generation
            })
            .and_then(|current| current.authsudo_generation)
            .ok_or_else(|| anyhow::anyhow!("Pi session changed during approval"))?;
        anyhow::ensure!(
            server.active_generation(&session.root_ref) == Some(generation),
            "Pi root is no longer active in the approved generation"
        );
        grants.insert(uid, &session.root_ref, generation, |root| {
            server.active_generation(root)
        })
    }

    /// The answer for the authsudo process `pid`, or `None` when it is not in an attested Pi
    /// session (the caller then shows the session-lock dialog). Blocks while Pi Desktop asks.
    pub fn confirm(&self, pid: u32, command: &str) -> Option<AuthResponse> {
        let (uid, start_time) = pi_session::requester(pid)?;
        let server = (self.server)(uid);
        let session = server.attest(pid, start_time)?;
        Some(self.confirm_active(&server, &session, (uid, pid, start_time), command))
    }

    pub fn confirm_headless(&self, pid: u32, command: &str) -> AuthResponse {
        let Some((uid, start_time)) = pi_session::requester(pid) else {
            return AuthResponse::ConfirmationUnavailable;
        };
        let server = (self.server)(uid);
        match server.classify(pid, start_time) {
            Ok(Some(session)) if self.local_host.is_some() => {
                self.confirm_active(&server, &session, (uid, pid, start_time), command)
            }
            Ok(_) => AuthResponse::ConfirmationDeclined,
            Err(error) => {
                tracing::warn!("authsudo classification failed: {error}");
                AuthResponse::ConfirmationUnavailable
            }
        }
    }

    fn confirm_active(
        &self,
        server: &PiServer,
        session: &PiSession,
        (uid, pid, start_time): (u32, u32, u64),
        command: &str,
    ) -> AuthResponse {
        if !self.local_root(&session.root_ref) {
            return AuthResponse::ConfirmationDeclined;
        }
        let Some(generation) = session.authsudo_generation else {
            tracing::warn!("missing authsudo generation for {}", session.root_ref);
            return AuthResponse::ConfirmationUnavailable;
        };
        if self
            .grants
            .contains(uid, &session.root_ref, generation)
            .unwrap_or_else(|error| {
                tracing::error!("reading the pi session grant failed: {error}");
                false
            })
        {
            tracing::info!("pi session {} has an authsudo grant", session.root_ref);
            return AuthResponse::Success { pid: 0 };
        }
        let answer = ask_for_command(server, session, pid, start_time, command);
        Self::response(answer, || {
            Self::save_approval(&self.grants, server, uid, session, pid, start_time)
        })
    }

    /// The answer to a Config Guard question about `process` (PID, start time), or `None` when
    /// it is not in an attested Pi session (the caller then shows the session-lock dialog).
    /// Its session grants are separate from those of authsudo.
    pub fn confirm_access(
        &self,
        (pid, start_time): (u32, u64),
        program: &Path,
        request: &[String],
    ) -> Option<AuthResponse> {
        let uid = pi_session::invoking_uid(pid)?;
        let server = (self.server)(uid);
        let session = server.attest(pid, start_time)?;
        let Some(generation) = session.authsudo_generation else {
            tracing::warn!("missing session generation for {}", session.root_ref);
            return Some(AuthResponse::ConfirmationUnavailable);
        };
        let granted = self
            .config_grants
            .contains(uid, &session.root_ref, generation)
            .unwrap_or_else(|error| {
                tracing::error!("reading the config access grant failed: {error}");
                false
            });
        if granted {
            return Some(AuthResponse::ProcessAllowed);
        }
        let answer = ask_for_access(&server, &session, (pid, start_time), program, request);
        let response = Self::response(answer, || {
            Self::save_approval(&self.config_grants, &server, uid, &session, pid, start_time)
        });
        Some(match response {
            AuthResponse::Success { .. } => AuthResponse::ProcessAllowed,
            AuthResponse::ConfirmationDeclined => AuthResponse::ProcessDenied,
            other => other,
        })
    }

    fn response(
        answer: Result<Choice, String>,
        save: impl FnOnce() -> anyhow::Result<()>,
    ) -> AuthResponse {
        match answer {
            Ok(Choice::Once) => AuthResponse::Success { pid: 0 },
            Ok(Choice::Session) => match save() {
                Ok(()) => AuthResponse::Success { pid: 0 },
                Err(error) => {
                    tracing::error!("saving the pi session grant failed: {error}");
                    AuthResponse::ConfirmationUnavailable
                }
            },
            Ok(Choice::Deny) => AuthResponse::ConfirmationDeclined,
            Err(error) => {
                tracing::warn!("pi session approval failed: {error}");
                AuthResponse::ConfirmationUnavailable
            }
        }
    }
}

fn ask_for_command(
    server: &PiServer,
    session: &PiSession,
    pid: u32,
    start_time: u64,
    command: &str,
) -> Result<Choice, String> {
    let prompt = Prompt {
        pid,
        start_time,
        title: TITLE,
        message: &format!(
            "Pi session \"{}\" wants to run as another user",
            session.label
        ),
        detail: command,
    };
    let requester = PidMonitor::open(pid).ok_or_else(|| "the requester exited".to_string())?;
    server.ask(&prompt, &requester)
}

fn ask_for_access(
    server: &PiServer,
    session: &PiSession,
    (pid, start_time): (u32, u64),
    program: &Path,
    request: &[String],
) -> Result<Choice, String> {
    let prompt = Prompt {
        pid,
        start_time,
        title: "Config access request",
        message: &format!(
            "Pi session \"{}\" wants to open a protected file",
            session.label
        ),
        detail: &format!(
            "{} {}\nSession: {}\n\nAllow once: this process may read and write all protected paths.\nAllow for this pi session: so may every program of this session and its sub-agents, until the session is archived or deleted.",
            program.display(),
            request.join(" "),
            session.root_ref
        ),
    };
    let requester = PidMonitor::open(pid).ok_or_else(|| "the requester exited".to_string())?;
    server.ask(&prompt, &requester)
}

fn confirm_grant(
    server: &PiServer,
    session: &PiSession,
    pid: u32,
    start_time: u64,
    worker: &PidMonitor,
) -> anyhow::Result<()> {
    let prompt = Prompt {
        pid,
        start_time,
        title: "Allow authsudo",
        message: &format!(
            "Allow authsudo for Pi session \"{}\" and its sub-agents?",
            session.label
        ),
        detail: &format!(
            "{}: Permit all commands and target users allowed by policy without further confirmation until you revoke access or archive or delete the session. No command runs now.",
            session.root_ref
        ),
    };
    server
        .ask_session_grant(&prompt, worker)
        .map_err(anyhow::Error::msg)
}

/// Grants issued before archive tracking belong only to generation zero.
#[derive(Deserialize)]
#[serde(untagged)]
enum SavedGrants {
    Generations(BTreeMap<String, u64>),
    Initial(BTreeSet<String>),
}

/// `"<uid> <root_ref>"` to approved archive generation in a root-only JSON file.
struct Grants {
    path: PathBuf,
    lock: Mutex<()>,
}

impl Grants {
    const fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
        }
    }

    fn contains(&self, uid: u32, root_ref: &str, generation: u64) -> anyhow::Result<bool> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(self.read()?.get(&entry(uid, root_ref)) == Some(&generation))
    }

    fn revoke(&self, uid: u32, root_ref: &str) -> anyhow::Result<()> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut grants = self.read()?;
        if grants.remove(&entry(uid, root_ref)).is_some() {
            self.write(&grants)?;
        }
        Ok(())
    }

    /// Drop this UID's inactive or superseded grants when saving an approval.
    fn insert(
        &self,
        uid: u32,
        root_ref: &str,
        generation: u64,
        active: impl Fn(&str) -> Option<u64>,
    ) -> anyhow::Result<()> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = format!("{uid} ");
        let mut grants = self.read()?;
        grants.retain(|grant, saved| {
            grant
                .strip_prefix(&prefix)
                .is_none_or(|root| root == root_ref || active(root) == Some(*saved))
        });
        grants.insert(entry(uid, root_ref), generation);
        self.write(&grants)
    }

    fn read(&self) -> anyhow::Result<BTreeMap<String, u64>> {
        let bytes = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(error) => return Err(error.into()),
        };
        Ok(match serde_json::from_slice(&bytes)? {
            SavedGrants::Generations(grants) => grants,
            SavedGrants::Initial(keys) => keys.into_iter().map(|key| (key, 0)).collect(),
        })
    }

    fn write(&self, grants: &BTreeMap<String, u64>) -> anyhow::Result<()> {
        let dir = self
            .path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("no state directory"))?;
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let temp = self.path.with_extension("tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&temp)?;
        serde_json::to_writer_pretty(&mut file, grants)?;
        file.sync_all()?;
        fs::rename(&temp, &self.path)?;
        Ok(())
    }
}

fn entry(uid: u32, root_ref: &str) -> String {
    format!("{uid} {root_ref}")
}

#[cfg(test)]
mod tests;
