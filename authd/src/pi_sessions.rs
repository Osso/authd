//! authsudo confirmation for Pi sessions: when the local pi server attests the authsudo
//! process to an active Pi session tree, the question goes to Pi Desktop (Allow once /
//! Allow for this pi session / Deny) instead of the session-lock dialog. "This pi session"
//! lets every later authsudo call of that tree run without asking until the tree is archived
//! or deleted. Enabled by `/etc/authd/pi-sessions.toml`.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use authd_protocol::AuthResponse;
use pi_session::{Choice, PiServer, PiSession, PidMonitor, Prompt};
use serde::Deserialize;

pub const CONFIG_PATH: &str = "/etc/authd/pi-sessions.toml";
pub const STATE_PATH: &str = "/var/lib/authd/pi-session-grants.json";
const TITLE: &str = "Authorization Required";
const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The installed pi binary whose `server` answers for the requester's UID.
    pi_binary: PathBuf,
    #[serde(default = "default_timeout_secs")]
    approval_timeout_secs: u64,
}

const fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

pub struct PiSessions {
    grants: Grants,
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
            grants: Grants::new(state),
            server: Box::new(move |uid| PiServer::for_user(uid, config.pi_binary.clone(), timeout)),
        }))
    }

    /// The answer for the authsudo process `pid`, or `None` when it is not in an attested Pi
    /// session (the caller then shows the session-lock dialog). Blocks while Pi Desktop asks.
    pub fn confirm(&self, pid: u32, command: &str) -> Option<AuthResponse> {
        let (uid, start_time) = pi_session::requester(pid)?;
        let server = (self.server)(uid);
        let session = server.attest(pid, start_time)?;
        if self.grants.contains(uid, &session.root_ref) {
            tracing::info!("pi session {} has an authsudo grant", session.root_ref);
            return Some(AuthResponse::Success { pid: 0 });
        }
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
        let answer = PidMonitor::open(pid)
            .ok_or_else(|| "the requester exited".to_string())
            .and_then(|requester| server.ask(&prompt, &requester));
        Some(self.response(uid, &session, answer, &server))
    }

    fn response(
        &self,
        uid: u32,
        session: &PiSession,
        answer: Result<Choice, String>,
        server: &PiServer,
    ) -> AuthResponse {
        match answer {
            Ok(Choice::Once) => AuthResponse::Success { pid: 0 },
            Ok(Choice::Session) => {
                let keep = |root: &str| server.root_is_active(root);
                if let Err(error) = self.grants.insert(uid, &session.root_ref, keep) {
                    tracing::error!("saving the pi session grant failed: {error}");
                }
                AuthResponse::Success { pid: 0 }
            }
            Ok(Choice::Deny) => AuthResponse::ConfirmationDeclined,
            Err(error) => {
                tracing::warn!("pi session approval failed: {error}");
                AuthResponse::ConfirmationUnavailable
            }
        }
    }
}

/// `"<uid> <root_ref>"` entries in a root-only JSON file.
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

    fn contains(&self, uid: u32, root_ref: &str) -> bool {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.read()
            .is_ok_and(|grants| grants.contains(&entry(uid, root_ref)))
    }

    /// Adds the grant and drops this UID's grants whose tree `keep` reports gone.
    fn insert(&self, uid: u32, root_ref: &str, keep: impl Fn(&str) -> bool) -> anyhow::Result<()> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prefix = format!("{uid} ");
        let mut grants = self.read()?;
        grants.retain(|grant| grant.strip_prefix(&prefix).is_none_or(&keep));
        grants.insert(entry(uid, root_ref));
        self.write(&grants)
    }

    fn read(&self) -> anyhow::Result<BTreeSet<String>> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(BTreeSet::new()),
            Err(error) => Err(error.into()),
        }
    }

    fn write(&self, grants: &BTreeSet<String>) -> anyhow::Result<()> {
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
