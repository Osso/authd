//! Client of the local pi server's attestation (`@pi-attest-<uid>`) and approval
//! (`@pi-approve-<uid>`) sockets: which Pi session a process belongs to, and the user's
//! answer to a question shown in Pi Desktop. The peer must be the configured pi binary
//! running `server` as the requester's UID, checked before the request and after the reply.

mod process;
mod wire;

use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

pub use process::{PidMonitor, invoking_uid, requester, start_time};
use wire::{connect_abstract, encode_line, read_line, remaining, write_all_before};

const ATTEST_LIMIT: usize = 4096;
const ATTEST_TIMEOUT: Duration = Duration::from_secs(2);
const REQUEST_LIMIT: usize = 16 * 1024;
const REPLY_LIMIT: usize = 4096;
/// Time after `timeoutSecs` for the pi server to deliver its own `timeout` reply.
const REPLY_GRACE: Duration = Duration::from_secs(5);
pub const ALLOW_ONCE: &str = "Allow once";
pub const ALLOW_SESSION: &str = "Allow for this pi session";
pub const DENY: &str = "Deny";

/// An active Pi session tree the pi server attested for a process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PiSession {
    pub root_ref: String,
    pub label: String,
    pub authsudo_generation: Option<u64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Choice {
    Once,
    Session,
    Deny,
}

/// The question shown in Pi Desktop for requester `pid`.
pub struct Prompt<'a> {
    pub pid: u32,
    pub start_time: u64,
    pub title: &'a str,
    pub message: &'a str,
    pub detail: &'a str,
}

/// The pi server of one user.
#[derive(Clone, Debug)]
pub struct PiServer {
    uid: u32,
    binary: PathBuf,
    attestation_socket: String,
    approval_socket: String,
    approval_timeout: Duration,
    verify: fn(&UnixStream, u32, &Path) -> bool,
}

impl PiServer {
    /// The sockets the pi server of `uid` listens on.
    #[must_use]
    pub fn for_user(uid: u32, binary: PathBuf, approval_timeout: Duration) -> Self {
        Self {
            uid,
            binary,
            attestation_socket: format!("@pi-attest-{uid}"),
            approval_socket: format!("@pi-approve-{uid}"),
            approval_timeout,
            verify: process::is_pi_server,
        }
    }

    /// A server on the given sockets whose peer is not verified, for tests of callers.
    #[cfg(feature = "testing")]
    #[must_use]
    pub fn unverified(attestation_socket: &str, approval_socket: &str, timeout: Duration) -> Self {
        Self {
            uid: 0,
            binary: PathBuf::new(),
            attestation_socket: attestation_socket.into(),
            approval_socket: approval_socket.into(),
            approval_timeout: timeout,
            verify: |_, _, _| true,
        }
    }

    /// Check the requesting socket peer against this user's configured Pi server binary.
    #[must_use]
    pub fn is_server_process(&self, pid: u32) -> bool {
        process::is_server_process(pid, self.uid, &self.binary)
    }

    /// Classify process `pid` started at `start_time` through the verified pi server.
    ///
    /// `Ok(Some(_))` is a verified active session, and `Ok(None)` is a verified explicit
    /// unknown process. Every unavailable, unverified, malformed, archived, deleted, or
    /// otherwise inactive outcome is an error, so callers cannot mistake it for verified
    /// unknown.
    ///
    /// # Errors
    ///
    /// Returns why the process could not be classified as verified unknown or active.
    pub fn classify(&self, pid: u32, start_time: u64) -> Result<Option<PiSession>, String> {
        let deadline = Instant::now() + ATTEST_TIMEOUT;
        let mut stream = self.connect(&self.attestation_socket).ok_or_else(|| {
            format!(
                "pi server attestation socket {} is unavailable or its peer is not verified",
                self.attestation_socket
            )
        })?;
        let request = encode_line(&ProcessRequest { pid, start_time }, ATTEST_LIMIT)
            .ok_or("attestation request exceeds the 4 KiB pi server limit")?;
        write_all_before(&mut stream, &request, deadline)
            .ok_or("sending the attestation request failed")?;
        let reply = read_line(&mut stream, ATTEST_LIMIT, deadline)
            .ok_or("pi server sent no valid attestation reply before the deadline")?;
        if !self.is_server(&stream) {
            return Err("the attestation peer is not the installed pi server".into());
        }
        classify_from_reply(&reply)
    }

    /// The active session tree of process `pid` started at `start_time`; `None` when the pi
    /// server is unreachable, unverified, archived or deleted the tree, or does not know the
    /// process.
    #[must_use]
    pub fn attest(&self, pid: u32, start_time: u64) -> Option<PiSession> {
        self.classify(pid, start_time).ok().flatten()
    }

    /// The authsudo generation of session tree `root_ref` when the pi server attests it
    /// as active with a valid generation; `None` when the pi server is unreachable,
    /// unverified, does not know the root, reports it inactive, or the generation is
    /// missing or invalid.
    #[must_use]
    pub fn active_generation(&self, root_ref: &str) -> Option<u64> {
        let deadline = Instant::now() + ATTEST_TIMEOUT;
        let mut stream = self.connect(&self.attestation_socket)?;
        let reply = encode_line(&RootRequest { root_ref }, ATTEST_LIMIT)
            .and_then(|request| write_all_before(&mut stream, &request, deadline))
            .and_then(|()| read_line(&mut stream, ATTEST_LIMIT, deadline))?;
        if !self.is_server(&stream) {
            return None;
        }
        let reply: RootReply = serde_json::from_slice(&reply).ok()?;
        (reply.state == "active").then_some(reply.authsudo_generation)
    }

    /// Asks the user in Pi Desktop. Every failure, and the exit of `requester` while the
    /// question is open (which withdraws it), is an error.
    ///
    /// # Errors
    ///
    /// Returns why no answer could be obtained.
    pub fn ask(&self, prompt: &Prompt<'_>, requester: &PidMonitor) -> Result<Choice, String> {
        self.ask_with_options(prompt, requester, &[ALLOW_ONCE, ALLOW_SESSION, DENY])
    }

    /// Request a grant without executing a command. No one-time choice applies.
    ///
    /// # Errors
    /// Returns an error on denial, cancellation, invalid response or communication failure.
    pub fn ask_session_grant(
        &self,
        prompt: &Prompt<'_>,
        worker: &PidMonitor,
    ) -> Result<(), String> {
        match self.ask_with_options(prompt, worker, &[ALLOW_SESSION, DENY])? {
            Choice::Session => Ok(()),
            Choice::Deny => Err("authsudo access declined".into()),
            Choice::Once => Err("invalid one-time answer for a session grant".into()),
        }
    }

    fn ask_with_options(
        &self,
        prompt: &Prompt<'_>,
        requester: &PidMonitor,
        options: &[&str],
    ) -> Result<Choice, String> {
        let answer = self.ask_text(prompt, requester, options)?;
        match answer.as_str() {
            ALLOW_ONCE => Ok(Choice::Once),
            ALLOW_SESSION => Ok(Choice::Session),
            DENY => Ok(Choice::Deny),
            _ => Err(unknown_choice(&answer)),
        }
    }

    fn ask_text(
        &self,
        prompt: &Prompt<'_>,
        requester: &PidMonitor,
        options: &[&str],
    ) -> Result<String, String> {
        let line = encode_line(&self.wire_request(prompt, options), REQUEST_LIMIT)
            .ok_or("approval request exceeds the 16 KiB pi server limit")?;
        let deadline = Instant::now() + self.approval_timeout + REPLY_GRACE;
        let mut stream = self.connect(&self.approval_socket).ok_or_else(|| {
            format!(
                "pi server approval socket {} is unavailable",
                self.approval_socket
            )
        })?;
        write_all_before(&mut stream, &line, deadline).ok_or("sending the approval failed")?;
        await_reply(&stream, requester, deadline)?;
        let reply = read_line(&mut stream, REPLY_LIMIT, deadline)
            .ok_or("pi server sent no valid approval reply before the deadline")?;
        if !self.is_server(&stream) {
            return Err("the approval peer is not the installed pi server".into());
        }
        answer_from_reply(&reply)
    }

    fn wire_request<'a>(&self, prompt: &'a Prompt<'a>, options: &'a [&'a str]) -> WireRequest<'a> {
        WireRequest {
            pid: prompt.pid,
            start_time: prompt.start_time,
            title: prompt.title,
            message: prompt.message,
            detail: prompt.detail,
            options,
            timeout_secs: self.approval_timeout.as_secs(),
        }
    }

    fn connect(&self, socket: &str) -> Option<UnixStream> {
        let stream = connect_abstract(socket)?;
        self.is_server(&stream).then_some(stream)
    }

    fn is_server(&self, stream: &UnixStream) -> bool {
        (self.verify)(stream, self.uid, &self.binary)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RootRequest<'a> {
    root_ref: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootReply {
    state: String,
    authsudo_generation: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessRequest {
    pid: u32,
    start_time: u64,
}

#[derive(Deserialize)]
#[serde(
    tag = "status",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
enum ProcessReply {
    Known {
        session_id: String,
        root_ref: String,
        label: String,
        state: String,
        // An invalid generation must not turn a known caller into a non-Pi caller.
        #[serde(default)]
        authsudo_generation: serde_json::Value,
    },
    Unknown,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WireRequest<'a> {
    pid: u32,
    start_time: u64,
    title: &'a str,
    message: &'a str,
    detail: &'a str,
    options: &'a [&'a str],
    timeout_secs: u64,
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
enum WireReply {
    Answered { choice: String },
    Unknown,
    Cancelled,
    Timeout,
    Error,
}

fn valid_root_ref(root_ref: &str) -> bool {
    root_ref.split_once('/').is_some_and(|(host, session)| {
        !host.is_empty() && !session.is_empty() && !session.contains('/')
    })
}

fn classify_from_reply(reply: &[u8]) -> Result<Option<PiSession>, String> {
    let reply: ProcessReply = serde_json::from_slice(reply)
        .map_err(|error| format!("invalid pi server attestation reply: {error}"))?;
    match reply {
        ProcessReply::Unknown => Ok(None),
        ProcessReply::Known {
            session_id,
            root_ref,
            label,
            state,
            authsudo_generation,
        } => classify_known_reply(session_id, root_ref, label, state, authsudo_generation),
    }
}

fn unknown_choice(choice: &str) -> String {
    format!("pi server answered with an unknown choice {choice:?}")
}

fn classify_known_reply(
    session_id: String,
    root_ref: String,
    label: String,
    state: String,
    authsudo_generation: serde_json::Value,
) -> Result<Option<PiSession>, String> {
    if session_id.is_empty() {
        return Err("pi server attested a session without a session id".into());
    }
    if !valid_root_ref(&root_ref) {
        return Err("pi server attested a session without a valid root reference".into());
    }
    if state != "active" {
        return Err(format!(
            "pi server attests the session as {state:?}, not active"
        ));
    }
    Ok(Some(PiSession {
        root_ref,
        label,
        // An invalid generation must not turn a known caller into a non-Pi caller.
        authsudo_generation: authsudo_generation.as_u64(),
    }))
}

fn answer_from_reply(reply: &[u8]) -> Result<String, String> {
    let reply: WireReply = serde_json::from_slice(reply)
        .map_err(|error| format!("invalid pi server approval reply: {error}"))?;
    match reply {
        WireReply::Answered { choice } => Ok(choice),
        WireReply::Unknown => Err("pi server does not attest the requesting process".into()),
        WireReply::Cancelled => Err("the pi approval was cancelled".into()),
        WireReply::Timeout => Err("the pi approval timed out".into()),
        WireReply::Error => Err("pi server could not show the approval".into()),
    }
}

/// Waits until the reply is readable or the deadline passes; the requester's exit ends the
/// wait with an error.
fn await_reply(
    stream: &UnixStream,
    requester: &PidMonitor,
    deadline: Instant,
) -> Result<(), String> {
    let Some(timeout) = remaining(deadline) else {
        return Ok(());
    };
    let timeout = Timespec::try_from(timeout).map_err(|_| "approval timeout is out of range")?;
    let mut descriptors = [
        PollFd::new(stream, PollFlags::IN),
        PollFd::new(requester, PollFlags::IN),
    ];
    loop {
        match poll(&mut descriptors, Some(&timeout)) {
            Err(Errno::INTR) => {}
            Err(error) => return Err(format!("waiting for the pi approval failed: {error}")),
            Ok(_) if !descriptors[1].revents().is_empty() => {
                return Err("the requester exited before the approval".into());
            }
            Ok(_) => return Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
