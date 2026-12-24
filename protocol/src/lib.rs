use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::path::PathBuf;

pub const SOCKET_PATH: &str = "/run/authd.sock";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequest {
    /// Target binary to execute
    pub target: PathBuf,
    /// Arguments to pass to target
    pub args: Vec<String>,
    /// Additional environment variables
    pub env: HashMap<String, String>,
    /// User's password (empty if using cached auth)
    pub password: String,
    /// If true, only show confirmation dialog, don't spawn process
    #[serde(default)]
    pub confirm_only: bool,
    /// Optional dialog title for confirm-only callers.
    #[serde(default)]
    pub prompt_title: Option<String>,
    /// Optional dialog message/subtitle for confirm-only callers.
    #[serde(default)]
    pub prompt_message: Option<String>,
    /// Optional dialog detail text for confirm-only callers.
    #[serde(default)]
    pub prompt_detail: Option<String>,
    /// PID and start time in clock ticks of the process the confirmation is about, when it is
    /// not the caller. authd uses it only for Config Guard. Keep this field last on the wire.
    #[serde(default)]
    pub prompt_process: Option<(u32, u64)>,
}

/// Check if user has cached auth (no password needed)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthCheckRequest {
    pub target: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthCheckResponse {
    /// User has valid cached auth - can proceed without password
    Cached,
    /// Password required
    PasswordRequired,
    /// Target not allowed
    Denied { reason: String },
    /// Target unknown
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthResponse {
    /// Success - returns PID of spawned process
    Success { pid: u32 },
    /// Authentication failed (wrong password)
    AuthFailed,
    /// Target denied by policy
    Denied { reason: String },
    /// Target not found in any policy
    UnknownTarget,
    /// Internal daemon error
    Error { message: String },
    /// User explicitly declined or cancelled the confirmation dialog.
    ConfirmationDeclined,
    /// Confirmation ended without a user decision, such as timeout or recovery.
    ConfirmationUnavailable,
    /// Config Guard only: allowed in Pi for the named process. authd keeps any session grant,
    /// so the caller must not reuse this answer for another process.
    ProcessAllowed,
    /// Config Guard only: denied in Pi for the named process.
    ProcessDenied,
}

/// Top-level request envelope read by authd. Keeps the legacy exec/confirm
/// flow (`Exec`) and the polkit authentication-agent flow (`Polkit`) on one
/// socket without overloading `AuthRequest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonRequest {
    /// Legacy authsudo/authctl request: check policy, optionally confirm, spawn.
    Exec(AuthRequest),
    /// polkit agent forwarded a `BeginAuthentication`: confirm, then assert.
    Polkit(PolkitRequest),
    /// Secrets Broker request confirmed in the target user's agent or terminal session.
    ConfirmSession(ConfirmSessionRequest),
    /// Local Pi server only. The root is resolved by the server, not supplied by the UI.
    PiGrant(String, PiGrantAction),
    /// `authd-polkitd` only: confirm a polkit action in the user's session.
    PolkitConfirm(PolkitQuestion),
    /// Require an active local Pi session and approval on headless hosts.
    PiConfirm,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PiGrantAction {
    List,
    /// Registered worker PID and process start time in clock ticks.
    Grant(u32, u64),
    Revoke,
    /// Whether the session tree has a Config Guard grant.
    ListConfigAccess,
    RevokeConfigAccess,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum PiGrantReply {
    State(bool),
    Unavailable,
    Error(String),
}

/// Kernel process-name matching rule for a verified agent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentExecutableRule {
    pub executable_names: Vec<String>,
    pub requires_terminal: bool,
}

/// Originating terminal identity required by configured agent harnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTerminalSession {
    pub leader_pid: u32,
    pub leader_start_time: u64,
    pub tty_device: i64,
}

/// Process target for a Secrets Broker confirmation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmSessionTarget {
    /// A verified agent process selected from its ancestor generation.
    Agent {
        name: String,
        executable_rule: AgentExecutableRule,
        pid: u32,
        start_time: u64,
        executable_device: u64,
        executable_inode: u64,
        terminal: Option<AgentTerminalSession>,
    },
    /// A terminal session leader and its claimed controlling TTY.
    Terminal {
        leader_pid: u32,
        leader_start_time: u64,
        tty_device: i64,
    },
}

/// Confirmation request from the dedicated Secrets Broker service.
///
/// Process and session fields are claims that authd must independently verify.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmSessionRequest {
    pub target: ConfirmSessionTarget,
    pub target_uid: u32,
    pub title: String,
    pub message: String,
    pub detail: String,
    /// Absent for legacy yes/no confirmations. Keep this field last on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choices: Option<ConfirmSessionChoices>,
}

/// A caller-defined decision in a typed target-session confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmSessionDecision {
    pub id: u32,
    pub label: String,
}

/// The offered decisions and the ID selected by default or by Escape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmSessionChoices {
    pub decisions: Vec<ConfirmSessionDecision>,
    pub deny: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_label: Option<String>,
}

impl ConfirmSessionChoices {
    pub const MAX_DECISION_LABEL_BYTES: usize = 128;
    pub const MAX_SESSION_LABEL_BYTES: usize = 256;

    pub fn validate(&self) -> Result<(), &'static str> {
        if !(2..=4).contains(&self.decisions.len()) {
            return Err("expected two to four confirmation decisions");
        }
        let mut ids = std::collections::HashSet::new();
        for decision in &self.decisions {
            if !ids.insert(decision.id) {
                return Err("duplicate confirmation decision ID");
            }
            if !valid_label(&decision.label, Self::MAX_DECISION_LABEL_BYTES) {
                return Err("invalid confirmation decision label");
            }
        }
        if !ids.contains(&self.deny) {
            return Err("deny decision ID is not among the offered decisions");
        }
        if let Some(label) = &self.session_label
            && !valid_label(label, Self::MAX_SESSION_LABEL_BYTES)
        {
            return Err("invalid session label");
        }
        Ok(())
    }
}

fn valid_label(label: &str, max_bytes: usize) -> bool {
    let visible = !label.trim().is_empty();
    let bounded = label.len() <= max_bytes;
    visible && bounded && !label.chars().any(char::is_control)
}

/// Result of a target-session confirmation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfirmSessionResponse {
    Confirmed,
    Denied {
        reason: String,
    },
    Error {
        message: String,
    },
    /// Typed outcome (including the deny decision ID); only for choice requests.
    Selected {
        decision_id: u32,
    },
    /// Explicit refusal without a selection; only for choice requests.
    Declined,
    /// No user decision; only for choice requests.
    Unavailable,
}

/// A polkit `BeginAuthentication` forwarded from `authd-polkit-agent`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolkitRequest {
    /// polkit action id, e.g. `org.freedesktop.systemd1.manage-units`.
    pub action_id: String,
    /// Human-readable message supplied by polkit, shown in the dialog.
    pub message: String,
    /// Opaque cookie identifying this authentication request to polkitd.
    pub cookie: String,
    /// uid of the `unix-user` identity to assert on success.
    pub uid: u32,
    /// Wayland environment of the agent's session, for the dialog.
    pub env: HashMap<String, String>,
}

/// A polkit action that the user of a graphical session must confirm.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolkitQuestion {
    /// User who owns the session and answers the dialog.
    pub uid: u32,
    /// logind session that shows the dialog.
    pub session_id: String,
    pub action_id: String,
    /// Untrusted text for the dialog.
    pub message: String,
}

/// Answer to the `PolkitQuestion` that was sent on the same connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolkitAnswer {
    Confirmed,
    /// The user refused.
    Declined,
    /// There was no user decision: timeout, error or refused request.
    Unavailable,
}

/// Result of a polkit confirm request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PolkitReply {
    /// User confirmed and authd asserted the response to polkitd.
    Allowed,
    /// User declined or the request was denied by policy.
    Denied,
    /// authd failed to process the request (dialog/D-Bus error).
    Error { message: String },
}

/// Metadata about the caller, extracted from socket credentials
#[derive(Debug, Clone)]
pub struct CallerInfo {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    /// Resolved from /proc/<pid>/exe
    pub exe: PathBuf,
}

/// Policy rule (declarative, loaded from TOML)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Target binary path
    pub target: PathBuf,
    /// Groups allowed to run this target
    #[serde(default)]
    pub allow_groups: Vec<String>,
    /// Users allowed to run this target
    #[serde(default)]
    pub allow_users: Vec<String>,
    /// Caller binaries that bypass auth (e.g., "/usr/bin/claude")
    #[serde(default)]
    pub allow_callers: Vec<PathBuf>,
    /// Auth requirement: "password", "none", "deny"
    #[serde(default)]
    pub auth: AuthRequirement,
    /// Cache timeout in seconds (default 300 = 5 minutes)
    #[serde(default = "default_cache_timeout")]
    pub cache_timeout: u64,
}

fn default_cache_timeout() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AuthRequirement {
    /// No interaction - run immediately
    None,
    /// Show confirmation dialog (default)
    #[default]
    Confirm,
    /// Require password authentication
    Password,
    /// Always deny
    Deny,
}

/// Wayland environment variables to pass through
pub fn wayland_env() -> Vec<&'static str> {
    vec![
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "XDG_SESSION_ID",
        "DBUS_SESSION_BUS_ADDRESS",
    ]
}

pub fn collect_wayland_env() -> HashMap<String, String> {
    wayland_env()
        .into_iter()
        .filter_map(|key| env::var(key).ok().map(|value| (key.to_string(), value)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_environment_includes_session_id() {
        assert!(wayland_env().contains(&"XDG_SESSION_ID"));
    }

    #[test]
    fn pi_grant_client_can_name_the_root_and_worker_but_not_the_user() {
        let request = HashMap::from([(
            "PiGrant",
            ("aso/s1", HashMap::from([("Grant", (1234_u32, 98765_u64))])),
        )]);
        let bytes = rmp_serde::to_vec(&request).unwrap();
        let DaemonRequest::PiGrant(root, action) = rmp_serde::from_slice(&bytes).unwrap() else {
            panic!("expected a Pi grant");
        };
        assert_eq!(root, "aso/s1");
        assert_eq!(action, PiGrantAction::Grant(1234, 98765));
        let response = rmp_serde::to_vec(&PiGrantReply::State(true)).unwrap();
        let fields: HashMap<String, bool> = rmp_serde::from_slice(&response).unwrap();
        assert_eq!(fields, HashMap::from([("State".into(), true)]));
    }

    #[test]
    fn daemon_request_polkit_roundtrip() {
        let request = DaemonRequest::Polkit(PolkitRequest {
            action_id: "org.freedesktop.systemd1.manage-units".into(),
            message: "Authentication is required to stop 'x.service'.".into(),
            cookie: "2-abc-1-def".into(),
            uid: 1000,
            env: HashMap::from([("WAYLAND_DISPLAY".into(), "wayland-1".into())]),
        });

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&encoded).unwrap();

        match decoded {
            DaemonRequest::Polkit(p) => {
                assert_eq!(p.action_id, "org.freedesktop.systemd1.manage-units");
                assert_eq!(p.cookie, "2-abc-1-def");
                assert_eq!(p.uid, 1000);
                assert_eq!(
                    p.env.get("WAYLAND_DISPLAY").map(String::as_str),
                    Some("wayland-1")
                );
            }
            other => panic!("expected Polkit, got {other:?}"),
        }
    }

    #[test]
    fn daemon_request_exec_roundtrip() {
        let request = DaemonRequest::Exec(AuthRequest {
            target: PathBuf::from("/usr/bin/test"),
            args: vec!["--flag".into()],
            env: HashMap::new(),
            password: String::new(),
            confirm_only: true,
            prompt_title: None,
            prompt_message: None,
            prompt_detail: None,
            prompt_process: None,
        });

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&encoded).unwrap();
        assert!(matches!(decoded, DaemonRequest::Exec(_)));
    }

    #[test]
    fn confirm_session_request_roundtrips_pi_agent_target() {
        let target = ConfirmSessionTarget::Agent {
            name: "Pi".into(),
            executable_rule: AgentExecutableRule {
                executable_names: vec!["pi".into(), "pi-dev".into()],
                requires_terminal: false,
            },
            pid: 4242,
            start_time: 987_654,
            executable_device: 51,
            executable_inode: 47_145_061,
            terminal: None,
        };
        let request = DaemonRequest::ConfirmSession(ConfirmSessionRequest {
            target: target.clone(),
            target_uid: 1000,
            title: "Secrets Broker".into(),
            message: "Unlock database credentials?".into(),
            detail: "mysql-gc:prod-ro".into(),
            choices: None,
        });

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&encoded).unwrap();

        match decoded {
            DaemonRequest::ConfirmSession(request) => {
                assert_eq!(request.target, target);
                assert_eq!(request.target_uid, 1000);
                assert_eq!(request.detail, "mysql-gc:prod-ro");
            }
            other => panic!("expected ConfirmSession, got {other:?}"),
        }
    }

    #[test]
    fn confirm_session_request_roundtrips_agent_target() {
        let target = ConfirmSessionTarget::Agent {
            name: "Claude Code".into(),
            executable_rule: AgentExecutableRule {
                executable_names: vec!["claude".into()],
                requires_terminal: true,
            },
            pid: 4242,
            start_time: 987_654,
            executable_device: 51,
            executable_inode: 47_069_636,
            terminal: Some(AgentTerminalSession {
                leader_pid: 4000,
                leader_start_time: 123_456,
                tty_device: 34816,
            }),
        };
        let request = DaemonRequest::ConfirmSession(ConfirmSessionRequest {
            target: target.clone(),
            target_uid: 1000,
            title: "Secrets Broker".into(),
            message: "Unlock database credentials?".into(),
            detail: "mysql-gc:prod-ro".into(),
            choices: None,
        });

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&encoded).unwrap();

        match decoded {
            DaemonRequest::ConfirmSession(request) => {
                assert_eq!(request.target, target);
                assert_eq!(request.target_uid, 1000);
                assert_eq!(request.detail, "mysql-gc:prod-ro");
            }
            other => panic!("expected ConfirmSession, got {other:?}"),
        }
    }

    #[test]
    fn confirm_session_request_roundtrips_terminal_target() {
        let target = ConfirmSessionTarget::Terminal {
            leader_pid: 4242,
            leader_start_time: 987_654,
            tty_device: 34816,
        };
        let request = DaemonRequest::ConfirmSession(ConfirmSessionRequest {
            target: target.clone(),
            target_uid: 1000,
            title: "Secrets Broker".into(),
            message: "Unlock database credentials?".into(),
            detail: "mysql-gc:prod-ro".into(),
            choices: None,
        });

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&encoded).unwrap();

        match decoded {
            DaemonRequest::ConfirmSession(request) => {
                assert_eq!(request.target, target);
                assert_eq!(request.target_uid, 1000);
                assert_eq!(request.detail, "mysql-gc:prod-ro");
            }
            other => panic!("expected ConfirmSession, got {other:?}"),
        }
    }

    // The pre-choice protocol types, kept separate to test actual old wire decoding.
    #[derive(Debug, Serialize, Deserialize)]
    struct LegacyConfirmSessionRequest {
        target: ConfirmSessionTarget,
        target_uid: u32,
        title: String,
        message: String,
        detail: String,
    }

    #[derive(Debug, Serialize, Deserialize)]
    enum LegacyDaemonRequest {
        ConfirmSession(LegacyConfirmSessionRequest),
    }

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    enum LegacyConfirmSessionResponse {
        Confirmed,
        Denied { reason: String },
        Error { message: String },
    }

    fn legacy_request() -> LegacyConfirmSessionRequest {
        LegacyConfirmSessionRequest {
            target: ConfirmSessionTarget::Terminal {
                leader_pid: 4242,
                leader_start_time: 987_654,
                tty_device: 34816,
            },
            target_uid: 1000,
            title: "Secrets Broker".into(),
            message: "Unlock credentials?".into(),
            detail: "mysql-gc:prod-ro".into(),
        }
    }

    fn valid_choices() -> ConfirmSessionChoices {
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

    #[test]
    fn legacy_confirm_session_request_is_wire_compatible_in_both_directions() {
        let original = legacy_request();
        let legacy_bytes =
            rmp_serde::to_vec(&LegacyDaemonRequest::ConfirmSession(original)).unwrap();
        let decoded: DaemonRequest = rmp_serde::from_slice(&legacy_bytes).unwrap();
        let DaemonRequest::ConfirmSession(request) = &decoded else {
            panic!("expected ConfirmSession")
        };
        assert!(request.choices.is_none());
        assert_eq!(request.detail, "mysql-gc:prod-ro");
        let new_bytes = rmp_serde::to_vec(&decoded).unwrap();
        assert_eq!(new_bytes, legacy_bytes);
        let LegacyDaemonRequest::ConfirmSession(old) = rmp_serde::from_slice(&new_bytes).unwrap();
        assert_eq!(old.target, request.target);
        assert_eq!(old.target_uid, request.target_uid);
        assert_eq!(old.title, request.title);
        assert_eq!(old.message, request.message);
        assert_eq!(old.detail, request.detail);
    }

    #[test]
    fn choice_confirm_session_request_roundtrips() {
        let old = legacy_request();
        let choices = valid_choices();
        let request = DaemonRequest::ConfirmSession(ConfirmSessionRequest {
            target: old.target,
            target_uid: old.target_uid,
            title: old.title,
            message: old.message,
            detail: old.detail,
            choices: Some(choices.clone()),
        });
        let encoded = rmp_serde::to_vec(&request).unwrap();
        let DaemonRequest::ConfirmSession(decoded) = rmp_serde::from_slice(&encoded).unwrap()
        else {
            panic!("expected ConfirmSession")
        };
        assert_eq!(decoded.choices, Some(choices));
        assert!(rmp_serde::from_slice::<LegacyDaemonRequest>(&encoded).is_err());
    }

    #[test]
    fn choice_session_label_may_be_omitted() {
        let mut choices = valid_choices();
        choices.session_label = None;
        let encoded = rmp_serde::to_vec(&choices).unwrap();
        assert_eq!(
            rmp_serde::from_slice::<ConfirmSessionChoices>(&encoded).unwrap(),
            choices
        );
    }

    #[test]
    fn legacy_confirm_session_responses_are_wire_compatible() {
        for original in [
            LegacyConfirmSessionResponse::Confirmed,
            LegacyConfirmSessionResponse::Denied {
                reason: "user denied".into(),
            },
            LegacyConfirmSessionResponse::Error {
                message: "invalid target".into(),
            },
        ] {
            let old_bytes = rmp_serde::to_vec(&original).unwrap();
            let decoded: ConfirmSessionResponse = rmp_serde::from_slice(&old_bytes).unwrap();
            let new_bytes = rmp_serde::to_vec(&decoded).unwrap();
            assert_eq!(new_bytes, old_bytes);
            let decoded_old: LegacyConfirmSessionResponse =
                rmp_serde::from_slice(&new_bytes).unwrap();
            assert_eq!(decoded_old, original);
        }
    }

    #[test]
    fn typed_confirm_session_responses_cannot_decode_as_legacy_approval() {
        for original in [
            ConfirmSessionResponse::Selected { decision_id: 20 },
            ConfirmSessionResponse::Selected { decision_id: 30 },
            ConfirmSessionResponse::Declined,
            ConfirmSessionResponse::Unavailable,
        ] {
            let bytes = rmp_serde::to_vec(&original).unwrap();
            assert_eq!(
                rmp_serde::from_slice::<ConfirmSessionResponse>(&bytes).unwrap(),
                original
            );
            assert!(rmp_serde::from_slice::<LegacyConfirmSessionResponse>(&bytes).is_err());
        }
    }

    #[test]
    fn choice_validation_requires_valid_count_unique_ids_deny_and_bounded_labels() {
        let valid = valid_choices();
        assert_eq!(valid.validate(), Ok(()));
        let mut choices = valid.clone();
        choices.decisions.remove(1);
        assert_eq!(choices.validate(), Ok(()));
        choices.decisions.remove(0);
        assert!(choices.validate().is_err());
        let mut choices = valid.clone();
        choices.decisions.push(ConfirmSessionDecision {
            id: 40,
            label: "Other".into(),
        });
        assert_eq!(choices.validate(), Ok(()));
        choices.decisions.push(ConfirmSessionDecision {
            id: 50,
            label: "Extra".into(),
        });
        assert!(choices.validate().is_err());
        let mut choices = valid.clone();
        choices.decisions[1].id = choices.deny;
        assert!(choices.validate().is_err());
        let mut choices = valid.clone();
        choices.deny = 999;
        assert!(choices.validate().is_err());
        for invalid in [" ".into(), "x\ny".into(), "a".repeat(129)] {
            let mut choices = valid.clone();
            choices.decisions[0].label = invalid;
            assert!(choices.validate().is_err());
        }
        let mut choices = valid.clone();
        choices.session_label = Some("a".repeat(257));
        assert!(choices.validate().is_err());
        choices.session_label = None;
        choices.decisions[0].label = "a".repeat(128);
        assert_eq!(choices.validate(), Ok(()));
    }

    #[test]
    fn confirm_session_response_roundtrip() {
        for response in [
            ConfirmSessionResponse::Confirmed,
            ConfirmSessionResponse::Denied {
                reason: "user denied".into(),
            },
            ConfirmSessionResponse::Error {
                message: "target session unavailable".into(),
            },
        ] {
            let encoded = rmp_serde::to_vec(&response).unwrap();
            let decoded: ConfirmSessionResponse = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{response:?}"));
        }
    }

    #[test]
    fn polkit_reply_roundtrip() {
        for reply in [
            PolkitReply::Allowed,
            PolkitReply::Denied,
            PolkitReply::Error {
                message: "boom".into(),
            },
        ] {
            let encoded = rmp_serde::to_vec(&reply).unwrap();
            let decoded: PolkitReply = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(format!("{decoded:?}"), format!("{reply:?}"));
        }
    }

    #[test]
    fn auth_request_roundtrip() {
        let request = AuthRequest {
            target: PathBuf::from("/usr/bin/test"),
            args: vec!["--flag".into(), "value".into()],
            env: HashMap::from([("KEY".into(), "VALUE".into())]),
            password: String::new(),
            confirm_only: false,
            prompt_title: None,
            prompt_message: None,
            prompt_detail: None,
            prompt_process: None,
        };

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: AuthRequest = rmp_serde::from_slice(&encoded).unwrap();

        assert_eq!(decoded.target, request.target);
        assert_eq!(decoded.args, request.args);
        assert_eq!(decoded.env, request.env);
    }

    #[test]
    fn auth_request_roundtrip_with_prompt_text() {
        let request = AuthRequest {
            target: PathBuf::from("/usr/bin/test"),
            args: Vec::new(),
            env: HashMap::new(),
            password: String::new(),
            confirm_only: true,
            prompt_title: Some("Config access request".into()),
            prompt_message: Some("Allow this config access?".into()),
            prompt_detail: Some("/home/osso/.config/example".into()),
            prompt_process: Some((42, 7)),
        };

        let encoded = rmp_serde::to_vec(&request).unwrap();
        let decoded: AuthRequest = rmp_serde::from_slice(&encoded).unwrap();

        assert_eq!(decoded.prompt_title, request.prompt_title);
        assert_eq!(decoded.prompt_message, request.prompt_message);
        assert_eq!(decoded.prompt_detail, request.prompt_detail);
        assert_eq!(decoded.prompt_process, request.prompt_process);
    }

    #[test]
    fn auth_response_variants_roundtrip() {
        let responses = vec![
            AuthResponse::Success { pid: 12345 },
            AuthResponse::AuthFailed,
            AuthResponse::Denied {
                reason: "not allowed".into(),
            },
            AuthResponse::UnknownTarget,
            AuthResponse::Error {
                message: "something went wrong".into(),
            },
            AuthResponse::ConfirmationDeclined,
            AuthResponse::ConfirmationUnavailable,
        ];

        for response in responses {
            let encoded = rmp_serde::to_vec(&response).unwrap();
            let decoded: AuthResponse = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(format!("{:?}", decoded), format!("{:?}", response));
        }
    }

    #[test]
    fn policy_rule_defaults() {
        let toml = r#"
            target = "/usr/bin/test"
        "#;
        let rule: PolicyRule = toml::from_str(toml).unwrap();

        assert_eq!(rule.target, PathBuf::from("/usr/bin/test"));
        assert!(rule.allow_groups.is_empty());
        assert!(rule.allow_users.is_empty());
        assert!(matches!(rule.auth, AuthRequirement::Confirm));
        assert_eq!(rule.cache_timeout, 300);
    }

    #[test]
    fn policy_rule_full() {
        let toml = r#"
            target = "/usr/bin/test"
            allow_groups = ["wheel", "sudo"]
            allow_users = ["admin"]
            auth = "none"
            cache_timeout = 600
        "#;
        let rule: PolicyRule = toml::from_str(toml).unwrap();

        assert_eq!(rule.target, PathBuf::from("/usr/bin/test"));
        assert_eq!(rule.allow_groups, vec!["wheel", "sudo"]);
        assert_eq!(rule.allow_users, vec!["admin"]);
        assert!(matches!(rule.auth, AuthRequirement::None));
        assert_eq!(rule.cache_timeout, 600);
    }

    #[test]
    fn auth_requirement_variants() {
        assert!(matches!(
            toml::from_str::<PolicyRule>("target = \"/bin/x\"\nauth = \"none\"")
                .unwrap()
                .auth,
            AuthRequirement::None
        ));
        assert!(matches!(
            toml::from_str::<PolicyRule>("target = \"/bin/x\"\nauth = \"confirm\"")
                .unwrap()
                .auth,
            AuthRequirement::Confirm
        ));
        assert!(matches!(
            toml::from_str::<PolicyRule>("target = \"/bin/x\"\nauth = \"password\"")
                .unwrap()
                .auth,
            AuthRequirement::Password
        ));
        assert!(matches!(
            toml::from_str::<PolicyRule>("target = \"/bin/x\"\nauth = \"deny\"")
                .unwrap()
                .auth,
            AuthRequirement::Deny
        ));
    }
}
