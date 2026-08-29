# authd

A minimal privilege escalation daemon for Wayland, designed as a polkit replacement.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        GUI Flow                                  │
│  User App ──► authctl ──► authd ──► systemd-run ──► Target      │
│              (dialog)    (daemon)    (scoped)                    │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                        CLI Flow                                  │
│  Terminal ──► authsudo ──► exec() ──► Target                    │
│              (setuid)    (replaces process)                      │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                     polkit Compat Flow                           │
│  Legacy App ──► pkexec (shim) ──► authctl ──► authd ──► Target  │
└─────────────────────────────────────────────────────────────────┘
```

## Components

### authd (daemon)
Root daemon listening on `/run/authd.sock`. Receives auth requests, checks policies, and spawns processes via `systemd-run --scope`. Confirmation requests run in a separate `session-dialog` child process. If the client disconnects before the decision, authd continues supervising the dialog and cleanup without writing a response to the closed socket.

### authctl (GUI client)
Wayland layer-shell dialog for authorization. Shows command to run, handles user confirmation. Uses iced with Ayu Dark theme.

### authsudo (CLI)
Setuid binary for terminal use. Checks policies, optionally prompts for password via PAM, then `exec()`s the target. Inherits stdin/stdout/signals naturally.

### pkexec (compatibility shim)
Drop-in replacement for polkit's pkexec. Translates pkexec invocations to authctl.

### authd-polkit-agent (polkit authentication agent)
Runs in the user's graphical session and registers with the real `polkitd` as
the session's authentication agent (over D-Bus/zbus). When polkit needs the user
to authenticate (e.g. `systemctl` → `org.freedesktop.systemd1.manage-units`), it
forwards the request to the root `authd` daemon, which shows its confirm dialog
and — on approval — asserts `AuthenticationAgentResponse2` to polkitd. This is an
allow/forbid model: **no password**, just authd's existing confirmation. polkitd
trusts the response because authd is root (the same trust model as polkit's own
setuid `polkit-agent-helper-1`). Enable the shipped user unit with
`systemctl --user enable --now authd-polkit-agent`.

### authd-policy (library)
Shared policy engine used by both authd and authsudo.

### authd-protocol (library)
Shared types for daemon communication (AuthRequest, AuthResponse, ConfirmSessionRequest, ConfirmSessionResponse, PolicyRule).

## Secrets Broker confirmation

The Secrets Broker may request confirmation for one verified generic `Agent` identity by sending a `ConfirmSessionRequest` to authd. Only a caller whose socket executable is exactly `/usr/bin/secrets-broker` is accepted for this flow.

Authd independently validates the claimed `ConfirmSessionTarget` before showing the dialog. The target uses one generic Agent validation path shared by the existing Pi/pi-dev family and configured Claude Code/Codex harness families; direct terminal remains the fallback target.

For the Pi/pi-dev family, authd validates the exact process generation and same-UID process identity. Nested Pi runners may resolve to the existing outer generation, and Pi does not require terminal origin. Authd validates the process start time, executable identity, UID, Wayland session environment, runtime-directory ownership, and final start-time stability.

For a configured harness family, authd matches the kernel process command name against the configured `executable_names` (`claude` or `codex`) through one best-effort family boundary. It independently validates the selected live process PID/start time, executable device/inode, target UID/GID, and a same-UID verified terminal origin; the harness must remain in that terminal session, with matching session and nonzero controlling TTY. Wayland/runtime environment and runtime-directory ownership are validated from the harness session, and the harness and terminal leader are rechecked for start-time stability. Authd does not canonicalize launcher files, so a launcher symlink retarget does not affect an already-running process. Claude `!` commands and ordinary Claude shell descendants share the Claude Agent generation; Codex uses its own family.

The broker resolves Agent families in preference order: Pi/pi-dev first, configured Claude/Codex harnesses next, then direct terminal. Authd independently validates the same kind and family named by the broker. Grants do not cross Agent families or process generations. The dialog is launched as the validated target UID/GID with the validated session environment. The response is `Confirmed`, `Denied`, or `Error`. Disconnecting the broker stops response delivery, but authd continues supervising the dialog through teardown and recovery.

## Operational behavior

### Confirmation lifecycle

Authd gives each `session-dialog` a 15-second user timeout and a 30-second hard watchdog. A caller disconnect stops response delivery without dropping the in-flight dialog cleanup. Normal deny, cancel, and timeout exits complete through the dialog's own `unlock_and_destroy` path. For legacy Exec confirmation callers, Deny or Cancelled becomes `ConfirmationDeclined`, while a normal timeout becomes `ConfirmationUnavailable`; policy rejection remains the separate `Denied` response. An abnormal exit or hard watchdog kills and reaps the child, checks the validated logind session, and starts a one-second replacement dialog when Niri still reports the session locked. Niri transfers a dead lock to the replacement client, which times out normally and releases it. Successful recovery also becomes `ConfirmationUnavailable`, while failed recovery remains an error. Authd verifies `LockedHint=no` before reporting recovery success. Secrets Broker and polkit confirmation remain fail-closed on both decline and unavailable outcomes. Concurrent confirmation serialization through recovery remains unproven.

### Verified post-deploy lifecycle evidence

- Caller-disconnect request `1636428-3` continued its in-flight dialog and ended with the session unlocked.
- Request `1702707-4` had its lock-owning `session-dialog` killed with `SIGKILL`; authd logged `dialog_abnormal_exit`, spawned and completed recovery, verified recovery, and observed `LockedHint=no`.
- Request `1702707-5` had its lock-owning child stopped with `SIGSTOP`; authd hard-timed out at `30015 ms`, verified recovery at `31203 ms`, returned `Decision::Deny` before config-guard's 35-second timeout, and left no dialog or lock.
- Live 15-second soft-timeout behavior remains unproven. Request `1702707-6` was confirmed at `1383 ms`, so it is not timeout evidence.
- Concurrent confirmation serialization through recovery remains unproven.

### Request-correlated diagnostics

Authd assigns each request a `request_id` and logs monotonic `elapsed_ms` values for connection acceptance, request decoding, operation start/completion, dialog spawn/completion, response writes, and caller disconnects. The child `session-dialog` process receives the same ID and logs its own startup, config decoding, application startup, and UI return stages. Inspect system logs with:

```bash
journalctl -u authd
```

### Deployment

Use the repository deployment script:

```bash
./deploy.sh
```

It builds with `--locked`, installs the authd binaries and service files, reloads/restarts the system `authd.service`, and reloads the current user manager. It restarts `authd-polkit-agent.service` only when that unit is enabled or already active; a disabled externally managed agent remains untouched. The separate `session-dialog` project must already have installed `/usr/bin/session-dialog`; authd launches that binary for confirmation dialogs.

## Verified deployment state

Deployment on 2026-08-05 used authd master `585c146fcaed1965abce47d4a5a54ed8f5d32d45` and Secrets Broker master `352d8b174a03fc76fb7de3dc5a19ff7f45daa041`. Installed `/usr/bin/authd` SHA-256 `86a1412560e66413ddca93b62800a0e464d17d3e3b19951c8cc94e894626027e` matches `target/release/authd`; installed `/usr/bin/secrets-broker` SHA-256 `e285d90fbf0c77d7daaebc1588fccc9a18eba200c26b254e84d104aefa18f23e` matches `target/release/secrets-broker`. `authd.service`, `authd-polkit-agent.service`, and `secrets-broker.service` were restarted and are active.

User-confirmed live Claude Code `mysql-gc` smoke succeeded: the journal showed `agent_name=Claude Code` and approval, followed by a successful typed operation without plaintext fallback. Codex is configured and behaviorally covered, but no live Codex process/session was available for smoke.

## Policy Configuration

Policies are TOML files in `/etc/authd/policies.d/`.

### Policy Format

```toml
[[rules]]
target = "/usr/bin/gparted"
allow_groups = ["wheel"]
allow_users = ["admin"]
allow_callers = ["/usr/bin/claude"]   # Trusted callers bypass auth
auth = "confirm"
cache_timeout = 300

[[rules]]
target = "*"                    # Wildcard matches any command
allow_groups = ["wheel"]
auth = "none"
```

### Auth Requirements

| Value      | GUI (authctl)                    | CLI (authsudo)                   |
|------------|----------------------------------|----------------------------------|
| `none`     | Run immediately                  | Run immediately                  |
| `confirm`  | Show dialog (default)            | Run immediately (no TTY dialog)  |
| `password` | Error: use authsudo              | Prompt for password via PAM      |
| `deny`     | Reject                           | Reject                           |

**Note:** Password authentication is only supported via `authsudo` in a terminal. The GUI flow intentionally doesn't support password entry.

### Matching Rules

1. Exact path match takes priority
2. Wildcard `*` matches any command
3. User must be in `allow_users` OR a member of `allow_groups`

### Trusted Callers

The `allow_callers` field works like `allow_users` and `allow_groups` - it authorizes which binaries can run the target. The caller is identified via `/proc/<pid>/exe`.

To allow Claude to run commands without confirmation, use `allow_callers` with `auth = "none"`.

## Installation

### Arch Linux

```bash
cd /path/to/authd
makepkg -si
```

### Manual

The canonical deployment path is `./deploy.sh`; it also restarts both authd services. For manual installation:

```bash
cargo build --release

# Daemon and client
install -Dm755 target/release/authd /usr/bin/authd
install -Dm755 target/release/authctl /usr/bin/authctl
install -Dm755 target/release/pkexec /usr/bin/authd-pkexec

# Setuid binary (important: mode 4755)
install -Dm4755 target/release/authsudo /usr/bin/authsudo

# Systemd service
install -Dm644 authd.service /usr/lib/systemd/system/authd.service

# PAM config
install -Dm644 etc/pam.d/authd /etc/pam.d/authd

# Create policy directory
install -dm755 /etc/authd/policies.d
```

## Usage

### Start the daemon

```bash
sudo systemctl start authd
```

### GUI authorization

```bash
authctl /usr/bin/gparted
```

### CLI authorization (sudo replacement)

```bash
authsudo ls -la /root
```

### polkit compatibility

```bash
# Symlink pkexec (after polkit updates, use the pacman hook)
ln -sf /usr/bin/authd-pkexec /usr/bin/pkexec
```

## Example Policies

### Allow wheel group without password

```toml
# /etc/authd/policies.d/wheel.toml
[[rules]]
target = "*"
allow_groups = ["wheel"]
auth = "none"
```

### Require password for sensitive tools

```toml
# /etc/authd/policies.d/sensitive.toml
[[rules]]
target = "/usr/bin/passwd"
allow_groups = ["wheel"]
auth = "password"

[[rules]]
target = "/usr/bin/visudo"
allow_users = ["admin"]
auth = "password"
```

### Deny specific commands

```toml
# /etc/authd/policies.d/deny.toml
[[rules]]
target = "/usr/bin/rm"
allow_groups = ["wheel"]
auth = "deny"
```

### Allow Claude Code to run commands without prompts

```toml
# /etc/authd/policies.d/claude.toml
[[rules]]
target = "*"
allow_callers = ["/usr/bin/claude"]
auth = "none"
```

## Security Model

- **authd**: Runs as root, validates caller via Unix socket credentials (SO_PEERCRED)
- **authsudo**: Setuid root, gets real UID via `getuid()`, checks policy before escalation
- **Policies**: Only files in `/etc/authd/policies.d/` are loaded (root-owned)
- **PAM**: Password verification uses system PAM (`/etc/pam.d/authd`)

## Comparison with polkit

| Feature           | authd                  | polkit                    |
|-------------------|------------------------|---------------------------|
| Config format     | TOML                   | XML + JavaScript          |
| Complexity        | ~2000 lines Rust       | ~50000 lines C            |
| D-Bus usage       | agent only (zbus)      | full Authority + agents   |
| GUI toolkit       | iced (Wayland-native)  | GTK                       |
| CLI support       | authsudo               | pkexec only               |

> **D-Bus note:** authd's own daemon protocol is D-Bus-free (msgpack over a Unix
> socket). The optional `authd-polkit-agent` does use D-Bus (zbus): it registers
> with the real `polkitd` as the session's authentication agent so that bare
> `systemctl`/`NetworkManager`/etc. prompts route through authd's confirm dialog
> instead of polkit-gnome. See "polkit authentication agent" below.

## License

MIT
