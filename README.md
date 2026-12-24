# authd

A minimal privilege escalation daemon for Wayland, with a replacement for the polkit daemon (`authd-polkitd`). See [the switch](#polkit-authority-switch) for its state on a machine.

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
│  D-Bus service ──► authd-polkitd ──► authd ──► dialog           │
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

### authd-polkitd (polkit authority)
Owns `org.freedesktop.PolicyKit1` in place of the stock `polkitd`, when it is switched on. It runs as
user `polkitd`, reads the installed `.policy` files, and asks authd for the confirmation dialog.
There is no password. The rules are a table in `polkit-authority/src/rules.rs`; a new `.rules` file
has no effect. The spec is [docs/specs/polkit-authority.md](docs/specs/polkit-authority.md).

### authd-polkit-agent (polkit authentication agent)
Used only with the stock `polkitd`. It runs in the graphical session of the user and registers as the
authentication agent. It sends each question to authd, which shows the confirmation dialog. After an
approval, authd gives the answer to `polkitd`, which trusts it because authd is root.

### authd-policy (library)
Shared policy engine used by both authd and authsudo.

### authd-protocol (library)
Shared types for daemon communication (AuthRequest, AuthResponse, ConfirmSessionRequest, ConfirmSessionResponse, PolicyRule).

## Secrets Broker confirmation

The Secrets Broker may request confirmation for one verified generic `Agent` identity by sending a `ConfirmSessionRequest` to authd. Only a caller whose socket executable is exactly `/usr/bin/secrets-broker` is accepted for this flow.

Authd independently validates the claimed `ConfirmSessionTarget` before showing the dialog. The target uses one generic Agent validation path shared by the existing Pi/pi-dev family and configured Claude Code/Codex harness families; direct terminal remains the fallback target.

For the Pi/pi-dev family, authd validates the exact process generation and same-UID process identity. Nested Pi runners may resolve to the existing outer generation, and Pi does not require terminal origin. Authd validates the process start time, executable identity, UID, Wayland session environment, runtime-directory ownership, and final start-time stability.

For a configured harness family, authd matches the kernel process command name against the configured `executable_names` (`claude` or `codex`) through one best-effort family boundary. It independently validates the selected live process PID/start time, executable device/inode, target UID/GID, and a same-UID verified terminal origin; the harness must remain in that terminal session, with matching session and nonzero controlling TTY. Wayland/runtime environment and runtime-directory ownership are validated from the harness session, and the harness and terminal leader are rechecked for start-time stability. Authd does not canonicalize launcher files, so a launcher symlink retarget does not affect an already-running process. Claude `!` commands and ordinary Claude shell descendants share the Claude Agent generation; Codex uses its own family.

The broker resolves Agent families in preference order: Pi/pi-dev first, configured Claude/Codex harnesses next, then direct terminal. Authd independently validates the same kind and family named by the broker. Grants do not cross Agent families or process generations. The dialog is launched as the validated target UID/GID with the validated session environment. Without choices, the response is `Confirmed`, `Denied`, or `Error`. Disconnecting the broker stops response delivery, but authd continues supervising the dialog through teardown and recovery.

### Typed confirmation choices

`ConfirmSessionRequest.choices` optionally carries `ConfirmSessionChoices`:

- `decisions`: two to four `ConfirmSessionDecision { id: u32, label: String }` entries. IDs must be unique.
- `deny`: the ID of exactly one offered decision, selected by default or by Escape.
- `session_label`: optional display text appended to the detail, such as `pi session authd (rootRef)`.

Decision labels must be nonblank, contain no control characters and occupy at most 128 UTF-8 bytes. The optional session label follows the same restrictions with a 256-byte limit. Invalid choices return `Error` before a dialog is launched.

The choice dialog retains the title, message, detail, target validation, session lock serialization and watchdogs of the normal confirmation. A selection returns `Selected { decision_id }`, including the deny ID. Explicit denial or cancellation without a selection returns `Declined`, timeout returns `Unavailable`, and a dialog error returns `Error`. Authd does not interpret IDs or store session grants. The three typed outcomes are returned only for choice requests; an omitted `choices` field preserves the previous MessagePack request representation and responses. A caller requesting choices must not treat a legacy `Confirmed` as a typed grant.

The choice prompt requires a `session-dialog` binary that supports the typed selection protocol (commit `c55e924` or later).

## Pi session approval for authsudo

On `agent-server`, `deploy.sh` installs only the daemon, its system service, `authsudo`, and the execution-host configuration in `etc/authd/agent-server.toml`. It leaves desktop authentication components and policy files alone.

With `/etc/authd/pi-sessions.toml` (see `etc/authd/pi-sessions.toml.example`), Pi Desktop prompts when a call that requires confirmation comes from an attested Pi session without a valid grant. The choices are `Allow once`, `Allow for this pi session`, and `Deny`. Desktop hosts keep the session-lock dialog for confirmation calls that Pi does not attest.

The `agent-server` policy requires both immediate and confirmation decisions to go through `PiConfirm`. A policy-permitted call can run only if Pi verifies that the caller belongs to an active local Pi session tree and the call has a valid session grant or receives approval in Pi Desktop. An explicit `unknown` result, any classification error, or a Pi outage denies the call. Foreign roots are denied without a prompt. There is no session-lock or immediate-execution fallback. For SSH administration on `agent-server`, use password-based `sudo`, not `authsudo`.

A session grant covers policy-permitted calls in the whole tree. Authd saves the grant for the attested root generation, so it survives restarts in that generation. Archiving the root invalidates saved grants and prevents pending session approvals from granting access after restore. The restored tree needs fresh approval. See [docs/specs/pi-session-authsudo.md](docs/specs/pi-session-authsudo.md).

## Config Guard approval in Pi

With the same configuration, a Config Guard question about a process in an attested Pi session also appears in Pi Desktop, with the same three choices as authsudo. Its session grants are separate from authsudo grants. See [docs/specs/pi-session-config-access.md](docs/specs/pi-session-config-access.md).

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

On desktop hosts, the script builds with `--locked`, installs the files from `install-files.sh`, and restarts `authd.service`. The new authd must answer within 10 seconds (`authctl --check`, without a dialog). If a step after the build fails, the script restores the previous files from `/usr/lib/authd/previous` and starts the previous authd, so authsudo stays available. If the previous authd does not answer either, the script prints the recovery commands. Keep a root shell open for them, because authsudo does not work then. It restarts `polkit.service` when that unit runs `authd-polkitd`, because authd refuses questions from a replaced binary. It restarts `authd-polkit-agent.service` only when that unit is enabled or active. With `DESTDIR`, the script only installs below that directory. Install the separate `session-dialog` project first. It must already have installed `/usr/bin/session-dialog`, with mode 0711. A build needs its commit `c55e924`.

`deploy.sh` does not change which polkit authority runs.

### polkit authority switch

Run these commands with authsudo. `USER` is the user of the graphical session.

```bash
/usr/lib/authd/polkit-switch trial USER     # authd-polkitd. Rollback after 10 minutes or at boot
/usr/lib/authd/polkit-switch keep USER      # make the trial permanent
/usr/lib/authd/polkit-switch rollback USER  # stock polkitd and authd-polkit-agent
```

After a failure the exit code is not 0. Then either the stock polkitd runs with the agent, or authd-polkitd runs with the rollback timer, which tries again every 10 minutes. A `rollback` that fails before its first change leaves a kept setup as it was.

The switch is a drop-in for the stock `polkit.service`. The polkit package stays installed. This command shows the active authority: `authd`, or `js` for the stock one.

```bash
busctl get-property org.freedesktop.PolicyKit1 /org/freedesktop/PolicyKit1/Authority org.freedesktop.PolicyKit1.Authority BackendName
```

### Tests

- `./run-tests.sh`: format, unit tests and clippy.
- `polkit-authority/tests/parity.py target/release/authd-polkitd`: compares each installed action with the stock `polkitd`. Run it after an update of polkit or of a package with `.policy` or `.rules` files.
- `polkit-authority/tests/switch.py`: tests the switch, the rollback and real clients in a container. It needs a release build.

Both Python tests run in private namespaces and do not change the host.

## Verified deployment state

`aso`, 2026-12-23: authd and authsudo `cd16a21` with session-dialog `c55e924`. `authd-polkitd` is the permanent polkit authority since 19:41 CST. On the real screen, confirm and decline worked for authsudo and for a systemd action through polkit. `authsudo <command> --version` shows the dialog. Not tested yet: a boot with `authd-polkitd`.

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
| `none`     | Run immediately                  | Run immediately on desktops. On `agent-server`, require `PiConfirm` with an active local Pi session and a grant or approval. |
| `confirm`  | Show dialog (default)            | On desktops, use Pi Desktop for attested sessions or the lock dialog otherwise. On `agent-server`, require `PiConfirm` as for `none`. |
| `password` | Error: use authsudo              | Same as `confirm` |
| `deny`     | Reject                           | Reject                           |

Password-based `sudo` is separate from these rules.

### Matching Rules

1. Exact path match takes priority
2. Wildcard `*` matches any command
3. User must be in `allow_users` OR a member of `allow_groups`

### Trusted Callers

The `allow_callers` field works like `allow_users` and `allow_groups` - it authorizes which binaries can run the target. The caller is identified via `/proc/<pid>/exe`.

On desktop hosts, `allow_callers` with `auth = "none"` lets a matching caller run without confirmation. On `agent-server`, it does not bypass `PiConfirm`.

## Installation

### Arch Linux

```bash
cd /path/to/authd
makepkg -si
```

### Manual

Use `./deploy.sh` for the host-specific installation described above. For manual desktop installation:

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

### Allow the wheel group without confirmation on desktop hosts

On desktop hosts, this example skips confirmation. On `aso`, use `auth = "confirm"` instead. On `agent-server`, this example does not bypass `PiConfirm`.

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

### Allow Claude Code to run commands without prompts on desktop hosts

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
- **Dialogs**: Appear only on the compositor that controls the active screen session. Other processes of the same user can still send input to that compositor. See [docs/specs/dialog-display.md](docs/specs/dialog-display.md)
- **PAM**: Password verification uses system PAM (`/etc/pam.d/authd`)

## Comparison with polkit

| Feature           | authd                  | polkit                    |
|-------------------|------------------------|---------------------------|
| Config format     | TOML                   | XML + JavaScript          |
| D-Bus usage       | `authd-polkitd` and the agent | full Authority + agents |
| GUI toolkit       | iced (Wayland-native)  | GTK                       |
| CLI support       | authsudo               | pkexec only               |

The protocol of authd is msgpack over a Unix socket. Only `authd-polkitd` and `authd-polkit-agent` use D-Bus.

## License

MIT
