# polkit authority

`authd-polkitd` replaces the stock `polkitd` and the per-user `authd-polkit-agent` on aso. It owns `org.freedesktop.PolicyKit1` on the system bus, decides from the installed `.policy` files, and asks authd for the confirmation dialog. It is a separate process of this project and does not run as root. Built and tested on 2026-12-23. The stock service stays live until the user approves the switch.

Evidence: polkit 128-1, systemd 262.2-1, dbus-broker 37-3, all on aso. "Stock" means the polkit 128 source and that installed version.

## Evidence

### Callers

`S` = subject `system-bus-name`. `P` = subject `unix-process`. Flag 1 = allow user interaction, flag 2 = always check.

| Item | State on aso | Evidence | Request | Decision |
|---|---|---|---|---|
| systemd daemons (`logind`, `machined`, `hostnamed`, `timedated`, `localed`, PID 1, others) | live | `src/shared/bus-polkit.c` | D-Bus: S. Varlink: P with `pidfd` and `uid`. Flags 0 or 1, some details | keep |
| `logind` power actions with inhibitors | live | `login/logind-shutdown.c:165` | S, flag 2, also for root | keep flag 2 |
| `logind-rs` | prepared | `src/polkit.rs` | S, no details, flags 0 or 1 | keep |
| NetworkManager | live | strings of the binary | `CheckAuthorization`, `CancelCheckAuthorization`, reads `Changed` | keep |
| `networkmanager-rs` | prepared | `src/polkit.rs` | S, no details, flag 1 | keep |
| udisks2 | live | links libpolkit-gobject | S, details for the message, flags 0 or 1 | keep |
| `udisks-rs` | prepared | `src/polkit.rs` | S, details for the message, flags 0 or 1 | keep |
| `resolved-rs` | live | `src/bus.rs` | S, or P with `pidfd` and `uid`. Flags 0 or 1 | keep |
| `rtkit-rs` | live | `src/service.rs` | P with `pid`, `start-time`, `uid`. Flags 0 | keep |
| `power-profiles-rs` | live | `src/polkit.rs` | S, flags 0 | keep |
| `accounts-rs`, `upower-rs`, `timesyncd-rs`, `cups-rs` | live | no polkit call in the source | none | nothing needed |
| Config Guard, authsudo, `authd-pkexec` | live | no polkit call in the source | none. They use the authd socket | nothing needed |
| fwupd | starts on demand | links libpolkit-gobject | S | keep |
| `gvfsd-admin` | starts on demand | links libpolkit-gobject | P with `pid`, `start-time`, `uid` | keep |
| ModemManager, pcscd | installed, inactive | link libpolkit-gobject | S, P. pcscd is an action owner, not root | keep, no extra code |
| flatpak | not installed | `/usr/bin/flatpak` is absent | none | nothing needed |
| `systemctl`, `loginctl`, `busctl`, `udisksctl` in a terminal | live | `shared/polkit-agent.c` starts `pkttyagent` | registers a text agent | see "Agent methods" |
| `run0` | installed, no use found in the project repositories | `run/run.c:3031` | temporary authorization methods | removed |

The authd journal from 2026-12-08 to 2026-12-23 (16,372 lines) contains no polkit question. In that time all polkit answers that were needed came without a dialog. The dialog path is kept because NetworkManager, udisks and `systemctl` can still need it.

### Interface parts

| Part | Used by | Decision |
|---|---|---|
| `CheckAuthorization` | all callers | build |
| `CancelCheckAuthorization` | NetworkManager, libpolkit | build |
| `Changed` | NetworkManager | build |
| `BackendName`, `BackendVersion`, `BackendFeatures` | libpolkit | build |
| `RegisterAuthenticationAgentWithOptions`, `UnregisterAuthenticationAgent` | `pkttyagent`, which `systemctl` starts | accept and ignore. authd shows the dialog. An error would print a message for each `systemctl` command in a terminal |
| `RegisterAuthenticationAgent` | desktop agents. `authd-polkit-agent` is the only one that runs | removed |
| `AuthenticationAgentResponse`, `AuthenticationAgentResponse2` | the agent and authd | removed |
| `EnumerateActions` | `pkaction` only | removed |
| `EnumerateTemporaryAuthorizations`, both `Revoke` methods | `pkcheck` options and `run0` only | removed |
| Subject `unix-session` | the agent registration and `pkcheck` only | removed for `CheckAuthorization` |
| `auth_admin_keep`, `auth_self_keep` | 196 of 292 actions, 176 of them for active sessions | build |
| `imply` and `owner` annotations | systemd, fwupd | build |
| `exec.path` annotations | stock `pkexec` only | ignored. `authd-pkexec` is installed |

### Policy files

There are 40 files with 292 actions in `/usr/share/polkit-1/actions`. The other three stock directories do not exist: `/etc/polkit-1/actions`, `/run/polkit-1/actions` and `/usr/local/share/polkit-1/actions`. The new process reads all of the `.policy` files, so a package update stays effective.

### Rule files

`/etc/polkit-1/rules.d` is empty. These are the files in `/usr/share/polkit-1/rules.d`:

| File | Result on aso | New form |
|---|---|---|
| `50-default.rules` | administrators are the members of `wheel` | code |
| `org.freedesktop.NetworkManager.rules` | `settings.modify.system`: yes for `wheel` in a local session | code |
| `org.gtk.vfs.file-operations.rules` | `file-operations-helper`: yes for `wheel` in a local, active session | code |
| `org.freedesktop.fwupd.rules`, first rule | `update-internal`: yes for `wheel` in a local, active session | code |
| `org.freedesktop.upower.rules` | five `login1.*-ignore-inhibit` actions: yes for root. Needed with flag 2 | code |
| `fwupd-refresh.rules` | `get-remotes`, `refresh-remote`: yes for user `fwupd` | code |
| `org.freedesktop.fwupd.rules`, second rule | user `fwupd-refresh` does not exist | removed |
| `systemd-networkd.rules` | user `systemd-network` exists, but networkd does not run | removed |
| `empower.rules` | group `empower` has no members | removed |
| `10-systemd-logind-root-ignore-inhibitors.rules.example` | polkit does not read `.example` files | nothing needed |

The rules are a small table in the code. A new `.rules` file has no effect. The parity test compares the stock rule directory with this list and fails if a file is added or changed.

## Design

### Where the code runs

| Subject | Inside authd (root) | Separate process (user `polkitd`) |
|---|---|---|
| Who can send data to the parser | each local user, directly to a root process | each local user, but to a process without privileges |
| Crash, hang or memory growth | stops authsudo, Pi grants and Config Guard questions | stops polkit answers only. systemd starts it again |
| Damage after a takeover | root | all polkit actions, the same as stock polkitd |
| Data that it needs | all available | all available: bus credentials, `/proc`, `/run/systemd/sessions`, `/run/systemd/users`, group database |
| Memory | saves two processes, about 17 MB RSS today | saves two processes and adds one. In the container test: polkitd 11.6 MB and agent 6.0 MB before, authd-polkitd 5.8 to 8.2 MB after |
| D-Bus policy and activation | needs a new bus policy for root | the stock policy already lets `polkitd` own the name |

**Choice: the separate process.** authd is the only path to root on this machine, and it must not depend on a public bus parser. The cost is one small process.

### Flow

1. A daemon calls `CheckAuthorization`. The bus supplies the sender's uid and process descriptor.
2. `authd-polkitd` applies the stock decision order: caller check, action, root, session, rules, temporary authorization, `imply`, then challenge.
3. If a dialog is needed and permitted, it sends the uid, the session, the action and the message to `/run/authd.sock`.
4. authd accepts this request only from the main program of `polkit.service`: the kernel peer credentials must give the uid of `polkitd`, the program must be `/usr/bin/authd-polkitd`, and the process must be in the cgroup of the service. Only systemd can put a process there. It reads the display variables from the user manager of that uid with a child process that runs as that uid. It shows the session-lock dialog on the [screen of the user](dialog-display.md).
5. `authd-polkitd` checks that the subject and the caller still exist, stores a temporary authorization if the action permits it, and answers.

There is no fallback to the stock polkitd.

### Live switch

A drop-in for the stock `polkit.service` replaces `ExecStart`. The unit name, the bus activation file, the user and the stock hardening do not change, so activation cannot start the stock polkitd. The stock package stays installed. authd keeps the old agent request until the trial is accepted.

`/usr/lib/authd/polkit-switch` has three commands:

- `trial USER`: puts the drop-in in `/run`, stops the agent and checks the new service. It goes back at once if the service does not start. A timer goes back after 10 minutes and repeats until the rollback succeeds. A reboot also goes back.
- `keep USER`: puts the drop-in in `/etc`, and stops the timer.
- `rollback USER`: removes the drop-in, and starts the stock polkitd and the agent.

After a failure the exit code is not 0, and one of two complete setups runs: stock polkitd with the agent, or authd-polkitd with the timer. The agent unit has a condition on the drop-in files, so it cannot start next to authd-polkitd, also at a login.

authsudo does not use polkit, so it is available in each state. `deploy-root.sh` saves each file that it replaces in `/usr/lib/authd/previous`. The new authd must answer `authctl --check` within 10 seconds. After each failure the script restores the files, links and modes, removes the added files, and makes the same check with the previous authd. If that fails too, it reports the state of the unit and prints the recovery commands for a root shell. An empty directory that it created can stay.

## What it must do

- [x] Take the caller identity only from the bus. Refuse a claimed uid that is not the uid of the process.
- [x] Permit questions about another uid, or with details, only from root or an action owner.
- [x] Bind a process subject to its start time or process descriptor, and to its uid.
- [x] Choose `allow_active`, `allow_inactive` or `allow_any` as stock does, also for services and SSH sessions.
- [x] Give root a yes, except with flag 2.
- [x] Return an error for an unknown action.
- [x] Return the challenge without a dialog when interaction is not permitted or the subject has no local graphical session.
- [x] Return "not authorized" after a refusal, a timeout, a dialog error or a lost authd connection.
- [x] Give `polkit.dismissed` only after an explicit refusal by the user.
- [x] Keep a temporary authorization for 300 seconds at most, for one action. Bind it to the subject process and to processes that stock accepts as its siblings.
- [x] Make it unusable when the process or its session ends, and check that the administrator is still in `wheel`.
- [x] Do not store or return an approval after the caller has disconnected or cancelled.
- [x] Continue to answer other requests while a dialog is open.
- [x] Send `Changed` when a policy file changes (sessions flag 0) and when a session changes or ends (sessions flag 1), as stock does. NetworkManager then tells its clients to read their permissions again.
- [x] Have one polkit question at a time in the dialog queue of authd, so many questions cannot delay authsudo by more than one dialog.
- [x] Refuse the dialog request in authd from each process other than the main program of `polkit.service`, also with the uid of `polkitd`.

## Differences from stock

- A user without a local graphical session gets the challenge in all cases. Stock can ask for a password in an SSH terminal through `pkttyagent`. authd has no password model.
- A policy directory that does not exist at the start is not watched. After its creation, restart `polkit.service`.
- The removed interface parts give `UnknownMethod`.
- A new `.rules` file is ignored.
- A temporary authorization is not usable after its session ends. Stock can still accept it.
- An approval is not given if the subject exits while the dialog is open.
- The dialog needs a local Wayland session. Its owner must be in `wheel`, or be the subject user for `auth_self`.
- Questions from Pi sessions use the session-lock dialog, as they do today. authd has Pi questions only for authsudo and Config Guard.

## Implementation inventory

- `polkit-authority/src/actions.rs`: the `.policy` files. `session.rs` and `process.rs`: the state of the subject.
- `polkit-authority/src/rules.rs`: the rule table. `grants.rs`: temporary authorizations.
- `polkit-authority/src/authority.rs`: the decision. `watch.rs`: the `Changed` signal. `bus.rs`: the D-Bus interface and the question to authd.
- `authd/src/polkit.rs`: the check of the asking process, and the dialog.
- `polkit-authority/polkit-switch`, `polkit-authority/polkit-authd.conf`: the switch.

## Tests asserting this spec

- `polkit-authority/src/authority/tests.rs` and the unit tests in each module: caller rights, sessions, expiry, cancellation, failures.
- `authd/src/polkit.rs`: refused peers and untrusted text.
- `polkit-authority/tests/parity.py`: 292 actions, 16 places and three subject kinds against the stock polkitd, with the owners `systemd-resolve` and `pcscd` as callers, and the `Changed` signal. 25,444 cases, no unexpected difference on 2026-12-23. It fails if a process gives no reply or a stock rule file changes.
- `polkit-authority/tests/switch.py`: trial, keep, manual, timed and automatic rollback, a failure of each call in the switch and in the deploy, a new authd that ends or gives no answer, a previous authd that does not start, NetworkManager, 200 questions at the same time, activation by the bus, a crash, a stopped authd, a question from another process, and `systemctl`, `busctl`, `systemd-run`, `loginctl`, `hostnamectl` below a real systemd.

Time from authsudo to its answer while 200 polkit questions are open, with dialogs that end after 0.2 s: 14 to 24 s with the stock polkitd and the agent, 0.2 to 0.3 s with authd-polkitd.

Not tested: the real `session-dialog` on the live Wayland session through this path, and a wait of the real 300 seconds.
