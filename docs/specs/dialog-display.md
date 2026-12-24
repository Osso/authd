# Display of the dialogs

authd shows each session-lock dialog only on the compositor that controls the active screen session. Before this change, a caller could name another Wayland socket. A process of the user that listens there could then answer the dialog without the user. This spec applies to all callers: authsudo, Config Guard, Secrets Broker (confirmation and typed choices), polkit and the recovery dialog.

## What it must do

- [x] Read the active session of `seat0`, its `UID` and its `CONTROLLER` from the logind state files in `/run/systemd`. Refuse the dialog if one of them is missing.
- [x] Refuse if the session belongs to a user other than the dialog user. A root caller can use the screen of each user, because authsudo is setuid and Config Guard is a service.
- [x] Connect to the socket that the caller names, and refuse if the kernel peer is not the process that owns the `CONTROLLER` bus name. Compare the pid and the pidfd inode, so a reused pid does not match.
- [x] Give this connection to the dialog. The dialog gets no display name and no runtime directory, so it cannot open another display.
- [x] Draw this dialog in shared memory, without EGL and Vulkan. EGL opens a second connection to a display that it finds by name; without one, it cannot draw in the window.
- [x] Do the same check again for the recovery dialog. Release the lock only in the session that had the dialog.
- [x] Use no other display after a refusal. The caller gets the same answer as for a dialog error.
- [x] Refuse an attach to a dialog that runs as the user. This needs mode 0711 for `/usr/bin/session-dialog`, which the `deploy.sh` of session-dialog sets. authd is the only installed program that starts this file. appfw draws its dialogs in its own process.

A caller must still send `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR` and `XDG_SESSION_ID`. Thus an SSH login and a service user without them get no dialog, as before. Pi questions do not use the lock dialog. A caller in a nested or private compositor is now refused; before, its dialog appeared in that compositor.

## Known limits

The check proves which compositor shows the dialog. It does not make that compositor safe from other processes of the same user:

- niri lets each ordinary client create a virtual keyboard, also while a lock surface is shown. On 2026-12-23 `wtype` answered a real `session-dialog` with Enter, in a private niri of the installed version (v26.04-375-gd05d5017).
- With `kernel.yama.ptrace_scope = 0`, a process of the user can attach to niri. `aso` has 1 since 2026-12-23.
- A process of the user can change the niri user unit or its configuration for the next login.
- If the session has no controller, for example after niri was killed, a process of the user can take control of the session and act as its compositor.
- A process of the user can kill a dialog that runs as the user. The result is a refusal.

A `session-dialog` program before `eb1f031` becomes darker at each step of the countdown when the new authd starts it. Install session-dialog first.

Thus the dialog protects against mistakes and against a caller that names a false display. It is not a boundary against a hostile process of the user.

The pidfd inode is unique from Linux 6.9. On an older kernel only the pid is compared.

## Implementation inventory

- `authd/src/display.rs`: the session, the controller and the comparison.
- `authd/src/dialog.rs`: connects when the dialog has its turn, and again for the recovery.
- session-dialog, `src/lib.rs`: `spawn_dialog` and `spawn_selection_dialog` accept the connection. Commit `c55e924` or later.

## Tests asserting this spec

- `authd/src/display/tests.rs`: right and wrong process, the same pid with another pidfd, missing controller, other user, root caller.
- `polkit-authority/tests/switch.py`: false display through authsudo and through polkit, no controller, another controller, recovery after a crash, and the attach with modes 0755 and 0711.
- `polkit-authority/tests/dialogs.py`, which `switch.py` runs: real dialogs in a private niri that is the session controller, without a Vulkan device. Confirm and decline for authsudo in a terminal and in a user service, Config Guard, Secrets Broker with and without choices, and polkit, with each mix of the installed and the new authd and session-dialog. The pictures are compared with the installed versions.
