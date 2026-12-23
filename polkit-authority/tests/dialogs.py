"""Real dialogs in a private niri that controls the screen session of the container.

The installed authd and session-dialog of the host stand for the previous version. Without a
Vulkan device, a dialog that uses EGL needs a second connection to the compositor.
"""

import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

from switch import SWITCH, VICTIM, ask_shell, root, wait_for, wait_until

SHOTS = Path("/run/test/shots")
# TakeControl and the Wayland socket belong to one process, as in a niri session.
NIRI = """
import os, switch
switch.control_session("TakeControl", False)
os.set_inheritable(switch.SYSTEM_BUS.get_stream().get_socket().get_fd(), True)
os.execv("/usr/bin/niri", ["niri", "--config", "/run/test/niri.kdl"])
"""
NIRI_CONFIGURATION = """
hotkey-overlay { skip-at-startup; }
animations { off; }
"""
CAGE = """env WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman
LIBGL_ALWAYS_SOFTWARE=1 PYTHONPATH=/test/bin cage -d -- python3 -c""".split()
GRAPHICS = """[Service]
Environment=LIBGL_ALWAYS_SOFTWARE=1 VK_DRIVER_FILES=/nonexistent
"""
# Sends one request in the MessagePack form of authd_protocol and prints the reply.
CLIENT = """
import socket, sys
def pack(v):
    if v is None or isinstance(v, bool): return {None: b"\\xc0", False: b"\\xc2", True: b"\\xc3"}[v]
    if isinstance(v, int): return b"\\xcf" + v.to_bytes(8, "big")
    if isinstance(v, str): return b"\\xda" + len(v.encode()).to_bytes(2, "big") + v.encode()
    items = [x for pair in v.items() for x in pair] if isinstance(v, dict) else v
    return bytes([(0x80 if isinstance(v, dict) else 0x90) | len(v)]) + b"".join(map(pack, items))
s = socket.socket(socket.AF_UNIX); s.connect("/run/authd.sock")
s.sendall(pack(eval(sys.argv[1])))
print(s.recv(1000))
"""


class Screen:
    """The private niri. The user of the session starts each program on it."""

    def __init__(self):
        Path("/run/test/niri.kdl").write_text(NIRI_CONFIGURATION)
        ask_shell("session", "ReleaseControl")
        argv = ["session", *CAGE, NIRI]
        threading.Thread(target=ask_shell, args=argv, daemon=True).start()
        runtime = Path("/run/user/1000")
        wait_until(lambda: list(runtime.glob("niri.*.sock")))
        self.display = next(runtime.glob("niri.*.sock")).name.split(".")[1]
        self.env = {"WAYLAND_DISPLAY": self.display, "XDG_RUNTIME_DIR": str(runtime),
                    "XDG_SESSION_ID": "c1"}
        self.use_display(self.display)
        argv = ["session", "env", f"WAYLAND_DISPLAY={self.display}", "sleep", "1000"]
        threading.Thread(target=ask_shell, args=argv, daemon=True).start()
        wait_until(lambda: self.run("pgrep", "-fx", "sleep 1000")[0] == 0)
        self.agent = int(self.run("pgrep", "-fx", "sleep 1000")[1])

    def use_display(self, display):
        manager = ["systemctl", "--user"]
        ask_shell("session", *manager, "set-environment", f"WAYLAND_DISPLAY={display}")
        ask_shell("session", *manager, "restart", "authd-polkit-agent.service")

    def run(self, *argv):
        return ask_shell("session", "env", f"WAYLAND_DISPLAY={self.display}", *argv)


def config_guard(screen):
    request = {"Exec": ["/usr/bin/cat", ["requests config access (Read)", "/etc/ssh/x"], screen.env,
                        "", True, "Config access request", "Allow cat?", "Path: /etc/ssh/x", None]}
    return root("/usr/bin/config-guard", "-c", CLIENT, repr(request))


def secrets_broker(screen, *choices):
    program = os.stat("/usr/bin/sleep")
    start_time = int(Path(f"/proc/{screen.agent}/stat").read_text().split(")")[1].split()[19])
    target = {"Agent": ["pi", [["sleep"], False], screen.agent, start_time, program.st_dev,
                        program.st_ino, None]}
    request = {"ConfirmSession": [target, 1000, "Secrets Broker", "Unlock scope test?", "pi",
                                  *choices]}
    user = ["setpriv", "--reuid=942", "--clear-groups"]
    return root(*user, "/usr/bin/secrets-broker", "-c", CLIENT, repr(request))


CHOICES = [[[1, "Allow once"], [2, "Allow session"], [3, "Deny"]], 3, "test session"]
AUTHSUDO = "authsudo /usr/bin/id -u"
# Name, request, and the reply for each key. An authd-polkitd dialog runs as the user.
CLIENTS = [
    ("authsudo in a terminal", lambda s: s.run("script", "-qec", AUTHSUDO, "/dev/null"),
     {"Return": r"^\[0, '0", "Escape": r"^\[1, "}),
    ("authsudo in a user service",
     lambda s: ask_shell("session", *"systemd-run --user -qPG --wait".split(), *AUTHSUDO.split()),
     {"Return": r"^\[0, '0", "Escape": r"^\[1, "}),
    ("Config Guard", config_guard, {"Return": "Success", "Escape": "ConfirmationDeclined"}),
    ("Secrets Broker", secrets_broker, {"Return": "Confirmed", "Escape": "Denied"}),
    ("Secrets Broker, choices", lambda s: secrets_broker(s, CHOICES),
     {"2 Return": r"Selected\\x91\\x02", "Escape": r"Selected\\x91\\x03"}),
    ("polkit", lambda s: s.run("systemctl", "restart", VICTIM),
     {"Return": r"^\[0, ", "Escape": "Access denied"}),
]


def dialog_runs():
    return subprocess.run(["pgrep", "-x", "session-dialog"], capture_output=True).returncode == 0


def answer_dialog(screen, request, key, picture):
    """Ask, take a picture of the dialog, press the key, and return the reply."""
    # niri does not send the key map of wtype again if the last key press used the same map.
    screen.run("wtype", "-k", "F1")
    reply = []
    thread = threading.Thread(target=lambda: reply.append(str(request(screen))), daemon=True)
    thread.start()
    wait_until(lambda: dialog_runs() or reply)
    assert not reply, f"no dialog: {reply}\n" + root("journalctl", "-n", "30", "--no-pager")
    time.sleep(2.5)  # Two steps of the countdown.
    screen.run("grim", str(picture))
    screen.run("wtype", *(word for name in key.split() for word in ("-k", name)))
    thread.join(10)
    assert reply, "no reply\n" + root("journalctl", "-n", "30", "--no-pager")
    wait_until(lambda: not dialog_runs())
    return reply[0]


def different_pixels(picture, other):
    argv = ["magick", "compare", "-metric", "AE", "-fuzz", "10%", picture, other, "null:"]
    return float(subprocess.run(argv, capture_output=True, text=True).stderr.split()[0])


def install(program, version):
    installed = Path("/usr/bin") / program
    installed.unlink()
    shutil.copy(f"/test/{version}/{program}", installed)
    installed.chmod(0o711 if (program, version) == ("session-dialog", "new") else 0o755)
    root("systemctl", "restart", "authd")
    wait_for("/run/authd.sock")
    time.sleep(0.5)


def check_clients(screen, name, clients, same_picture=True):
    for client, request, replies in clients:
        for key, expected in replies.items():
            picture = SHOTS / f"{name}-{client}-{key}.png"
            reply = answer_dialog(screen, request, key, picture)
            assert re.search(expected, reply), f"{name}, {client}, {key}: {reply}"
            if same_picture:
                first = SHOTS / f"previous versions-{client}-{key}.png"
                pixels = different_pixels(picture, first)
                assert pixels < 1000, f"{name}, {client}: {pixels} other pixels"
        print(f"ok  real dialog, {name}: {client}, {' and '.join(replies)}")


def test_real_dialogs():
    """The last test: the container keeps the real dialog and the private niri."""
    drop_in = Path("/run/systemd/system/authd.service.d/graphics.conf")
    drop_in.parent.mkdir(parents=True, exist_ok=True)
    drop_in.write_text(GRAPHICS)
    root("systemctl", "daemon-reload")
    for name in ("config-guard", "secrets-broker"):
        Path("/usr/bin", name).unlink(missing_ok=True)
        shutil.copy("/usr/bin/python3", Path("/usr/bin", name))
    SHOTS.mkdir()
    SHOTS.chmod(0o777)
    screen = Screen()

    # The order of the deployment: session-dialog first.
    install("session-dialog", "old")
    install("authd", "old")
    check_clients(screen, "previous versions", CLIENTS)
    pictures = [SHOTS / f"previous versions-{name}-Return.png" for name in ("polkit", "Config Guard")]
    assert different_pixels(*pictures) > 3000
    install("session-dialog", "new")
    check_clients(screen, "new session-dialog, previous authd", CLIENTS)
    install("authd", "new")
    check_clients(screen, "new versions", CLIENTS)
    root(SWITCH, "trial", "osso")
    check_clients(screen, "authd-polkitd", CLIENTS[-1:])
    root(SWITCH, "rollback", "osso")
    install("session-dialog", "old")
    # The shadow of the previous dialog makes the software renderer dim the card.
    check_clients(screen, "previous session-dialog, new authd", CLIENTS, same_picture=False)
