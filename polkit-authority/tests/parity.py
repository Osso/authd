#!/usr/bin/env python3
"""Compare authd-polkitd with the installed polkitd.

usage: parity.py AUTHD_POLKITD_BINARY

Both authorities run unmodified in private namespaces: each one on its own message bus, with the
installed policy files, a private /run with fake logind state, and private cgroups. The host is
not changed.
"""

import collections
import hashlib
import itertools
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import gi

gi.require_version("Gio", "2.0")
from gi.repository import Gio, GLib  # noqa: E402

RULE_FILES = {
    "50-default.rules": "4192b1049078",
    "empower.rules": "d9a62ab1ec47",
    "fwupd-refresh.rules": "e5a07ce6d5f2",
    "org.freedesktop.NetworkManager.rules": "088713232069",
    "org.freedesktop.fwupd.rules": "304d1a98c5f5",
    "org.freedesktop.upower.rules": "1aa33227c8c0",
    "org.gtk.vfs.file-operations.rules": "3e7c25bb299f",
    "systemd-networkd.rules": "682272c73e76",
}
RULES_DIR = Path("/usr/share/polkit-1/rules.d")
STOCK = "/usr/lib/polkit-1/polkitd"
CGROUPS = Path("/sys/fs/cgroup")
NAME = "org.freedesktop.PolicyKit1"
AUTHORITY = "/org/freedesktop/PolicyKit1/Authority"
SIDES = ("stock", "authd")
OSSO, REMOTE, FWUPD, POLKITD = 1000, 900, 964, 102

Place = collections.namedtuple("Place", "name uid cgroup groups", defaults=[True])
SESSION_4 = "user.slice/user-1000.slice/session-4.scope"
# The stock limits and policies, without service activation.
BUS_CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <auth>EXTERNAL</auth>
  <listen>unix:path=/run/unused.bus</listen>
  <policy context="default">
    <allow user="*"/>
    <allow send_type="signal"/>
    <allow send_requested_reply="true" send_type="method_return"/>
    <allow send_requested_reply="true" send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow receive_type="signal"/>
    <allow send_destination="org.freedesktop.DBus"/>
  </policy>
  <includedir>/usr/share/dbus-1/system.d</includedir>
</busconfig>
"""
PLACES = [
    Place("graphical session", OSSO, SESSION_4),
    Place("user service", OSSO, "user.slice/user-1000.slice/user@1000.service/app.slice/a.service"),
    Place("session without groups", OSSO, SESSION_4, False),
    Place("own remote session", OSSO, "user.slice/user-1000.slice/session-7.scope"),
    Place("ended session", OSSO, "user.slice/user-1000.slice/session-99.scope"),
    Place("system service", OSSO, "system.slice/job.service"),
    Place("remote user", REMOTE, "user.slice/user-900.slice/session-86.scope"),
    Place("remote user service", REMOTE, "user.slice/user-900.slice/user@900.service/a.service"),
    Place("local non-admin", REMOTE, "user.slice/user-900.slice/session-87.scope"),
    Place("other uid in session", REMOTE, SESSION_4),
    Place("fwupd service", FWUPD, "system.slice/fwupd.service"),
    Place("polkitd service", POLKITD, "system.slice/other.service"),
    Place("root service", 0, "system.slice/root.service"),
    Place("root in session", 0, SESSION_4),
]


def check_rule_files():
    installed = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()[:12]
        for path in RULES_DIR.glob("*.rules")
    }
    if installed != RULE_FILES:
        changed = sorted(dict(installed.items() ^ RULE_FILES.items()))
        sys.exit(f"stock rule files changed, compare them with rules.rs: {changed}")


def enter_namespaces():
    unshare = "unshare --user --map-root-user --map-auto --mount --pid --fork --kill-child"
    scope = "systemd-run --user --scope --quiet --collect -p Delegate=yes"
    binary = str(Path(sys.argv[1]).resolve())
    command = f"{scope} {unshare} --mount-proc --cgroup --net --uts".split()
    inside = [sys.executable, os.path.abspath(__file__), "--inside", binary]
    os.execvp(command[0], command + inside)


def write_state(kind, name, **values):
    path = Path("/run/systemd", kind, str(name))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))


def set_osso_state(state):
    active = int(state == "active")
    write_state("users", OSSO, NAME="osso", STATE=state, DISPLAY=4, SESSIONS="4 7")
    seat = {"SEAT": "seat0", "TYPE": "wayland", "CLASS": "user"}
    write_state("sessions", 4, UID=OSSO, ACTIVE=active, STATE=state, REMOTE=0, **seat)


def prepare_filesystem():
    for target in ("/run", "/etc/polkit-1"):
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", target], check=True)
    os.chmod("/run", 0o755)
    Path("/etc/polkit-1/rules.d").mkdir()
    Path("/run/bus.conf").write_text(BUS_CONFIG)
    subprocess.run(["mount", "-t", "cgroup2", "cgroup2", CGROUPS], check=True)
    remote = {"ACTIVE": 1, "STATE": "active", "REMOTE": 1, "TYPE": "tty", "CLASS": "user"}
    write_state("sessions", 7, UID=OSSO, **remote)
    write_state("sessions", 86, UID=REMOTE, **remote)
    write_state("sessions", 87, UID=REMOTE, **(remote | {"SEAT": "seat1", "REMOTE": 0}))
    write_state("users", REMOTE, NAME="release-agent", STATE="active", SESSIONS="86 87")
    set_osso_state("active")


def spawn(argv, uid=0, cgroup=None, groups=True, **options):
    """Start a process with a uid in a cgroup, with or without the groups of the user."""

    def enter():
        if cgroup:
            directory = CGROUPS / cgroup
            directory.mkdir(parents=True, exist_ok=True)
            (directory / "cgroup.procs").write_text(str(os.getpid()))

    if uid:
        groups_option = "--init-groups" if groups else "--clear-groups"
        user = ["setpriv", f"--reuid={uid}", f"--regid={uid}", groups_option]
        argv = user + argv
    return subprocess.Popen(argv, preexec_fn=enter, **options)


def address(side):
    return f"unix:path=/run/{side}.bus"


def connect(side):
    flags = Gio.DBusConnectionFlags
    return Gio.DBusConnection.new_for_address_sync(
        address(side),
        flags.AUTHENTICATION_CLIENT | flags.MESSAGE_BUS_CONNECTION,
        None,
        None,
    )


def wait_until(condition, what, log=None):
    for _ in range(200):
        if condition():
            return
        time.sleep(0.05)
    sys.exit(f"timeout: {what}\n{Path(log).read_text() if log else ''}")


def has_authority(connection):
    reply = connection.call_sync(
        "org.freedesktop.DBus", "/", "org.freedesktop.DBus", "NameHasOwner",
        GLib.Variant("(s)", (NAME,)), None, 0, -1, None,
    )
    return reply.unpack()[0]


def start_authority(side, argv):
    bus = ["dbus-daemon", "--config-file=/run/bus.conf", f"--address={address(side)}"]
    spawn(bus + ["--nofork", "--nopidfile"], cgroup=f"system.slice/{side}-bus.service")
    wait_until(lambda: os.path.exists(f"/run/{side}.bus"), f"{side} bus")
    log = open(f"/run/{side}.log", "w")
    environment = os.environ | {"DBUS_SYSTEM_BUS_ADDRESS": address(side)}
    spawn(argv, POLKITD, f"system.slice/{side}.service", env=environment, stdout=log, stderr=log)
    connection = connect(side)
    wait_until(lambda: has_authority(connection), f"{side} authority", log.name)
    return connection


def start_time(pid):
    return int(Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[19])


class Client:
    """A process that has one connection to each bus and can ask questions."""

    def __init__(self, place):
        self.place = place
        argv = [sys.executable, "/run/parity.py", "--client"]
        pipes = {"stdin": subprocess.PIPE, "stdout": subprocess.PIPE, "text": True}
        self.process = spawn(argv, place.uid, place.cgroup, place.groups, **pipes)
        self.names = json.loads(self.process.stdout.readline())
        self.pidfd = os.pidfd_open(self.process.pid)

    def subject(self, kind, side):
        """The subject and the descriptors for it."""
        if kind == "name":
            name = GLib.Variant("s", self.names[side])
            return ("system-bus-name", {"name": name}), None
        uid = GLib.Variant("i", self.place.uid)
        if kind == "pidfd":
            descriptors = Gio.UnixFDList.new()
            index = descriptors.append(self.pidfd)
            return ("unix-process", {"pidfd": GLib.Variant("h", index), "uid": uid}), descriptors
        pid = self.process.pid
        fields = {
            "pid": GLib.Variant("u", pid),
            "start-time": GLib.Variant("t", start_time(pid)),
            "uid": uid,
        }
        return ("unix-process", fields), None

    def ask(self, side, other, action, details):
        """Ask as this process about the bus name of another client."""
        request = [side, other.names[side], action, details]
        print(json.dumps(request), file=self.process.stdin, flush=True)
        return json.loads(self.process.stdout.readline())


def check(connection, subject, action, flags=0, details=None, descriptors=None):
    """The reply, or the D-Bus error name."""
    arguments = GLib.Variant(
        "((sa{sv})sa{ss}us)", (subject, action, details or {}, flags, "")
    )
    try:
        reply, _ = connection.call_with_unix_fd_list_sync(
            NAME, AUTHORITY, NAME + ".Authority", "CheckAuthorization",
            arguments, None, 0, -1, descriptors, None,
        )
        return list(reply.unpack()[0])
    except GLib.Error as error:
        return Gio.DBusError.get_remote_error(error)


def run_client():
    connections = {side: connect(side) for side in SIDES}
    names = {side: connection.get_unique_name() for side, connection in connections.items()}
    print(json.dumps(names), flush=True)
    for line in sys.stdin:
        side, name, action, details = json.loads(line)
        subject = ("system-bus-name", {"name": GLib.Variant("s", name)})
        print(json.dumps(check(connections[side], subject, action, 0, details)), flush=True)


class Report:
    def __init__(self):
        self.answers = collections.Counter()
        self.differences = []

    def compare(self, case, stock, authd):
        if stock != authd:
            self.differences.append(f"{case}: stock={stock} authd={authd}")
        self.answers[case[0], describe(stock)] += 1

    def finish(self):
        for (group, answer), count in sorted(self.answers.items()):
            print(f"{group:34} {answer:12} {count}")
        print(f"cases={self.answers.total()} differences={len(self.differences)}")
        print("\n".join(self.differences[:20]))
        return bool(self.differences)


def describe(answer):
    if isinstance(answer, str) or answer is None:
        return str(answer).rpartition(".")[2]
    return "authorized" if answer[0] else "challenge" if answer[1] else "refused"


def installed_actions(connection):
    reply = connection.call_sync(
        NAME, AUTHORITY, NAME + ".Authority", "EnumerateActions",
        GLib.Variant("(s)", ("C",)), None, 0, -1, None,
    )
    return sorted(action[0] for action in reply.unpack()[0])


def compare_defaults(report, connections, clients, actions, state):
    for client, kind, flags in itertools.product(clients, ("name", "pid", "pidfd"), (0, 2)):
        if flags and client.place.uid != 0:
            continue  # Flag 2 changes only the answer for root.
        group = f"{state}: {client.place.name}"
        for action in actions:
            answers = []
            for side in SIDES:
                subject, descriptors = client.subject(kind, side)
                answer = check(connections[side], subject, action, flags, None, descriptors)
                answers.append(answer)
            report.compare((group, kind, flags, action), *answers)


def compare_callers(report, clients, actions):
    for caller, other in itertools.product(clients, clients):
        for action, details in itertools.product(actions, ({}, {"polkit.message": "x"})):
            answers = [caller.ask(side, other, action, details) for side in SIDES]
            case = ("caller trust", caller.place.name, other.place.name, action, bool(details))
            report.compare(case, *answers)


def run_inside(binary):
    prepare_filesystem()
    # The other users cannot read the project directory.
    shutil.copy(binary, "/run/authd-polkitd")
    shutil.copy(__file__, "/run/parity.py")
    commands = {"stock": [STOCK, "--no-debug"], "authd": ["/run/authd-polkitd"]}
    connections = {side: start_authority(side, argv) for side, argv in commands.items()}
    clients = [Client(place) for place in PLACES]
    actions = installed_actions(connections["stock"])
    report = Report()
    set_osso_state("online")
    in_osso_session = [client for client in clients if "user-1000" in client.place.cgroup]
    compare_defaults(report, connections, in_osso_session, actions + ["test.unknown"], "online")
    set_osso_state("active")
    compare_defaults(report, connections, clients, actions + ["test.unknown"], "active")
    owned = [action for action in actions if "color-manager" in action or "packagekit" in action]
    sample = ["org.freedesktop.login1.power-off", "org.freedesktop.systemd1.manage-units"]
    compare_callers(report, clients, sample + owned[:3] + ["test.unknown"])
    print(f"actions={len(actions)} places={len(PLACES)}")
    return report.finish()


def main():
    if sys.argv[1] == "--client":
        return run_client()
    if sys.argv[1] == "--inside":
        return run_inside(sys.argv[2])
    check_rule_files()
    return enter_namespaces()


if __name__ == "__main__":
    sys.exit(main())
