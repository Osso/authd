#!/usr/bin/env python3
"""Compare authd-polkitd with the installed polkitd.

usage: parity.py AUTHD_POLKITD_BINARY [--dialogs-only]

Both authorities run unmodified in private namespaces: each one on its own message bus, with the
installed policy files, a private /run with fake logind state, and private cgroups. The host is
not changed.
"""

import collections
import hashlib
import itertools
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import threading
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
ACTIONS_DIR = Path("/usr/share/polkit-1/actions")
STOCK = "/usr/lib/polkit-1/polkitd"
CGROUPS = Path("/sys/fs/cgroup")
NAME = "org.freedesktop.PolicyKit1"
AUTHORITY = "/org/freedesktop/PolicyKit1/Authority"
SIDES = ("stock", "authd")
OSSO, REMOTE, FWUPD, POLKITD = 1000, 900, 964, 102
# The users that own actions, and one action of each.
OWNERS = {
    "systemd-resolve": "org.freedesktop.resolve1.register-service",
    "pcscd": "org.debian.pcsc-lite.access_card",
}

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
    *(Place(f"owner {user}", pwd.getpwnam(user).pw_uid, "system.slice/o.service") for user in OWNERS),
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
    inside = [sys.executable, os.path.abspath(__file__), "--inside", binary, *sys.argv[2:]]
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
    # A copy, so that the test can change a file.
    shutil.copytree(ACTIONS_DIR, "/run/actions")
    subprocess.run(["mount", "--bind", "/run/actions", ACTIONS_DIR], check=True)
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


def check(connection, subject, action, flags=0, details=None, descriptors=None, cancellation=""):
    """The reply, or the D-Bus error name."""
    arguments = GLib.Variant(
        "((sa{sv})sa{ss}us)", (subject, action, details or {}, flags, cancellation)
    )
    try:
        reply, _ = connection.call_with_unix_fd_list_sync(
            NAME, AUTHORITY, NAME + ".Authority", "CheckAuthorization",
            arguments, None, 0, -1, descriptors, None,
        )
        return list(reply.unpack()[0])
    except GLib.Error as error:
        return remote_error(error)


def remote_error(error):
    """The D-Bus error name. A local error, such as a timeout, is not a reply."""
    name = Gio.DBusError.get_remote_error(error)
    if name is None or name.startswith("org.freedesktop.DBus.Error.NoReply"):
        raise error
    return name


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
        stock, authd = comparable(stock), comparable(authd)
        if case[0] in STRICTER:
            print(f"{case[0]}: stock {describe(stock)}, authd {describe(authd)}")
            assert describe(stock) == "authorized" and describe(authd) != "authorized"
        elif stock != authd:
            self.differences.append(f"{case}: stock={stock} authd={authd}")
        self.answers[case[0], describe(stock)] += 1

    def finish(self):
        for (group, answer), count in sorted(self.answers.items()):
            print(f"{group:34} {answer:12} {count}")
        print(f"cases={self.answers.total()} differences={len(self.differences)}")
        print("\n".join(self.differences[:20]))
        return bool(self.differences)


def comparable(answer):
    """The answer without values that differ between two runs of stock polkitd."""
    if not isinstance(answer, list):
        return answer
    authorized, challenge, details = answer
    details = dict(details)
    if "polkit.temporary_authorization_id" in details:
        details["polkit.temporary_authorization_id"] = "present"
    elif authorized:
        # Left over from another action that did not authorize this one. It depends on hash order.
        details.pop("polkit.retains_authorization_after_challenge", None)
    return [authorized, challenge, details]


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
            owner = OWNERS.get(caller.place.name.removeprefix("owner ")) == action
            group = "caller trust, owner" if owner else "caller trust"
            case = (group, caller.place.name, other.place.name, action, bool(details))
            report.compare(case, *answers)


AGENT_XML = """<node><interface name="org.freedesktop.PolicyKit1.AuthenticationAgent">
<method name="BeginAuthentication">
<arg type="s"/><arg type="s"/><arg type="s"/><arg type="a{ss}"/><arg type="s"/><arg type="a(sa{sv})"/>
</method><method name="CancelAuthentication"><arg type="s"/></method></interface></node>"""
AGENT_PATH = "/test/Agent"
# Stock authorizes here and authd-polkitd must not.
STRICTER = {"dialog: kept, session ended", "dialog: subject exits"}
KEEP_ACTION = "org.freedesktop.systemd1.manage-units"
ONCE_ACTION = "org.freedesktop.fwupd.modify-remote"


class Dialogs:
    """Answers the dialogs of both sides: a stock agent and a fake authd."""

    ANSWERS = {"confirm": b"Confirmed", "decline": b"Declined", "fail": b"Unavailable"}

    def __init__(self, stock):
        self.answer = "confirm"
        self.shown = collections.Counter()
        self.release = threading.Event()
        self.release.set()
        self.stock = stock
        interface = Gio.DBusNodeInfo.new_for_xml(AGENT_XML).interfaces[0]
        stock.register_object(AGENT_PATH, interface, self.agent_call, None, None)
        # An agent for a session must run in it.
        (CGROUPS / SESSION_4 / "cgroup.procs").write_text(str(os.getpid()))
        self.register_agent()
        self.start_authd()
        threading.Thread(target=GLib.MainLoop().run, daemon=True).start()

    def register_agent(self):
        subject = ("unix-session", {"session-id": GLib.Variant("s", "4")})
        arguments = (subject, "C", AGENT_PATH)
        error = call(self.stock, "RegisterAuthenticationAgent", "((sa{sv})ss)", arguments)
        assert error is None, error

    def start_authd(self):
        self.server = socket.socket(socket.AF_UNIX)
        self.server.bind("/run/authd.sock")
        os.chmod("/run/authd.sock", 0o666)
        self.server.listen()
        threading.Thread(target=self.serve_authd, daemon=True).start()

    def serve_authd(self):
        while True:
            connection, _ = self.server.accept()
            threading.Thread(target=self.answer_authd, args=[connection], daemon=True).start()

    def answer_authd(self, connection):
        with connection:
            assert b"PolkitConfirm" in connection.recv(65536)
            self.shown["authd"] += 1
            self.release.wait()
            text = self.ANSWERS[self.answer]
            connection.sendall(bytes([0xA0 | len(text)]) + text)

    def agent_call(self, _bus, _sender, _path, _interface, method, arguments, invocation):
        if method != "BeginAuthentication":
            return invocation.return_value(None)
        self.shown["stock"] += 1
        return threading.Thread(
            target=self.answer_stock, args=[arguments[4], invocation], daemon=True
        ).start()

    def answer_stock(self, cookie, invocation):
        self.release.wait()
        if self.answer == "confirm":
            identity = ("unix-user", {"uid": GLib.Variant("u", OSSO)})
            method = "AuthenticationAgentResponse2"
            # Fails for a cancelled question.
            call(self.stock, method, "(us(sa{sv}))", (OSSO, cookie, identity))
            invocation.return_value(None)
        else:
            error = "Cancelled" if self.answer == "decline" else "Failed"
            invocation.return_dbus_error(f"{NAME}.Error.{error}", "test")


def call(connection, method, signature, arguments):
    """None after success, else the D-Bus error name."""
    try:
        connection.call_sync(
            NAME, AUTHORITY, NAME + ".Authority", method,
            GLib.Variant(signature, arguments), None, 0, -1, None,
        )
    except GLib.Error as error:
        return remote_error(error)
    return None


class PendingCheck(threading.Thread):
    def __init__(self, *arguments, **options):
        super().__init__(daemon=True)
        self.arguments, self.options, self.reply = arguments, options, None
        self.start()

    def run(self):
        self.reply = check(*self.arguments, **self.options)

    def result(self):
        self.join(10)
        assert self.reply is not None, "no reply"
        return self.reply


def compare_dialogs(report, connections, dialogs):
    places = {place.name: place for place in PLACES}
    session = places["graphical session"]
    client, other = Client(session), Client(session)

    def both(name, action, flags, who=client, kind="pidfd"):
        answers = []
        for side in SIDES:
            subject, descriptors = who.subject(kind, side)
            answers.append(check(connections[side], subject, action, flags, None, descriptors))
        report.compare(("dialog: " + name,), *answers)
        return answers

    for answer in ("decline", "fail"):
        dialogs.answer = answer
        both(answer, KEEP_ACTION, 1)
        both(f"after {answer}", KEEP_ACTION, 0)
    dialogs.answer = "confirm"
    both("confirm once", ONCE_ACTION, 1)
    both("after confirm once", ONCE_ACTION, 0)
    both("confirm and keep", KEEP_ACTION, 1)
    for kind in ("name", "pid", "pidfd"):
        both(f"kept, {kind}", KEEP_ACTION, 0, kind=kind)
    both("kept, other action", ONCE_ACTION, 0)
    both("kept, other process", KEEP_ACTION, 0, other)
    before = dict(dialogs.shown)
    for name in ("remote user", "system service", "own remote session"):
        both(f"no dialog for {name}", KEEP_ACTION, 1, Client(places[name]))
    assert before == dict(dialogs.shown), f"unexpected dialog: {before} {dialogs.shown}"
    state = Path("/run/systemd/sessions/4")
    text = state.read_text()
    state.unlink()
    both("kept, session ended", KEEP_ACTION, 0)
    state.write_text(text)
    compare_slow_dialogs(report, connections, dialogs, other)


def compare_slow_dialogs(report, connections, dialogs, client):
    cancelled, duplicates, meanwhile, unknown, exited = [], [], [], [], []
    for side in SIDES:
        connection = connections[side]
        subject, _ = client.subject("name", side)

        def pending(subject=subject, action=KEEP_ACTION, side=side):
            shown = dialogs.shown[side]
            started = PendingCheck(connection, subject, action, 1, cancellation="c1")
            wait_until(lambda: dialogs.shown[side] > shown, f"{side} dialog")
            return started

        dialogs.release.clear()
        slow = pending()
        duplicates.append(check(connection, subject, KEEP_ACTION, 1, cancellation="c1"))
        begin = time.monotonic()
        meanwhile.append(check(connection, subject, "org.freedesktop.login1.power-off"))
        assert time.monotonic() - begin < 1, f"{side} is blocked by a dialog"
        call(connection, "CancelCheckAuthorization", "(s)", ("c1",))
        cancelled.append(slow.result())
        unknown.append(call(connection, "CancelCheckAuthorization", "(s)", ("c1",)))
        dialogs.release.set()
        time.sleep(0.2)

        victim = Client(client.place)
        dialogs.release.clear()
        slow = pending(victim.subject("name", side)[0])
        victim.process.kill()
        victim.process.wait()
        dialogs.release.set()
        exited.append(slow.result())
    report.compare(("dialog: duplicate cancellation id",), *duplicates)
    report.compare(("dialog: other check meanwhile",), *meanwhile)
    report.compare(("dialog: cancelled",), *cancelled)
    report.compare(("dialog: cancel unknown id",), *unknown)
    report.compare(("dialog: subject exits",), *exited)


def compare_pkcheck(report, dialogs):
    session = Client(PLACES[0])
    pid = session.process.pid
    process = f"{pid},{start_time(pid)},{OSSO}"
    for answer, options in (("decline", []), ("decline", ["-u"]), ("confirm", ["-u"]), ("fail", [])):
        dialogs.answer = answer
        codes = []
        for side in SIDES:
            environment = os.environ | {"DBUS_SYSTEM_BUS_ADDRESS": address(side)}
            argv = ["pkcheck", "--action-id", KEEP_ACTION, "--process", process, *options]
            codes.append(subprocess.run(argv, env=environment, capture_output=True).returncode)
        report.compare((f"pkcheck {options} {answer}",), *(f"exit.{code}" for code in codes))


def compare_change_signals(report, connections):
    """Both sides announce the same kinds of change, and use a changed file."""
    signals = {side: set() for side in SIDES}
    for side, connection in connections.items():
        def received(*arguments, side=side):
            signals[side].add(arguments[5].unpack())

        connection.signal_subscribe(
            None, NAME + ".Authority", "Changed", AUTHORITY, None,
            Gio.DBusSignalFlags.NONE, received,
        )
    policy = ACTIONS_DIR / "org.freedesktop.login1.policy"
    state = Path("/run/systemd/sessions/4")

    def change_file():
        text = policy.read_text()
        with policy.open("r+") as file:
            file.write(text.replace("<allow_any>auth_admin_keep<", "<allow_any>no<"))
            file.truncate()

    def end_session():
        state.rename("/run/systemd/4")
        state.unlink(missing_ok=True)

    def change_session():
        Path("/run/systemd/4").rename(state)

    changes = {"add": lambda: shutil.copy(policy, ACTIONS_DIR / "copy.policy"),
               "edit in place": change_file, "remove": (ACTIONS_DIR / "copy.policy").unlink,
               "session renamed": change_session}
    end_session()
    time.sleep(1)
    subject, _ = Client(PLACES[5]).subject("name", "stock")
    for name, change in changes.items():
        for received in signals.values():
            received.clear()
        change()
        # GLib waits up to 2 seconds for the last write.
        wait_until(lambda: all(signals.values()), f"Changed after {name}: {signals}")
        report.compare((f"signal: {name}",), *map(sorted_signals, signals.values()))
    client = Client(PLACES[5])
    answers = []
    for side in SIDES:
        subject, _ = client.subject("name", side)
        answers.append(check(connections[side], subject, "org.freedesktop.login1.power-off"))
    report.compare(("changed file: answer",), *answers)
    assert describe(answers[1]) == "refused", answers


def sorted_signals(received):
    return [False, False, {"Changed": str(sorted(received))}]


def check_without_authd(connection, dialogs):
    """A question that authd does not answer is refused."""
    dialogs.server.close()
    os.unlink("/run/authd.sock")
    subject, _ = Client(PLACES[0]).subject("name", "authd")
    reply = check(connection, subject, KEEP_ACTION, 1)
    assert reply[:2] == [False, False], reply


def run_inside(binary, dialogs_only):
    prepare_filesystem()
    # The other users cannot read the project directory.
    shutil.copy(binary, "/run/authd-polkitd")
    shutil.copy(__file__, "/run/parity.py")
    commands = {"stock": [STOCK, "--no-debug"], "authd": ["/run/authd-polkitd"]}
    connections = {side: start_authority(side, argv) for side, argv in commands.items()}
    clients = [Client(place) for place in PLACES]
    actions = installed_actions(connections["stock"])
    report = Report()
    if not dialogs_only:
        compare_actions(report, connections, clients, actions)
    dialogs = Dialogs(connections["stock"])
    compare_dialogs(report, connections, dialogs)
    compare_pkcheck(report, dialogs)
    compare_change_signals(report, connections)
    check_without_authd(connections["authd"], dialogs)
    print(f"actions={len(actions)} places={len(PLACES)}")
    return report.finish()


def compare_actions(report, connections, clients, actions):
    set_osso_state("online")
    in_osso_session = [client for client in clients if "user-1000" in client.place.cgroup]
    compare_defaults(report, connections, in_osso_session, actions + ["test.unknown"], "online")
    set_osso_state("active")
    compare_defaults(report, connections, clients, actions + ["test.unknown"], "active")
    sample = ["org.freedesktop.login1.power-off", "org.freedesktop.systemd1.manage-units"]
    assert set(OWNERS.values()) <= set(actions)
    compare_callers(report, clients, [*sample, *OWNERS.values(), "test.unknown"])
    assert not report.answers["caller trust, owner", "NotAuthorized"]
    assert report.answers["caller trust, owner", "challenge"]


def main():
    if sys.argv[1] == "--client":
        return run_client()
    if sys.argv[1] == "--inside":
        return run_inside(sys.argv[2], "--dialogs-only" in sys.argv)
    check_rule_files()
    return enter_namespaces()


if __name__ == "__main__":
    sys.exit(main())
