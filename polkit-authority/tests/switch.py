#!/usr/bin/env python3
"""Test polkit-switch and authd-polkitd below a real systemd.

usage: switch.py            (needs the release build)

Boots systemd, logind, dbus-broker, polkit and authd in an unprivileged container. Its /usr is an
overlay on the host's /usr with the files from install-files.sh. Only session-dialog is replaced,
with a program that gives a prepared answer. The host is not changed.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
ROOT = PROJECT / "target/switch-root"
RESULT = PROJECT / "target/switch-result"
CONSOLE = PROJECT / "target/switch-console"
SWITCH = "/usr/lib/authd/polkit-switch"
VICTIM = "test-victim.service"

FAKE_DIALOG = """#!/bin/sh
echo shown >> /run/test/dialogs
answer=$(cat /run/test/answer)
case $answer in
hang) exec sleep infinity ;;
slow) sleep 0.2; exit 1 ;;
esac
exit "$answer"
"""
ANSWERS = {"confirm": "0", "decline": "1", "timeout": "2", "hang": "hang", "slow": "slow"}
# Stands for each program that a script calls, and fails the call with the number in fail-at.
FAILING_PROGRAM = """#!/bin/sh
name=${0##*/}
echo "$name $*" >> /run/test/calls
[ "$(wc -l < /run/test/calls)" = "$(cat /run/test/fail-at)" ] && exit 1
PATH=/usr/bin exec "/usr/bin/$name" "$@"
"""
FAILING_NAMES = "busctl cp id install ln rm setpriv systemctl systemd-run".split()
BUILT = "authd authctl authd-polkit-agent authd-polkitd pkexec authsudo".split()
PROJECT_FILES = [
    "install-files.sh", "deploy-root.sh", "authd.service", "authd-polkit-agent.service",
    "authd-pkexec.hook", "polkit-authority/polkit-switch", "polkit-authority/polkit-authd.conf",
    *(f"target/release/{name}" for name in BUILT),
]
POLICY = Path("/usr/share/polkit-1/actions/test.policy")
AGENT = Path("/usr/bin/authd-polkit-agent")
UNITS = {
    "test.target": """[Unit]
Requires=basic.target dbus.service systemd-logind.service authd.service test.service
After=basic.target
AllowIsolate=yes
""",
    "test.service": """[Unit]
After=dbus.service systemd-logind.service authd.service
[Service]
Type=oneshot
Environment=PYTHONUNBUFFERED=1
StandardOutput=file:/result
StandardError=file:/result
ExecStart=/usr/bin/python3 /test/bin/switch.py --test
ExecStopPost=/usr/bin/systemctl exit 0
""",
    "test-session.service": """[Service]
User=osso
PAMName=test
Environment=XDG_SEAT=seat0 XDG_SESSION_TYPE=wayland XDG_SESSION_CLASS=user
ExecStart=/usr/bin/python3 /test/bin/switch.py --shell /run/test/session.sock
""",
    "test-job.service": """[Service]
User=osso
ExecStart=/usr/bin/python3 /test/bin/switch.py --shell /run/test/job.sock
""",
    "test-victim.service": """[Unit]
StartLimitIntervalSec=0
[Service]
ExecStart=/usr/bin/sleep infinity
""",
}


def enter_namespaces():
    unshare = "unshare --user --map-root-user --map-auto --mount --pid --fork --kill-child"
    scope = "systemd-run --user --scope --quiet --collect -p Delegate=yes"
    command = f"{scope} {unshare} --mount-proc --cgroup --net --uts --ipc".split()
    RESULT.write_text("")
    ROOT.mkdir(exist_ok=True)
    inside = [sys.executable, os.path.abspath(__file__), "--boot"]
    try:
        with CONSOLE.open("w") as console:
            subprocess.run(command + inside, timeout=1200, stdout=console, stderr=console)
    finally:
        ROOT.rmdir()
    result = RESULT.read_text()
    print(result)
    return "all switch tests passed" not in result


def mount(*arguments):
    subprocess.run(["mount", *map(str, arguments)], check=True)


def boot():
    """Prepare the root directory and become its systemd."""
    mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", ROOT)
    for name in "usr etc proc sys dev run tmp var root home upper work old".split():
        (ROOT / name).mkdir()
    # A directory in the upper layer belongs to the root user of the container.
    for name in ("bin", "lib/systemd/system", "lib/systemd/user", "share/libalpm/hooks",
                 "share/polkit-1/actions"):
        (ROOT / "upper" / name).mkdir(parents=True)
    options = f"lowerdir=/usr,upperdir={ROOT}/upper,workdir={ROOT}/work,userxattr"
    mount("-t", "overlay", "-o", options, "overlay", ROOT / "usr")
    for name in ("bin", "sbin", "lib", "lib64"):
        (ROOT / name).symlink_to(os.readlink(f"/{name}"))
    mount("--rbind", "/proc", ROOT / "proc")
    mount("-t", "tmpfs", "tmpfs", ROOT / "sys")
    (ROOT / "sys/fs/cgroup").mkdir(parents=True)
    mount("-t", "cgroup2", "cgroup2", ROOT / "sys/fs/cgroup")
    mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", ROOT / "run")
    mount("-t", "tmpfs", "-o", "mode=755", "tmpfs", ROOT / "dev")
    for name in ("null", "zero", "full", "random", "urandom", "tty"):
        (ROOT / "dev" / name).touch()
        mount("--bind", f"/dev/{name}", ROOT / "dev" / name)
    (ROOT / "dev/console").touch()
    mount("--bind", CONSOLE, ROOT / "dev/console")
    (ROOT / "dev/pts").mkdir()
    mount("-t", "devpts", "-o", "newinstance,ptmxmode=0666", "devpts", ROOT / "dev/pts")
    (ROOT / "dev/ptmx").symlink_to("pts/ptmx")
    (ROOT / "dev/shm").mkdir()
    write_configuration()
    subprocess.run([PROJECT / "install-files.sh", ROOT], check=True)
    write_program(ROOT / "usr/bin/session-dialog", FAKE_DIALOG)
    (ROOT / "test/bin").mkdir(parents=True)
    shutil.copy(__file__, ROOT / "test/bin/switch.py")
    for name in PROJECT_FILES:
        target = ROOT / "test/project" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(PROJECT / name, target)
    (ROOT / "home/osso").mkdir()
    os.chown(ROOT / "home/osso", 1000, 1000)
    (ROOT / "result").touch()
    mount("--bind", RESULT, ROOT / "result")
    os.chdir(ROOT)
    subprocess.run(["pivot_root", ".", "old"], check=True)
    os.chroot(".")
    os.chdir("/")
    subprocess.run(["umount", "-l", "/old"], check=True)
    environment = {"container": "authd-test", "PATH": "/usr/bin"}
    systemd = "/usr/lib/systemd/systemd"
    os.execve(systemd, [systemd, "--unit=test.target", "--log-target=console"], environment)


def write_program(path, text):
    path.unlink(missing_ok=True)
    path.write_text(text)
    path.chmod(0o755)


def write_configuration():
    etc = ROOT / "etc"
    for name in ("passwd", "group", "nsswitch.conf", "ld.so.cache", "ld.so.conf"):
        shutil.copy(f"/etc/{name}", etc / name)
    (etc / "machine-id").write_text("0123456789abcdef0123456789abcdef\n")
    (etc / "polkit-1/rules.d").mkdir(parents=True)
    (etc / "pam.d").mkdir()
    permit = "auth required pam_permit.so\naccount required pam_permit.so\n"
    session = "session required pam_systemd.so\n"
    for name in ("test", "systemd-user"):
        (etc / "pam.d" / name).write_text(permit + session)
    policies = etc / "authd/policies.d"
    policies.mkdir(parents=True)
    policy = '[[rules]]\ntarget = "/usr/bin/id"\nallow_groups = ["wheel"]\nauth = "confirm"\n'
    (policies / "test.toml").write_text(policy)
    units = etc / "systemd/system"
    units.mkdir(parents=True)
    for name, text in UNITS.items():
        (units / name).write_text(text)


def run_shell(path):
    """Run the commands from a socket as the user of this service."""
    server = socket.socket(socket.AF_UNIX)
    server.bind(path)
    os.chmod(path, 0o777)
    server.listen()
    if "XDG_SESSION_ID" in os.environ:
        display = socket.socket(socket.AF_UNIX)
        display.bind(os.environ["XDG_RUNTIME_DIR"] + "/wayland-1")
        display.listen()
        os.environ["WAYLAND_DISPLAY"] = "wayland-1"
        variables = ["WAYLAND_DISPLAY", "XDG_SESSION_ID"]
        subprocess.run(["systemctl", "--user", "import-environment", *variables], check=True)
    while True:
        connection, _ = server.accept()
        threading.Thread(target=answer_shell, args=[connection], daemon=True).start()


def answer_shell(connection):
    with connection:
        argv = json.loads(connection.recv(65536))
        done = subprocess.run(argv, capture_output=True, text=True, stdin=subprocess.DEVNULL)
        reply = [done.returncode, done.stdout + done.stderr]
        connection.sendall(json.dumps(reply).encode())


def ask_shell(name, *argv):
    connection = socket.socket(socket.AF_UNIX)
    connection.connect(f"/run/test/{name}.sock")
    connection.sendall(json.dumps(argv).encode())
    connection.settimeout(300)
    return json.loads(b"".join(iter(lambda: connection.recv(65536), b"")))


def root(*argv, ok=True):
    done = subprocess.run(argv, capture_output=True, text=True)
    text = done.stdout + done.stderr
    assert (done.returncode == 0) == ok, f"{argv}: {done.returncode} {text}"
    return text.strip()


def wait_for(path):
    for _ in range(200):
        if os.path.exists(path):
            return
        time.sleep(0.05)
    raise AssertionError(f"no {path}\n" + root("journalctl", "-n", "60", "--no-pager"))


def backend():
    interface = "org.freedesktop.PolicyKit1"
    path = "/org/freedesktop/PolicyKit1/Authority"
    return root("busctl", "get-property", interface, path, f"{interface}.Authority", "BackendName")


def agent_state():
    argv = ["systemctl", "--user", "is-active", "authd-polkit-agent.service"]
    return ask_shell("session", *argv)[1].strip()


def expect(case, shell, argv, answer, allowed, dialogs):
    """Run a client with the prepared dialog answer. Check its result and the dialog count."""
    Path("/run/test/answer").write_text(ANSWERS[answer])
    Path("/run/test/dialogs").write_text("")
    code, output = ask_shell(shell, *argv)
    shown = Path("/run/test/dialogs").read_text().count("shown")
    state = (code == 0, shown)
    log = root("journalctl", "-n", "25", "--no-pager") if state != (allowed, dialogs) else ""
    assert state == (allowed, dialogs), f"{case}: exit={code} dialogs={shown}\n{output}\n{log}"
    print(f"ok  {case}: {argv[0]} {'allowed' if allowed else 'refused'}, dialogs={shown}")


def expect_clients(name):
    restart = ["systemctl", "restart", VICTIM]
    expect(f"{name}, decline", "session", restart, "decline", False, 1)
    expect(f"{name}, confirm", "session", restart, "confirm", True, 1)
    expect(f"{name}, no session", "job", restart, "confirm", False, 0)


def main_pid(unit):
    return int(root("systemctl", "show", "-P", "MainPID", unit))


def resident_kb(pid):
    status = Path(f"/proc/{pid}/status").read_text()
    return int(status.split("VmRSS:")[1].split()[0])


def print_memory():
    argv = ["systemctl", "--user", "show", "-P", "MainPID", "authd-polkit-agent.service"]
    agent = int(ask_shell("session", *argv)[1])
    for name, pid in (
        (os.path.basename(polkit_program()), main_pid("polkit.service")),
        ("authd", main_pid("authd.service")),
        ("authd-polkit-agent", agent),
    ):
        print(f"rss {name}: {resident_kb(pid) if pid else 0} kB")


def start_sessions():
    Path("/run/test").mkdir()
    os.chmod("/run/test", 0o777)
    Path("/run/test/dialogs").touch()
    os.chmod("/run/test/dialogs", 0o666)
    root("systemctl", "start", "test-session.service", "test-job.service")
    wait_for("/run/test/session.sock")
    wait_for("/run/test/job.sock")
    time.sleep(1)
    print(root("loginctl", "list-sessions", "--no-legend"))
    argv = ["systemctl", "--user", "enable", "--now", "authd-polkit-agent.service"]
    code, output = ask_shell("session", *argv)
    assert code == 0, output


def polkit_program():
    return os.readlink(f"/proc/{main_pid('polkit.service')}/exe")


def assert_stock():
    assert backend() == 's "js"', backend()
    assert agent_state() == "active", agent_state()
    assert not Path("/run/systemd/system/polkit.service.d/authd.conf").exists()
    assert not Path("/etc/systemd/system/polkit.service.d/authd.conf").exists()
    root("systemctl", "is-active", "authd-polkit-rollback.timer", ok=False)


def assert_authd():
    assert backend() == 's "authd"', backend()
    assert polkit_program() == "/usr/bin/authd-polkitd", polkit_program()
    assert agent_state() == "inactive", agent_state()


def test_real_clients():
    for argv in (
        ["busctl", "call", "org.freedesktop.systemd1", "/org/freedesktop/systemd1",
         "org.freedesktop.systemd1.Manager", "RestartUnit", "ss", VICTIM, "replace",
         "--allow-interactive-authorization=yes"],
        ["systemd-run", "--collect", "/usr/bin/true"],
        ["loginctl", "enable-linger", "nobody"],
        ["hostnamectl", "--transient", "hostname", "test"],
        ["script", "-qec", f"systemctl restart {VICTIM}", "/dev/null"],
    ):
        expect("client", "session", argv, "decline", False, 1)
        expect("client", "session", argv, "confirm", True, 1)
    no_question = ["systemctl", "--no-ask-password", "restart", VICTIM]
    expect("client without interaction", "session", no_question, "confirm", False, 0)
    restart = ["systemctl", "restart", VICTIM]
    expect("dialog ends itself after its timeout", "session", restart, "timeout", False, 1)
    begin = time.monotonic()
    expect("dialog hangs", "session", restart, "hang", False, 1)
    # systemctl stops waiting before the limit of authd.
    wait_until(lambda: "dialog_hard_timeout" in root("journalctl", "-u", "authd", "--no-pager"))
    elapsed = time.monotonic() - begin
    assert 29 < elapsed < 40, elapsed
    print(f"ok  authd ended the hanging dialog after {elapsed:.0f} s")


def test_service_failures():
    restart = ["systemctl", "restart", VICTIM]
    root("systemctl", "stop", "polkit.service")
    expect("started by the bus", "session", restart, "confirm", True, 1)
    assert_authd()
    root("systemctl", "kill", "--signal=KILL", "polkit.service")
    time.sleep(0.5)
    expect("started after a crash", "session", restart, "confirm", True, 1)
    assert_authd()
    root("systemctl", "stop", "authd.service")
    expect("authd stopped", "session", restart, "confirm", False, 0)
    root("systemctl", "start", "authd.service")
    time.sleep(0.5)
    expect("authd started again", "session", restart, "confirm", True, 1)


def test_authsudo():
    """authsudo does not need polkit."""
    root("systemctl", "stop", "polkit.service")
    argv = ["authsudo", "/usr/bin/id", "-u"]
    expect("without polkit", "session", argv, "decline", False, 1)
    expect("without polkit", "session", argv, "confirm", True, 1)
    root("systemctl", "start", "polkit.service")


ROGUE = """
import socket, sys
s = socket.socket(socket.AF_UNIX); s.connect("/run/authd.sock")
text = lambda v: bytes([0xA0 | len(v)]) + v.encode()
s.sendall(b"\\x81" + text("PolkitConfirm") + b"\\x94\\xcd\\x03\\xe8"
          + text(sys.argv[1]) + text("org.example.x") + text("m"))
print(s.recv(100))
"""


def test_rogue_question(session_id):
    """Another process with the uid of polkitd, and root, cannot open a dialog."""
    Path("/run/test/answer").write_text("0")
    Path("/run/test/dialogs").write_text("")
    for user in ("polkitd", "root", "osso"):
        argv = ["setpriv", f"--reuid={user}", "--clear-groups", "python3", "-c", ROGUE, session_id]
        reply = root(*argv)
        assert "Unavailable" in reply, reply
    assert Path("/run/test/dialogs").read_text() == ""
    log = root("journalctl", "-u", "authd.service", "--no-pager")
    assert log.count("polkit question refused: uid=") == 3, log[-3000:]
    print("ok  a question from another process is refused")


def test_automatic_rollback():
    root(SWITCH, "trial", "osso")
    assert_authd()
    timers = root("systemctl", "list-timers", "--no-legend", "authd-polkit-rollback.timer")
    assert "9min" in timers, timers
    root(SWITCH, "rollback", "osso")
    root("env", "TRIAL_TIME=4s", SWITCH, "trial", "osso")
    assert_authd()
    wait_for_state("stock")
    print("ok  the timer rolls back")

    saved = AGENT.read_bytes()
    root("env", "TRIAL_TIME=8s", SWITCH, "trial", "osso")
    write_program(AGENT, "#!/bin/sh\nexit 1\n")
    failed = "Failed with result"
    wait_until(lambda: failed in root("journalctl", "-u", "authd-polkit-rollback", "--no-pager"))
    wait_for_state("authd")
    AGENT.unlink()
    AGENT.write_bytes(saved)
    AGENT.chmod(0o755)
    wait_for_state("stock")
    print("ok  a failed rollback keeps authd-polkitd, and the timer tries again")

    binary = Path("/usr/bin/authd-polkitd")
    saved = binary.read_bytes()
    write_program(binary, "#!/bin/sh\nexit 1\n")
    root(SWITCH, "trial", "osso", ok=False)
    assert_stock()
    binary.unlink()
    binary.write_bytes(saved)
    binary.chmod(0o755)
    print("ok  a broken authd-polkitd rolls back at once")


def test_keep():
    root(SWITCH, "trial", "osso")
    root(SWITCH, "keep", "osso")
    assert_authd()
    root("systemctl", "is-active", "authd-polkit-rollback.timer", ok=False)
    assert not Path("/run/systemd/system/polkit.service.d/authd.conf").exists()
    root("systemctl", "restart", "polkit.service")
    assert_authd()
    ask_shell("session", "systemctl", "--user", "start", "authd-polkit-agent.service")
    assert_authd()
    print("ok  keep is permanent, and the agent does not start")
    root(SWITCH, "rollback", "osso")
    assert_stock()


def setup():
    """The complete setup that runs, else None."""
    kept = Path("/etc/systemd/system/polkit.service.d/authd.conf").exists()
    trial = Path("/run/systemd/system/polkit.service.d/authd.conf").exists()
    timer = subprocess.run(["systemctl", "is-active", "--quiet", "authd-polkit-rollback.timer"])
    state = (backend(), agent_state(), kept or trial, timer.returncode == 0)
    if state[:3] == ('s "js"', "active", False):
        return "stock"
    if state[:3] == ('s "authd"', "inactive", True):
        return "authd" if state[3] else "authd kept" if kept else None
    return None


def wait_until(condition):
    for _ in range(300):
        if condition():
            return
        time.sleep(0.1)
    raise AssertionError(root("journalctl", "-n", "60", "--no-pager"))


def wait_for_state(name):
    """Wait until the timer's rollback has ended with this setup."""
    argv = ["systemctl", "is-active", "--quiet", "authd-polkit-rollback.service"]
    wait_until(lambda: subprocess.run(argv).returncode != 0 and setup() == name)


def fail_each_call(name, prepare, argv, check):
    """Run the script once for each program that it calls, with a failure of that call."""
    directory = Path("/run/test/failing")
    directory.mkdir(exist_ok=True)
    for program in FAILING_NAMES:
        write_program(directory / program, FAILING_PROGRAM)
    environment = os.environ | {"PATH": f"{directory}:/usr/bin"}
    number = 0
    while True:
        number += 1
        prepare()
        root("systemctl", "reset-failed")
        ask_shell("session", "systemctl", "--user", "reset-failed")
        Path("/run/test/fail-at").write_text(str(number))
        Path("/run/test/calls").write_text("")
        done = subprocess.run(argv, env=environment, capture_output=True, text=True)
        calls = Path("/run/test/calls").read_text().splitlines()
        if len(calls) < number:
            break
        check(done.returncode, f"{name}, failed: {calls[number - 1]}\n{done.stdout}{done.stderr}")
    assert done.returncode == 0, done.stderr
    print(f"ok  {name}: complete after a failure of each of {number - 1} calls")


def test_failures_of_the_switch():
    def goal(state):
        def check(code, case):
            found = setup()
            allowed = [state] if code == 0 else ["stock", "authd"]
            assert found in allowed, f"{case}\nexit={code} setup={found}"
        return check

    def stock():
        if setup() != "stock":
            root(SWITCH, "rollback", "osso")

    def trial():
        if setup() != "authd":
            stock()
            root(SWITCH, "trial", "osso")

    def kept():
        trial()
        root(SWITCH, "keep", "osso")

    fail_each_call("trial", stock, [SWITCH, "trial", "osso"], goal("authd"))
    fail_each_call("keep", trial, [SWITCH, "keep", "osso"], goal("authd kept"))
    fail_each_call("rollback of a trial", trial, [SWITCH, "rollback", "osso"], goal("stock"))
    fail_each_call("rollback after keep", kept, [SWITCH, "rollback", "osso"], goal("stock"))
    stock()


def test_deploy():
    script = "/test/project/deploy-root.sh"
    authsudo = ["authsudo", "/usr/bin/id", "-u"]

    def check(code, case):
        assert ask_shell("session", *authsudo) == [0, "0\n"], f"{case}\nexit={code}"

    Path("/run/test/answer").write_text("0")
    fail_each_call("deploy", lambda: None, [script], check)
    build = Path("/test/project/target/release/authd")
    saved, installed = build.read_bytes(), Path("/usr/bin/authd").read_bytes()
    write_program(build, "#!/bin/sh\nexit 1\n")
    root("systemctl", "reset-failed")
    root(script, ok=False)
    assert Path("/usr/bin/authd").read_bytes() == installed
    check(1, "broken authd")
    build.write_bytes(saved)
    assert Path("/usr/lib/authd/previous").stat().st_mode & 0o777 == 0o700
    print("ok  deploy: a broken authd is replaced by the previous one")


def flood(connections):
    """Ask 200 questions at the same time about this process, and wait for the answers."""
    from gi.repository import Gio, GLib

    kind = Gio.DBusConnectionFlags
    flags = kind.AUTHENTICATION_CLIENT | kind.MESSAGE_BUS_CONNECTION
    address = "unix:path=/run/dbus/system_bus_socket"
    clients = [
        Gio.DBusConnection.new_for_address_sync(address, flags, None, None)
        for _ in range(connections)
    ]
    name = "org.freedesktop.PolicyKit1"
    for number in range(200):
        client = clients[number % connections]
        subject = ("system-bus-name", {"name": GLib.Variant("s", client.get_unique_name())})
        question = (subject, "org.freedesktop.systemd1.manage-units", {}, 1, "")
        client.call(
            name, "/org/freedesktop/PolicyKit1/Authority", f"{name}.Authority",
            "CheckAuthorization", GLib.Variant("((sa{sv})sa{ss}us)", question), None, 0,
            GLib.MAXINT, None, None,
        )
    GLib.MainLoop().run()


def measure_flood(name):
    """The time that authsudo waits for its answer while 200 polkit questions are open."""
    for connections in (0, 1, 200):
        Path("/run/test/answer").write_text("slow")
        Path("/run/test/dialogs").write_text("")
        if connections:
            command = ["python3", "/test/bin/switch.py", "--flood", str(connections)]
            threading.Thread(target=ask_shell, args=["session", *command], daemon=True).start()
            wait_until(lambda: Path("/run/test/dialogs").read_text())
            time.sleep(1)
        begin = time.monotonic()
        assert ask_shell("session", "authsudo", "/usr/bin/id", "-u")[0] == 1
        print(f"flood {name}: connections={connections} "
              f"authsudo answered after {time.monotonic() - begin:.1f} s")
        ask_shell("session", "pkill", "-f", "--", "--flood")
        root("systemctl", "restart", "polkit.service", "authd.service")
        if name == "stock":
            ask_shell("session", "systemctl", "--user", "restart", "authd-polkit-agent.service")
        time.sleep(1)


def test_networkmanager(name):
    """NetworkManager tells its clients to read their permissions again."""
    root("systemctl", "start", "NetworkManager.service")
    time.sleep(1)
    interface = "org.freedesktop.NetworkManager"
    argv = ["busctl", "--timeout=10", "wait", "/org/freedesktop/NetworkManager", interface,
            "CheckPermissions"]
    waiting = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(1)
    assert waiting.poll() is None, waiting.communicate()
    POLICY.write_text("<policyconfig></policyconfig>")
    output, _ = waiting.communicate()
    POLICY.unlink()
    assert waiting.returncode == 0, f"{name}: no CheckPermissions {output}"
    root("systemctl", "stop", "NetworkManager.service")
    print(f"ok  {name}: NetworkManager announces a changed policy file")


def test():
    start_sessions()
    root("systemctl", "start", VICTIM)
    root("systemctl", "restart", "polkit.service")
    assert_stock()
    expect_clients("stock")
    print_memory()
    test_networkmanager("stock")
    measure_flood("stock")

    root(SWITCH, "trial", "osso")
    assert_authd()
    expect_clients("authd")
    test_networkmanager("authd")
    measure_flood("authd")
    test_real_clients()
    test_service_failures()
    test_authsudo()
    test_rogue_question("c1")
    print_memory()
    root(SWITCH, "rollback", "osso")
    assert_stock()
    expect_clients("rolled back")

    test_automatic_rollback()
    test_keep()
    expect_clients("rolled back after keep")
    test_failures_of_the_switch()
    test_deploy()
    print("all switch tests passed")


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "--boot":
        return boot()
    if mode == "--shell":
        return run_shell(sys.argv[2])
    if mode == "--flood":
        return flood(int(sys.argv[2]))
    if mode == "--test":
        return test()
    return enter_namespaces()


if __name__ == "__main__":
    sys.exit(main())
