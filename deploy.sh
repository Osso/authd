#!/usr/bin/env bash
# Build authd, install it and restart the daemon. With DESTDIR, only install below that directory.
# To change the polkit authority, use /usr/lib/authd/polkit-switch.
set -euo pipefail
cd "$(dirname "$0")"

# The headless hub has no graphical polkit agent or pkexec replacement.
if [[ $(uname -n) == agent-server ]]; then
    cargo build --release --locked -p authd -p authsudo --features authsudo/require-pi-classification
    authsudo sh -ec '
        install -Dm644 etc/authd/agent-server.toml /etc/authd/pi-sessions.toml
        install -m755 target/release/authd /usr/bin/authd
        install -m644 authd.service /usr/lib/systemd/system/authd.service
        systemctl daemon-reload
        systemctl enable authd.service
        systemctl restart authd.service
        systemctl is-active --quiet authd.service
        install -m4755 -o root -g root target/release/authsudo /usr/bin/authsudo
    '
    exit 0
fi

cargo build --release --locked

if [[ -n ${DESTDIR:-} ]]; then
	./install-files.sh "$DESTDIR"
	exit
fi

authsudo sh "$PWD/deploy-root.sh"

user_runtime_dir="/run/user/$(id -u)"
user_systemctl() {
	XDG_RUNTIME_DIR="$user_runtime_dir" \
		DBUS_SESSION_BUS_ADDRESS="unix:path=$user_runtime_dir/bus" \
		systemctl --user "$@"
}

user_systemctl daemon-reload
if user_systemctl is-enabled --quiet authd-polkit-agent.service ||
	user_systemctl is-active --quiet authd-polkit-agent.service; then
	user_systemctl restart authd-polkit-agent.service
else
	printf '%s\n' 'authd-polkit-agent.service is disabled and inactive; leaving it stopped'
fi

systemctl status authd --no-pager -n 0 | head -4
