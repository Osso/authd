#!/usr/bin/env bash
# Build authd, install it and restart the daemon. With DESTDIR, only install below that directory.
# To change the polkit authority, use /usr/lib/authd/polkit-switch.
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release --locked

if [[ -n ${DESTDIR:-} ]]; then
	./install-files.sh "$DESTDIR"
	exit
fi

# A new authd that does not start is replaced by the previous one, so authsudo stays available.
authsudo sh -c '
    set -e
    install -Dm755 /usr/bin/authd /usr/lib/authd/authd.previous
    ./install-files.sh
    ln -sf /usr/bin/authd-pkexec /usr/bin/pkexec
    systemctl daemon-reload
    rm -f /run/authd.sock
    systemctl restart authd
    sleep 2
    if ! systemctl is-active --quiet authd || ! [ -S /run/authd.sock ]; then
        install -m755 /usr/lib/authd/authd.previous /usr/bin/authd
        systemctl restart authd
        echo "the new authd did not start; the previous one runs again" >&2
        exit 1
    fi
    # authd refuses questions from a replaced binary.
    if systemctl cat polkit.service | grep -q authd-polkitd; then
        systemctl restart polkit.service
    fi
'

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
