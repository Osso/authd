#!/bin/sh
# Install the built files below the directory $1, or on this system without an argument.
set -eu
cd "$(dirname "$0")"
root=${1:-}
built=target/release

install -Dm755 "$built/authd" "$root/usr/bin/authd"
install -Dm755 "$built/authctl" "$root/usr/bin/authctl"
install -Dm755 "$built/authd-polkit-agent" "$root/usr/bin/authd-polkit-agent"
install -Dm755 "$built/authd-polkitd" "$root/usr/bin/authd-polkitd"
install -Dm755 "$built/pkexec" "$root/usr/bin/authd-pkexec"
install -Dm4755 "$built/authsudo" "$root/usr/bin/authsudo"
install -Dm644 authd.service "$root/usr/lib/systemd/system/authd.service"
install -Dm644 authd-polkit-agent.service "$root/usr/lib/systemd/user/authd-polkit-agent.service"
install -Dm755 polkit-authority/polkit-switch "$root/usr/lib/authd/polkit-switch"
install -Dm644 polkit-authority/polkit-authd.conf "$root/usr/lib/authd/polkit-authd.conf"
install -Dm644 authd-pkexec.hook "$root/usr/share/libalpm/hooks/authd-pkexec.hook"
install -dm755 "$root/etc/authd/policies.d"
