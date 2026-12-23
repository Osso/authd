#!/bin/sh
# Install the build and restart authd. Each failure restores the previous files and authd, so
# authsudo stays available. Run as root, from deploy.sh.
set -eu
cd "$(dirname "$0")"

# Only root can enter this directory, because it has a setuid program.
previous=/usr/lib/authd/previous
files='/usr/bin/authd /usr/bin/authsudo /usr/bin/authctl /usr/bin/authd-pkexec
/usr/bin/authd-polkit-agent /usr/bin/authd-polkitd
/usr/lib/systemd/system/authd.service /usr/lib/systemd/user/authd-polkit-agent.service'

save() {
	rm -rf "$previous"
	install -dm700 "$previous"
	for file in $files; do
		if [ -e "$file" ]; then cp -a "$file" "$previous/"; fi
	done
}

restart_authd() {
	systemctl daemon-reload
	rm -f /run/authd.sock
	systemctl restart authd
	sleep 2
	systemctl is-active --quiet authd
	[ -S /run/authd.sock ]
	# authd refuses questions from a replaced authd-polkitd.
	if systemctl cat polkit.service | grep -q authd-polkitd; then
		systemctl restart polkit.service
	fi
}

restore() {
	if [ "$?" = 0 ]; then return; fi
	trap - EXIT
	set +e
	for file in $files; do
		saved=$previous/${file##*/}
		if [ -e "$saved" ]; then cp -a --remove-destination "$saved" "$file"; fi
	done
	restart_authd
	echo 'the installation failed; the previous authd runs again' >&2
	exit 1
}

save
trap restore EXIT
./install-files.sh
ln -sf /usr/bin/authd-pkexec /usr/bin/pkexec
restart_authd
