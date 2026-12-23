#!/bin/sh
# Install the build and restart authd. Each failure restores the previous files and authd, so
# authsudo stays available. Run as root, from deploy.sh.
set -eu
cd "$(dirname "$0")"

# Only root can enter this directory, because it has a setuid program.
previous=/usr/lib/authd/previous
check="timeout 10 sh -c 'until \"$PWD/target/release/authctl\" --check 2>/dev/null; do sleep 0.5; done'"

# Keep a copy of each file that the installation replaces, and the names of the files that it adds.
save() {
	rm -rf "$previous"
	install -dm700 "$previous"
	./install-files.sh "$previous/new"
	files=$(cd "$previous/new" && find usr -type f)
	rm -rf "$previous/new"
	added=
	for file in $files usr/bin/pkexec; do
		if [ -e "/$file" ] || [ -L "/$file" ]; then
			(cd / && cp -a --parents "$file" "$previous")
		else
			added="$added /$file"
		fi
	done
}

restart_authd() {
	systemctl daemon-reload &&
		systemctl restart authd &&
		eval "$check" &&
		restart_polkitd
}

# authd refuses questions from a replaced authd-polkitd.
restart_polkitd() {
	if systemctl cat polkit.service | grep -q authd-polkitd; then
		systemctl restart polkit.service
	fi
}

put_back() {
	rm -f $added &&
		cp -a --remove-destination "$previous/usr" / &&
		systemctl reset-failed authd
}

restore() {
	if [ "$?" = 0 ]; then return; fi
	trap - EXIT
	if put_back && restart_authd; then
		echo 'the installation failed; the previous authd runs again and answers' >&2
		exit 1
	fi
	cat >&2 <<-END
		the installation failed, and so did the return to the previous authd
		authd.service: $(systemctl is-active authd)
		authsudo possibly does not work. Run these commands in an open root shell:
		  rm -f$added
		  cp -a --remove-destination $previous/usr /
		  systemctl daemon-reload
		  systemctl reset-failed authd
		  systemctl restart authd
		  $check && echo 'authd answers'
		  systemctl try-restart polkit.service
	END
	exit 1
}

save
trap restore EXIT
./install-files.sh
ln -sf /usr/bin/authd-pkexec /usr/bin/pkexec
restart_authd
