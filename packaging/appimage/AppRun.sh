#!/bin/sh
set -eu

appdir=${APPDIR:-}
if [ -z "$appdir" ]; then
	appdir=$(CDPATH= cd -P "$(dirname "$(readlink -f "$0")")" && pwd -P)
else
	appdir=$(CDPATH= cd -P "$appdir" && pwd -P)
fi

data_dir=${XDG_DATA_HOME:-$HOME/.local/share}/irmsigner
umask 077
mkdir -p -m 700 "$data_dir"
chmod 700 "$data_dir"
cd "$data_dir"

if [ ! -e config.yml ] && [ ! -L config.yml ]; then
	# Only apprun_test.sh sets this prefix; normal runs search host paths directly.
	driver_root=${APPIMAGE_TEST_DRIVER_ROOT:-}
	if [ -n "$driver_root" ]; then
		driver_root=${driver_root%/}
	fi
	driver_path=
	for driver_name in libeToken.so opensc-pkcs11.so; do
		for driver_directory in \
			/usr/lib \
			/usr/lib64 \
			/usr/lib/x86_64-linux-gnu \
			/usr/lib/pkcs11 \
			/usr/lib/x86_64-linux-gnu/pkcs11 \
			/usr/lib64/pkcs11; do
			candidate=${driver_root}${driver_directory}/${driver_name}
			if [ -f "$candidate" ]; then
				driver_path=$candidate
				break
			fi
		done
		if [ -n "$driver_path" ]; then
			break
		fi
	done

	if [ -n "$driver_path" ]; then
		cat > config.yml <<EOF
listen: "127.0.0.1:8984"
pkcs11_lib: "$driver_path"
log_requests: false
EOF
	else
		printf '%s\n' 'IRMSigner: no SafeNet (libeToken.so) or OpenSC (opensc-pkcs11.so) PKCS#11 driver found; install a driver to create config.yml.' >&2
	fi
fi

if [ -f "$appdir/apprun-hooks/linuxdeploy-plugin-gtk.sh" ]; then
	export APPDIR="$appdir"
	# The GTK hook is Bash-generated; source it in a child to keep AppRun POSIX sh.
	exec bash -c '
		set -e
		. "$APPDIR/apprun-hooks/linuxdeploy-plugin-gtk.sh"
		exec "$APPDIR/usr/bin/irmsigner" "$@"
	' irmsigner "$@"
fi

exec "$appdir/usr/bin/irmsigner" "$@"
