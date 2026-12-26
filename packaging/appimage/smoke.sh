#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
	printf 'Usage: %s <AppImage>\n' "$0" >&2
	exit 2
fi
appimage=$1
if [ ! -f "$appimage" ]; then
	printf 'AppImage does not exist: %s\n' "$appimage" >&2
	exit 1
fi

temporary_dir=$(mktemp -d)
temporary_home=$temporary_dir/home
app_log=$temporary_dir/app.log
pcscd_log=$temporary_dir/pcscd.log
xvfb_log=$temporary_dir/xvfb.log
response_file=$temporary_dir/response.json
app_pid=''
pcscd_pid=''
xvfb_pid=''
mkdir -p "$temporary_home"
: > "$app_log"

cleanup() {
	exit_status=$?
	trap - EXIT INT TERM
	for process_id in "$app_pid" "$xvfb_pid" "$pcscd_pid"; do
		if [ -n "$process_id" ]; then
			kill "$process_id" 2>/dev/null || true
			wait "$process_id" 2>/dev/null || true
		fi
	done
	printf '%s\n' '--- AppImage log ---'
	cat "$app_log"
	if [ -s "$pcscd_log" ]; then
		printf '%s\n' '--- pcscd log ---'
		cat "$pcscd_log"
	fi
	if [ -s "$xvfb_log" ]; then
		printf '%s\n' '--- Xvfb log ---'
		cat "$xvfb_log"
	fi
	rm -rf "$temporary_dir"
	exit "$exit_status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

chmod +x "$appimage"
pcsc_socket=/run/pcscd/pcscd.comm
if [ ! -S "$pcsc_socket" ]; then
	if [ "$(id -u)" -eq 0 ]; then
		pcscd --foreground > "$pcscd_log" 2>&1 &
	else
		printf '::error::pcscd socket is missing; pcscd must be running for non-root smoke tests\n' >&2
		exit 1
	fi
	pcscd_pid=$!
	attempt=0
	while [ ! -S "$pcsc_socket" ] && [ "$attempt" -lt 30 ]; do
		if ! kill -0 "$pcscd_pid" 2>/dev/null; then
			printf '::error::pcscd exited before creating its socket\n' >&2
			exit 1
		fi
		attempt=$((attempt + 1))
		sleep 1
	done
	if [ ! -S "$pcsc_socket" ]; then
		printf '::error::pcscd did not create its socket within 30 seconds\n' >&2
		exit 1
	fi
fi

display=:99
Xvfb "$display" -screen 0 1280x1024x24 -nolisten tcp -ac > "$xvfb_log" 2>&1 &
xvfb_pid=$!
attempt=0
while [ ! -S /tmp/.X11-unix/X99 ] && [ "$attempt" -lt 30 ]; do
	if ! kill -0 "$xvfb_pid" 2>/dev/null; then
		printf '::error::Xvfb exited before creating its display socket\n' >&2
		exit 1
	fi
	attempt=$((attempt + 1))
	sleep 1
done
if [ ! -S /tmp/.X11-unix/X99 ]; then
	printf '::error::Xvfb did not create its display socket within 30 seconds\n' >&2
	exit 1
fi

DISPLAY=$display HOME=$temporary_home XDG_DATA_HOME=$temporary_home/.local/share \
	dbus-run-session -- "$appimage" --appimage-extract-and-run > "$app_log" 2>&1 &
app_pid=$!

http_status=''
attempt=0
while [ "$attempt" -lt 60 ]; do
	http_status=$(curl --silent --output "$response_file" --write-out '%{http_code}' \
		--connect-timeout 1 --max-time 2 http://127.0.0.1:8984/api/certificates) || http_status=''
	if [ "$http_status" = 200 ]; then
		break
	fi
	if [ -n "$http_status" ] && [ "$http_status" != 000 ]; then
		printf '::error::AppImage HTTP API returned %s instead of 200\n' "$http_status" >&2
		exit 1
	fi
	if ! kill -0 "$app_pid" 2>/dev/null; then
		printf '::error::AppImage exited before its HTTP API became available\n' >&2
		exit 1
	fi
	attempt=$((attempt + 1))
	sleep 1
done
if [ "$http_status" != 200 ]; then
	printf '::error::AppImage HTTP API did not respond within 60 seconds\n' >&2
	exit 1
fi

api_response=$(cat "$response_file")
if [ "$api_response" != '[]' ]; then
	printf '::error::AppImage HTTP API did not return the expected empty JSON list: %s\n' "$api_response" >&2
	exit 1
fi

config_file=$temporary_home/.local/share/irmsigner/config.yml
if [ ! -f "$config_file" ] || ! grep -Eq '^pkcs11_lib: "/.*\.so"$' "$config_file"; then
	printf '::error::AppImage did not create config.yml with an absolute PKCS#11 driver path\n' >&2
	exit 1
fi
driver_path=$(sed -n 's/^pkcs11_lib: "\(.*\)"$/\1/p' "$config_file")
if [ ! -f "$driver_path" ]; then
	printf '::error::AppImage config points to a missing host PKCS#11 driver\n' >&2
	exit 1
fi

summary="AppImage smoke test passed: HTTP 200 returned an empty JSON list; host driver configured at $driver_path."
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	printf '%s\n' "$summary" | tee -a "$GITHUB_STEP_SUMMARY"
else
	printf '%s\n' "$summary"
fi
