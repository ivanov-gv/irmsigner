#!/bin/sh
set -eu

fail() {
	printf 'not ok - %s\n' "$1" >&2
	exit 1
}

assert_contains() {
	if ! grep -Fq "$2" "$1"; then
		fail "expected '$2' in $1"
	fi
}

script_dir=$(CDPATH='' cd -- "$(dirname "$0")" && pwd -P)
app_run="$script_dir/AppRun.sh"
if [ ! -x "$app_run" ]; then
	fail 'AppRun.sh must exist and be executable'
fi

test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT

appdir="$test_root/App Dir"
mkdir -p "$appdir/usr/bin"
cat > "$appdir/usr/bin/irmsigner" <<'EOF'
#!/bin/sh
printf '%s\n' "$PWD" > "$APP_RUN_WORKING_DIRECTORY"
printf '<%s>\n' "$@" > "$APP_RUN_ARGUMENTS"
printf 'started\n' > "$APP_RUN_MARKER"
printf '%s\n' "${LD_LIBRARY_PATH-}" > "$APP_RUN_LD_LIBRARY_PATH_MARKER"
printf '%s\n' "${APP_RUN_GTK_HOOK:-not loaded}" > "$APP_RUN_GTK_HOOK_MARKER"
EOF
chmod +x "$appdir/usr/bin/irmsigner"
cp "$app_run" "$appdir/AppRun"
chmod +x "$appdir/AppRun"

test_home="$test_root/home path"
test_data_home="$test_root/XDG data home"
test_driver_root="$test_root/driver root"
test_appdir_override=
mkdir -p "$test_driver_root/usr/lib" "$test_driver_root/usr/lib64"

run_apprun() {
	APPDIR="$test_appdir_override" \
	HOME="$test_home" \
	XDG_DATA_HOME="$test_data_home" \
	APPIMAGE_TEST_DRIVER_ROOT="$test_driver_root" \
	APP_RUN_WORKING_DIRECTORY="$test_root/working directory" \
	APP_RUN_ARGUMENTS="$test_root/arguments" \
	APP_RUN_MARKER="$test_root/app marker" \
	APP_RUN_LD_LIBRARY_PATH_MARKER="$test_root/LD_LIBRARY_PATH" \
	APP_RUN_GTK_HOOK_MARKER="$test_root/GTK hook marker" \
	LD_LIBRARY_PATH="$test_root/host library path" \
	"$appdir/AppRun" "$@"
}

: > "$test_driver_root/usr/lib/libeToken.so"
: > "$test_driver_root/usr/lib/opensc-pkcs11.so"
: > "$test_driver_root/usr/lib64/libeToken.so"
run_apprun --sample 'argument with spaces'

config_file="$test_data_home/irmsigner/config.yml"
assert_contains "$config_file" "pkcs11_lib: \"$test_driver_root/usr/lib/libeToken.so\""
assert_contains "$config_file" 'listen: "127.0.0.1:8984"'
assert_contains "$config_file" 'log_requests: false'
[ "$(stat -c '%a' "$test_data_home/irmsigner")" = 700 ] || fail 'data directory mode must be 0700'
[ "$(cat "$test_root/working directory")" = "$test_data_home/irmsigner" ] || fail 'app working directory must be the data directory'
printf '<%s>\n' '--sample' 'argument with spaces' > "$test_root/expected arguments"
cmp -s "$test_root/expected arguments" "$test_root/arguments" || fail 'AppRun must pass arguments unchanged'
[ "$(cat "$test_root/LD_LIBRARY_PATH")" = "$test_root/host library path" ] || fail 'AppRun must preserve the host LD_LIBRARY_PATH'
printf 'ok - first start selects SafeNet and passes arguments\n'

printf 'custom config\n' > "$config_file"
test_appdir_override=$appdir
run_apprun
[ "$(cat "$test_root/app marker")" = started ] || fail 'app must start with an existing config'
[ "$(cat "$config_file")" = 'custom config' ] || fail 'existing config must not be overwritten'
printf 'ok - existing config is preserved\n'

mkdir -p "$appdir/apprun-hooks"
cat > "$appdir/apprun-hooks/linuxdeploy-plugin-gtk.sh" <<'EOF'
export APP_RUN_GTK_HOOK=loaded
EOF
run_apprun
[ "$(cat "$test_root/GTK hook marker")" = loaded ] || fail 'AppRun must source the GTK plugin hook'
[ "$(cat "$test_root/LD_LIBRARY_PATH")" = "$test_root/host library path" ] || fail 'GTK hook startup must preserve the host LD_LIBRARY_PATH'
printf 'ok - GTK hook runs without changing LD_LIBRARY_PATH\n'

test_data_home="$test_root/dangling data home"
mkdir -p "$test_data_home/irmsigner"
ln -s "$test_root/missing config" "$test_data_home/irmsigner/config.yml"
run_apprun
[ -L "$test_data_home/irmsigner/config.yml" ] || fail 'existing config symlink must be preserved'
[ ! -e "$test_root/missing config" ] || fail 'dangling config symlink target must not be created'
printf 'ok - dangling config symlink is preserved\n'

test_data_home=
test_driver_root="$test_root/empty driver root"
test_appdir_override=
if run_apprun 2> "$test_root/no-driver stderr"; then
	:
else
	fail 'app should still start when no driver is installed'
fi
assert_contains "$test_root/no-driver stderr" 'no SafeNet (libeToken.so) or OpenSC (opensc-pkcs11.so) PKCS#11 driver found'
home_config="$test_home/.local/share/irmsigner/config.yml"
[ ! -e "$home_config" ] || fail 'no config should be written when no driver is found'
printf 'ok - missing driver leaves config absent\n'

mkdir -p "$test_driver_root/usr/lib/x86_64-linux-gnu/pkcs11"
: > "$test_driver_root/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so"
run_apprun
assert_contains "$home_config" "pkcs11_lib: \"$test_driver_root/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so\""
printf 'ok - next start retries and finds OpenSC\n'
