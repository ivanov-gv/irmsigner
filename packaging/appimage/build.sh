#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
	printf 'Usage: %s <version>\n' "$0" >&2
	exit 2
fi
version=$1
case "$version" in
	''|*[!A-Za-z0-9._+-]*)
		printf 'Invalid version: %s\n' "$version" >&2
		exit 2
		;;
esac

script_path=$(readlink -f "$0")
script_dir=$(CDPATH='' cd -P "$(dirname "$script_path")" && pwd -P)
repo_root=$(CDPATH='' cd -P "$script_dir/../.." && pwd -P)
build_dir=$repo_root/build/appimage
tools_dir=$build_dir/tools
appdir=$build_dir/AppDir
appimage=$build_dir/irmsigner-$version-linux-x86_64.AppImage

mkdir -p "$tools_dir"

# Update these fixed upstream pins only after validating their SHA-256 values.
linuxdeploy_version=1-alpha-20251107-1
linuxdeploy_sha256=c20cd71e3a4e3b80c3483cef793cda3f4e990aca14014d23c544ca3ce1270b4d
gtk_plugin_commit=7a3fbc31a9e5075073ff8790f26effbac5f84453
gtk_plugin_sha256=b0f4cbc684a0103a9651f0955b635eaea0096b3a66c0f5a2c2aa337960375171
linuxdeploy=$tools_dir/linuxdeploy-x86_64.AppImage
gtk_plugin=$tools_dir/linuxdeploy-plugin-gtk

fetch_verified() {
	destination=$1
	expected_sha256=$2
	url=$3
	temporary_file=$destination.part

	if [ -f "$destination" ] && printf '%s  %s\n' "$expected_sha256" "$destination" | sha256sum --check --status; then
		return 0
	fi

	rm -f "$temporary_file"
	if ! curl --fail --location --silent --show-error --proto '=https' --tlsv1.2 --output "$temporary_file" "$url"; then
		rm -f "$temporary_file"
		printf 'Failed to download %s\n' "$url" >&2
		exit 1
	fi
	if ! printf '%s  %s\n' "$expected_sha256" "$temporary_file" | sha256sum --check --status; then
		rm -f "$temporary_file"
		printf 'SHA-256 mismatch for %s\n' "$url" >&2
		exit 1
	fi
	mv -f "$temporary_file" "$destination"
}

fetch_verified "$linuxdeploy" "$linuxdeploy_sha256" \
	"https://github.com/linuxdeploy/linuxdeploy/releases/download/$linuxdeploy_version/linuxdeploy-x86_64.AppImage"
fetch_verified "$gtk_plugin" "$gtk_plugin_sha256" \
	"https://raw.githubusercontent.com/linuxdeploy/linuxdeploy-plugin-gtk/$gtk_plugin_commit/linuxdeploy-plugin-gtk.sh"
chmod +x "$linuxdeploy" "$gtk_plugin"

rm -rf "$appdir"
mkdir -p "$appdir/usr/bin/img"
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -trimpath -o "$appdir/usr/bin/irmsigner" ./cmd/irmsigner
cp "$repo_root/img/stamp_bg.png" "$repo_root/img/LiberationSans-Regular.ttf" "$appdir/usr/bin/img/"
cp "$script_dir/AppRun.sh" "$appdir/AppRun"
chmod +x "$appdir/AppRun"

rm -f "$appimage"
PATH="$tools_dir:$PATH" \
DEPLOY_GTK_VERSION=3 \
LINUXDEPLOY_OUTPUT_VERSION="$version" \
LDAI_OUTPUT="$appimage" \
	"$linuxdeploy" --appimage-extract-and-run \
		--appdir "$appdir" \
		--custom-apprun "$script_dir/AppRun.sh" \
		--desktop-file "$script_dir/irmsigner.desktop" \
		--icon-file "$repo_root/img/irmsigner_icon.png" \
		--plugin gtk \
		--output appimage

[ -f "$appdir/apprun-hooks/linuxdeploy-plugin-gtk.sh" ] || {
	printf 'GTK plugin did not create its AppRun hook\n' >&2
	exit 1
}
bundled_host_libraries=$(find "$appdir" \( \
	-name 'libc.so*' -o \
	-name 'libc-*.so' -o \
	-name 'ld-linux*.so*' -o \
	-name 'libpthread.so*' -o \
	-name 'libm.so*' -o \
	-name 'libmvec.so*' -o \
	-name 'libanl.so*' -o \
	-name 'libutil.so*' -o \
	-name 'libthread_db.so*' -o \
	-name 'libdl.so*' -o \
	-name 'librt.so*' -o \
	-name 'libresolv.so*' -o \
	-name 'libnss_*.so*' -o \
	-name 'libeToken.so' -o \
	-name '*pkcs11*.so*' -o \
	-name '*PKCS11*.so*' \) -print)
if [ -n "$bundled_host_libraries" ]; then
	printf 'Unexpected host runtime or token libraries in AppDir:\n%s\n' "$bundled_host_libraries" >&2
	exit 1
fi
[ -s "$appimage" ] || { printf 'AppImage was not created: %s\n' "$appimage" >&2; exit 1; }
printf 'Created %s\n' "$appimage"
