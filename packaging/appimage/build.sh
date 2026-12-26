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
runtime_release=20251108
runtime_sha256=2fca8b443c92510f1483a883f60061ad09b46b978b2631c807cd873a47ec260d
linuxdeploy=$tools_dir/linuxdeploy-x86_64.AppImage
gtk_plugin=$tools_dir/linuxdeploy-plugin-gtk
runtime=$tools_dir/runtime-x86_64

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
fetch_verified "$runtime" "$runtime_sha256" \
	"https://github.com/AppImage/type2-runtime/releases/download/$runtime_release/runtime-x86_64"
chmod +x "$linuxdeploy" "$gtk_plugin" "$runtime"

rm -rf "$appdir"
mkdir -p "$appdir/usr/bin/img"
CGO_ENABLED=1 GOOS=linux GOARCH=amd64 go build -trimpath -o "$appdir/usr/bin/irmsigner" ./cmd/irmsigner
cp "$repo_root/img/stamp_bg.png" "$repo_root/img/LiberationSans-Regular.ttf" "$appdir/usr/bin/img/"
cp "$script_dir/AppRun.sh" "$appdir/AppRun"
chmod +x "$appdir/AppRun"

linuxdeploy_log=$build_dir/linuxdeploy.log
if ! PATH="$tools_dir:$PATH" DEPLOY_GTK_VERSION=3 \
	"$linuxdeploy" --appimage-extract-and-run \
		--appdir "$appdir" \
		--custom-apprun "$script_dir/AppRun.sh" \
		--desktop-file "$script_dir/irmsigner.desktop" \
		--icon-file "$repo_root/img/irmsigner_icon.png" \
		--plugin gtk > "$linuxdeploy_log" 2>&1; then
	cat "$linuxdeploy_log"
	printf 'linuxdeploy failed while assembling the AppDir\n' >&2
	exit 1
fi
cat "$linuxdeploy_log"

[ -f "$appdir/apprun-hooks/linuxdeploy-plugin-gtk.sh" ] || {
	printf 'GTK plugin did not create its AppRun hook\n' >&2
	exit 1
}

documentation_dir=$appdir/usr/share/doc/irmsigner
system_license_dir=$documentation_dir/system-libraries
module_license_dir=$documentation_dir/go-modules
mkdir -p "$system_license_dir" "$module_license_dir"

missing_copyright_libraries=$(sed -n 's/.*WARNING: Could not find copyright files for file \(.*\) using dpkg-query.*/\1/p' "$linuxdeploy_log")
while IFS= read -r library_path; do
	[ -n "$library_path" ] || continue
	library_name=${library_path##*/}
	case "$library_path" in
		"$repo_root"/*)
			case "$library_name" in
				*.so*) ;;
				*) continue ;;
			esac
			;;
	esac
	host_library_path=$(ldconfig -p | awk -v library_name="$library_name" '$1 == library_name { print $NF; exit }')
	package_owner=''
	if [ -n "$host_library_path" ]; then
		package_owner=$(dpkg-query -S "$host_library_path" 2>/dev/null | sed -n '1s/:.*//p')
	fi
	if [ -z "$package_owner" ]; then
		package_owner=$(dpkg-query -S "$library_name" 2>/dev/null | sed -n '1s/:.*//p')
	fi
	if [ -z "$package_owner" ]; then
		printf 'Cannot determine package owner for linuxdeploy library %s\n' "$library_name" >&2
		exit 1
	fi
	copyright_file=/usr/share/doc/$package_owner/copyright
	if [ ! -s "$copyright_file" ]; then
		copyright_file=$(dpkg-query -L "$package_owner" 2>/dev/null | sed -n '/\/copyright$/p' | sed -n '1p')
	fi
	if [ ! -s "$copyright_file" ]; then
		printf 'Cannot find copyright file for linuxdeploy library package %s\n' "$package_owner" >&2
		exit 1
	fi
	cp "$copyright_file" "$system_license_dir/$package_owner.copyright"
done <<EOF
$missing_copyright_libraries
EOF

if [ ! -s "$repo_root/COPYING" ]; then
	printf 'Required project license is missing: %s\n' "$repo_root/COPYING" >&2
	exit 1
fi
if [ ! -s /usr/share/doc/fonts-liberation/copyright ]; then
	printf 'Liberation font copyright file is missing: /usr/share/doc/fonts-liberation/copyright\n' >&2
	exit 1
fi
cp "$repo_root/COPYING" "$documentation_dir/COPYING"
cp "$repo_root/internal/sign/LICENSE" "$documentation_dir/internal-sign-LICENSE"
cp /usr/share/doc/fonts-liberation/copyright "$documentation_dir/Liberation-fonts-copyright"

go_module_roots=$build_dir/go-module-roots
go list -deps -f '{{if .Module}}{{.Module.Path}}|{{.Module.Dir}}{{end}}' ./cmd/irmsigner > "$build_dir/go-module-package-roots"
sort -u "$build_dir/go-module-package-roots" > "$go_module_roots"
while IFS='|' read -r module_path module_dir; do
	[ -n "$module_path" ] || continue
	module_licenses=$module_license_dir/$module_path
	mkdir -p "$module_licenses"
	module_license_found=false
	for module_license in \
		"$module_dir"/[Ll][Ii][Cc][Ee][Nn][Ss][Ee]* \
		"$module_dir"/[Ll][Ii][Cc][Ee][Nn][Cc][Ee]* \
		"$module_dir"/[Cc][Oo][Pp][Yy][Ii][Nn][Gg]* \
		"$module_dir"/[Cc][Oo][Pp][Yy][Rr][Ii][Gg][Hh][Tt]* \
		"$module_dir"/[Nn][Oo][Tt][Ii][Cc][Ee]*; do
		[ -f "$module_license" ] || continue
		cp "$module_license" "$module_licenses/"
		module_license_found=true
	done
	if [ "$module_license_found" = false ]; then
		printf 'No license file found in Go module cache: %s\n' "$module_path" >&2
		exit 1
	fi
done < "$go_module_roots"

if [ -n "${GITHUB_SERVER_URL:-}" ] && [ -n "${GITHUB_REPOSITORY:-}" ]; then
	repository_url=${GITHUB_SERVER_URL%/}/$GITHUB_REPOSITORY
else
	repository_url=$(git -C "$repo_root" remote get-url origin)
fi
full_commit=$(git -C "$repo_root" rev-parse HEAD)
source_file=$documentation_dir/SOURCE
printf 'Repository: %s\nCommit: %s\n' "$repository_url" "$full_commit" > "$source_file"
if [ ! -s "$source_file" ]; then
	printf 'Required source metadata is missing: %s\n' "$source_file" >&2
	exit 1
fi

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
	-name 'libcrypto.so*' -o \
	-name 'libssl.so*' -o \
	-name 'libpcsclite.so*' -o \
	-name 'libeToken.so' -o \
	-name '*pkcs11*.so*' -o \
	-name '*PKCS11*.so*' \) -print)
if [ -n "$bundled_host_libraries" ]; then
	printf 'Unexpected host runtime or token libraries in AppDir:\n%s\n' "$bundled_host_libraries" >&2
	exit 1
fi

rm -f "$appimage"
if ! PATH="$tools_dir:$PATH" DEPLOY_GTK_VERSION=3 \
	LINUXDEPLOY_OUTPUT_VERSION="$version" \
	LDAI_OUTPUT="$appimage" \
	LDAI_RUNTIME_FILE="$runtime" \
	"$linuxdeploy" --appimage-extract-and-run \
		--appdir "$appdir" \
		--custom-apprun "$script_dir/AppRun.sh" \
		--desktop-file "$script_dir/irmsigner.desktop" \
		--icon-file "$repo_root/img/irmsigner_icon.png" \
		--output appimage > "$linuxdeploy_log" 2>&1; then
	cat "$linuxdeploy_log"
	printf 'linuxdeploy failed while creating the AppImage\n' >&2
	exit 1
fi
cat "$linuxdeploy_log"
[ -s "$appimage" ] || { printf 'AppImage was not created: %s\n' "$appimage" >&2; exit 1; }
printf 'Created %s\n' "$appimage"
