#!/usr/bin/env bash
set -euo pipefail

linux_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository_directory=$(cd -- "$linux_directory/.." && pwd)
build_directory=$(mktemp -d /tmp/irmsigner-check.XXXXXX)
trap 'rm -rf -- "$build_directory"' EXIT
failed_steps=0

require_tool() {
	local tool_name=$1
	local ubuntu_package=$2
	if ! command -v "$tool_name" >/dev/null 2>&1; then
		printf 'Missing tool %s; install Ubuntu package %s.\n' "$tool_name" "$ubuntu_package" >&2
		exit 127
	fi
}

require_pkg_config_package() {
	local package_name=$1
	local ubuntu_package=$2
	if ! pkg-config --exists "$package_name"; then
		printf 'Missing pkg-config package %s; install Ubuntu package %s.\n' "$package_name" "$ubuntu_package" >&2
		exit 127
	fi
}

run_step() {
	local step_name=$1
	shift
	local output
	if output=$("$@" 2>&1); then
		printf 'PASS %s\n' "$step_name"
		return 0
	fi
	printf 'FAIL %s\n' "$step_name" >&2
	failed_steps=$((failed_steps + 1))
	if [[ -n $output ]]; then
		printf '%s\n' "$output" >&2
	fi
	return 0
}

check_linux_gofmt() {
	local go_file
	local format_diff
	local -a go_files=()
	while IFS= read -r -d '' go_file; do
		if [[ $go_file == *.go ]]; then
			go_files+=("$repository_directory/$go_file")
		fi
	done < <(git -C "$repository_directory" ls-files -z --cached --others --exclude-standard -- linux/)
	if ((${#go_files[@]} == 0)); then
		return 0
	fi
	if ! format_diff=$(gofmt -d "${go_files[@]}" 2>&1); then
		printf '%s\n' "$format_diff"
		return 1
	fi
	if [[ -n $format_diff ]]; then
		printf '%s\n' "$format_diff"
		return 1
	fi
}

require_tool go golang-go
require_tool gofmt golang-go
require_tool dbus-run-session dbus-daemon
require_tool xvfb-run xvfb
require_tool pkg-config pkg-config
require_tool gcc build-essential
require_tool git git
require_tool xwininfo x11-utils
require_pkg_config_package gtk+-3.0 libgtk-3-dev
require_pkg_config_package libudev libudev-dev

cd "$repository_directory"
run_step 'gofmt linux/' check_linux_gofmt
run_step 'go vet root' go vet ./...
run_step 'go vet linux' bash -c 'cd "$1" && go vet ./...' _ "$linux_directory"
run_step 'go test root' dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GTK_MODULES=gail:atk-bridge go test -count=1 -race ./internal/api ./internal/config ./internal/cryptoservice ./internal/gui ./cmd/...
run_step 'go test linux' bash -c 'cd "$1" && dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GTK_MODULES=gail:atk-bridge go test -count=1 -race ./...' _ "$linux_directory"
run_step 'build root IRMSigner' go build -o "$build_directory/irmsigner-root" ./cmd/irmsigner
run_step 'build root PDFSigner' go build -o "$build_directory/pdfsigner-root" ./cmd/pdfsigner
run_step 'build Linux IRMSigner' bash -c 'cd "$1" && go build -o "$2" ./cmd/irmsigner' _ "$linux_directory" "$build_directory/irmsigner-linux"

if ((failed_steps > 0)); then
	printf 'FAIL %s check(s) failed\n' "$failed_steps" >&2
	exit 1
fi