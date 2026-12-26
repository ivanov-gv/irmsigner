#!/usr/bin/env bash
# Ubuntu packages: build-essential dbus fonts-liberation libgirepository1.0-dev libgtk-3-dev libudev-dev pkg-config softhsm2 x11-utils xvfb
# The first run compiles GTK and takes long.
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
build_directory=$(mktemp -d /tmp/irmsigner-check.XXXXXX)
trap 'rm -rf -- "$build_directory"' EXIT

step() {
	local name=$1
	shift
	local log_file="$build_directory/$name.log"
	printf 'RUN %s\n' "$name"
	if "$@" >"$log_file" 2>&1; then
		printf 'PASS %s\n' "$name"
	else
		local status=$?
		printf 'FAIL %s\n' "$name" >&2
		cat "$log_file" >&2
		return "$status"
	fi
}

check_formatting() {
	local format_diff
	format_diff=$(gofmt -d cmd internal 2>&1) && [[ -z $format_diff ]] && return
	printf '%s\n' "$format_diff"
	return 1
}

step 'Formatting' check_formatting
step 'Build IRMSigner' go build -o "$build_directory/irmsigner" ./cmd/irmsigner
step 'Build PDFSigner' go build -o "$build_directory/pdfsigner" ./cmd/pdfsigner
# The tests of internal/sign do not build.
mapfile -t packages < <(go list ./... | grep -v '/internal/sign$')
step 'Vet' go vet "${packages[@]}"
step 'Tests' dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GIO_USE_VFS=local go test -count=1 -race -timeout 3m -v "${packages[@]}"
printf 'Skipped tests:\n'
grep -B1 -- '--- SKIP' "$build_directory/Tests.log" || echo 'none'
