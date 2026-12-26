#!/usr/bin/env bash
# Ubuntu packages: build-essential dbus-daemon fonts-liberation git libgirepository1.0-dev libgtk-3-dev libudev-dev pkg-config util-linux x11-utils xvfb
# Go 1.25.1 or newer is required; see go.mod.
# Optional: softhsm2 enables the token end-to-end test.
set -euo pipefail

repository_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build_directory=$(mktemp -d /tmp/irmsigner-check.XXXXXX)
trap 'rm -rf -- "$build_directory"' EXIT
cd "$repository_directory"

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

check_linux_formatting() {
	local -a go_files=()
	local format_diff
	mapfile -d '' -t go_files < <(git ls-files -z --cached --others --exclude-standard -- 'linux/*.go' 'linux/**/*.go')
	if ! format_diff=$(gofmt -d "${go_files[@]}" 2>&1); then
		printf '%s\n' "$format_diff"
		return 1
	fi
	if [[ -n $format_diff ]]; then
		printf '%s\n' "$format_diff"
		return 1
	fi
}

step 'Linux formatting' check_linux_formatting
step 'Build root IRMSigner' go build -o "$build_directory/irmsigner-root" ./cmd/irmsigner
step 'Build root PDFSigner' go build -o "$build_directory/pdfsigner-root" ./cmd/pdfsigner
step 'Build Linux IRMSigner' go -C linux build -o "$build_directory/irmsigner-linux" ./cmd/irmsigner
# internal/sign does not build against the upstream pdfsign API.
step 'Root vet' bash -c 'go vet $(go list ./... | sed "/\/internal\/sign$/d")'
step 'Linux vet' go -C linux vet ./...
step 'Root tests' dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GIO_USE_VFS=local go test -count=1 -race -timeout 3m ./internal/api ./internal/config ./internal/cryptoservice ./internal/gui ./cmd/...
step 'Linux tests' dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GIO_USE_VFS=local go -C linux test -count=1 -race -timeout 3m -v ./...
printf 'SoftHSM test result:\n'
grep -E 'SoftHSM2 shared library|--- SKIP: TestSoftHSMEndToEnd' "$build_directory/Linux tests.log" || true