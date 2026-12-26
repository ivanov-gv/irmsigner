#!/usr/bin/env bash
set -euo pipefail

linux_directory=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository_directory=$(cd -- "$linux_directory/.." && pwd)
build_directory=$(mktemp -d /tmp/irmsigner-check.XXXXXX)
trap 'rm -rf -- "$build_directory"' EXIT
tools=(go gofmt dbus-run-session xvfb-run pkg-config gcc git xwininfo)
for tool in "${tools[@]}"; do command -v "$tool" >/dev/null || { printf 'Missing tool: %s\n' "$tool" >&2; exit 127; }; done
pkg-config --exists gtk+-3.0 libudev || { printf 'Missing GTK or libudev development files\n' >&2; exit 127; }
go_files=()
while IFS= read -r -d '' file; do [[ $file != *.go ]] || go_files+=("$repository_directory/$file"); done < <(git -C "$repository_directory" ls-files -z --cached --others --exclude-standard -- linux/)
check_gofmt() { local format_diff; format_diff=$(gofmt -d "${go_files[@]}"); [[ -z $format_diff ]] || { printf '%s\n' "$format_diff"; return 1; }; }
# internal/sign tests do not build against the upstream pdfsign API.
check_root_vet() { local package; local -a packages=(); while IFS= read -r package; do [[ $package == */internal/sign ]] || packages+=("$package"); done < <(go list ./...); go vet "${packages[@]}"; }
check_names=() check_pids=()
run_check() { local name=$1; shift; "$@" >"$build_directory/$name.log" 2>&1 & check_names+=("$name"); check_pids+=("$!"); }
cd "$repository_directory"
run_check gofmt-linux check_gofmt
run_check go-vet-root check_root_vet
run_check go-vet-linux bash -c 'cd "$1" && go vet ./...' _ "$linux_directory"
run_check go-test-root dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GIO_USE_VFS=local go test -count=1 -race ./internal/api ./internal/config ./internal/cryptoservice ./internal/gui ./cmd/...
run_check go-test-linux bash -c 'cd "$1" && dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 GIO_USE_VFS=local go test -count=1 -race -v ./...' _ "$linux_directory"
run_check build-root-irmsigner go build -o "$build_directory/irmsigner-root" ./cmd/irmsigner
run_check build-root-pdfsigner go build -o "$build_directory/pdfsigner-root" ./cmd/pdfsigner
run_check build-linux-irmsigner bash -c 'cd "$1" && go build -o "$2" ./cmd/irmsigner' _ "$linux_directory" "$build_directory/irmsigner-linux"
failed_checks=0
for index in "${!check_names[@]}"; do
	name=${check_names[index]}
	if wait "${check_pids[index]}"; then printf 'PASS %s\n' "${name//-/ }"; [[ $name != go-test-linux ]] || awk '/SoftHSM2 shared library|^--- SKIP: TestSoftHSMEndToEnd/ { print }' "$build_directory/$name.log"
	else printf 'FAIL %s\n' "${name//-/ }" >&2; awk '{ print }' "$build_directory/$name.log" >&2; failed_checks=$((failed_checks + 1)); fi
done
if ((failed_checks > 0)); then printf 'FAIL %s check(s) failed\n' "$failed_checks" >&2; exit 1; fi