#!/usr/bin/env bash
# Installs what the build and the tests need. Runs at the start of a cloud session, does nothing on a personal computer.
set -euo pipefail
[[ ${CLAUDE_CODE_REMOTE:-} == true ]] || exit 0
packages=(build-essential dbus fonts-liberation libgirepository1.0-dev libgtk-3-dev libudev-dev pkg-config softhsm2 x11-utils xvfb)
dpkg -s "${packages[@]}" >/dev/null 2>&1 && exit 0
export DEBIAN_FRONTEND=noninteractive
{ apt-get update && apt-get install -y --no-install-recommends "${packages[@]}"; } >/tmp/cloud-setup.log 2>&1 ||
	echo "Installing the build packages failed, see /tmp/cloud-setup.log"
