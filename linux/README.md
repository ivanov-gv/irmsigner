# IRMSigner for Linux

This folder adds a Linux token-login fallback to IRMSigner. It is a separate Go module: the author's files are never edited.

Some tokens require the PIN again for each signature. When signing fails with `CKR_USER_NOT_LOGGED_IN`, this version tries a direct PKCS#11 signature after the author's signer.

On startup and after every USB event, Linux polls token certificates every two seconds for up to two minutes. USB events extend the polling window without delaying the next poll, covering delayed token availability and stale unplug reports. The UI refreshes only when certificate identity changes, preserving the current selection between polls.

## Requirements

Install the prerequisites described in the [main project README](../README.md), including Go and a PKCS#11 driver for your token.

## Build and run

From the repository root, build and launch the Linux version:

```sh
cd linux && go build ./cmd/irmsigner && cd .. && ./linux/irmsigner
```

Run from the repository root so `config.yml` and the `img/` directory are found, just as they are by the original application.

## Checks

- Run `bash linux/check.sh` from any directory to check Linux formatting, vet and test both modules, and build both programs.
- The script prints one status line per step, shows command output only on failure, and exits non-zero if any check fails.
- On Ubuntu, install `at-spi2-core build-essential dbus-daemon libatk-bridge2.0-0t64 libgtk-3-dev libudev-dev pkg-config python3-pyatspi util-linux x11-utils xdotool xvfb`; CI also installs `softhsm2` for token tests.

## Update after upstream changes

Add the author's repository once, then merge and check the Linux module:

```sh
git remote add upstream https://github.com/mannulus-immortalis/irmsigner.git
git fetch upstream
git merge upstream/master
cd linux && go mod tidy && go test ./... && go build ./cmd/irmsigner
```

A clean merge does not mean the copied startup and signing flow still matches upstream. Compare `SignPDF` in `internal/cryptoservice/cryptoservice.go` and `cmd/irmsigner/irmsigner.go` with the corresponding copies under `linux/`.

## Limit

A token that uses a separate PIN for the signature operation is not supported.