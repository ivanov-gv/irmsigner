# IRMSigner for Linux

This Linux version adds token login for each signature and keeps the certificate list in sync with the token. It is a separate Go module: the author's files are never edited.

Some tokens require the PIN again for each signature. When signing fails with `CKR_USER_NOT_LOGGED_IN`, this version tries a direct PKCS#11 signature after the author's signer.

The certificate list updates automatically after plugging in or unplugging a token. A slow token may take up to two minutes to appear.

## Requirements

Install the prerequisites described in the [main project README](../README.md), including Go and a PKCS#11 driver for your token.

## Build and run

From the repository root, build and launch the Linux version:

```sh
cd linux && go build ./cmd/irmsigner && cd .. && ./linux/irmsigner
```

Run from the repository root so `config.yml` and the `img/` directory are found, just as they are by the original application.

## Checks

- Run `bash linux/check.sh` from any directory to check Linux formatting, vet and test both modules, and build both programs. Root vet and tests omit the author's `internal/sign` package because its tests do not build against the current upstream `pdfsign` API.
- The script runs checks sequentially, shows command output on failure, stops at the first failure, and prints every skipped test with its reason at the end (or reports that none were skipped).
- On Ubuntu, install `build-essential dbus-daemon fonts-liberation git libgirepository1.0-dev libgtk-3-dev libudev-dev pkg-config x11-utils xvfb` and Go 1.25.1 or newer; `softhsm2` enables the token end-to-end test.
- Manual GUI checks remain: dropping a file, preserving `+` in its filename, and verifying “Sign file” after signing and after refreshing the certificate list.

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