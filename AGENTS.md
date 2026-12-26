# IRMSigner: rules for agents

A fork of [mannulus-immortalis/irmsigner](https://github.com/mannulus-immortalis/irmsigner), "the author" below. A GTK app in Go that signs PDF
files with a USB token, by hand or for the Montenegrin IRMS portal (it listens on port 8984). The owner of this fork, @ivanov-gv, reviews every
change by hand and offers the good ones to the author personally.

## Where things are

| Path | What it is |
|---|---|
| `cmd/irmsigner` | The app with the window |
| `cmd/pdfsigner` | The same signing from the command line |
| `internal/api` | Requests from the portal, signing a dropped file, USB events |
| `internal/cryptoservice` | The token (PKCS#11), certificates, stamp |
| `internal/gui` | The window |
| `internal/sign` | Copy of a PDF signing library. Its tests do not build; leave it alone |

## Branches and pull requests

- Work on one issue at a time: new branch from `dev`, one PR into `dev`:
  `gh pr create --repo ivanov-gv/irmsigner --base dev`. Name the issue in the PR.
- Never open a PR, issue or comment in the author's repository, and always pass `--repo`: in a fork `gh` may pick the author's by itself.
- Never push to `master` or `dev`. `master` is what the owner offers to the author, so everything there appears in that PR.
- Never merge. The owner merges after the review.
- `AGENTS.md`, `CLAUDE.md` and `.claude/` exist only in `dev`. They must never reach `master` or the author.

## Changes

- Smallest diff that solves the issue, in the author's plain style. The author reads it by hand.
- No style edits, renames or moved code: every new version of the author must merge without conflicts.
- A new feature goes into new files or packages; touch the author's files only to call it.
- A bug fix comes with steps to reproduce it on the code before the fix. Do not change `go.mod` for a bug fix.
- A test must fail without the change. Write "not checked" for what you could not check.
- PR text: short, in simple English. What was wrong, how to see it, what changed, what was and was not checked, and what the owner should try
  with the real token.

## Facts that cost us time

- **Driver.** Use OpenSC (`opensc-pkcs11`, 0.26.1 or newer). SafeNet's `libeToken.so` fails with `CKR_USER_NOT_LOGGED_IN`. That is the wrong driver, not
  a bug: do not add a second login.
- **PKCS#11 is initialized once per process.** `ListHardwareCertificates` and `SignPDF` hold the same mutex. New code that uses the driver must take it too,
  and must not call one of them from the other.
- **GTK is used only from its own thread:** wrap calls from other goroutines in `glib.IdleAdd`.

## Never

- Never select a certificate for the user. They have tokens of several companies.
- Never try a PIN again after the token refused it, and never guess one: a few wrong tries lock the token.
- Never write a PIN to a log, an error, a file or a command line.
- Never require `sudo`, udev rules or a policy file to use the installed app.
- This repository is public: no real names, certificate numbers, signed documents or PINs, also not in tests and screenshots.

## Build and check

```bash
go build ./cmd/...        # the first build compiles GTK and takes about 10 minutes; do not stop it
gofmt -l cmd internal     # must print nothing
go vet $(go list ./... | grep -v /internal/sign)
go test $(go list ./... | grep -v /internal/sign)
```

Window tests need a screen: `dbus-run-session -- xvfb-run -a env GDK_BACKEND=x11 go test ./internal/gui`.
There is no USB token in the cloud. SoftHSM (`softhsm2`, installed by `.claude/cloud-setup.sh`) is a software one for tests.
`*.sh` and `*.json` are in `.gitignore`: add such files with `git add -f`.
