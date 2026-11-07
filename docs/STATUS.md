# Status and handoff

Updated: 2026-11-07

This note records what is done, what was actually verified, and what remains.
`AGENTS.md` is the durable contributor guide; this file is the snapshot.

## Current state

The repository is a **source-only, complete first-pass scaffold**. No build
artifacts are checked in (`bin/`, `pam/*.so` are absent and ignored), and the
project is **not a git repository** — there is no history, only the files on
disk.

Implemented:

- `cmd/pcd` — root daemon: PAM checks, logind session reconciliation, usage
  accounting, grace/enforcement, SQLite, admin socket handler.
- `cmd/pcweb` — unprivileged admin UI: login (bcrypt verified in `pcd`), CSRF,
  per-IP rate limit, account editing, schedule editing, session termination.
- `pam/pam_parentalcontrol.c` — account-phase PAM module with a root-only Unix
  socket, `SO_PEERCRED`-verified backend, `fail_open=0` default and
  `exempt_services=cron,crond,atd`.
- `internal/policy` — pure schedule/budget engine (overnight windows, Monday
  week start, nil = unlimited vs. zero = deny).
- `internal/store` — embedded schema and queries on `modernc.org/sqlite`.
- `internal/logind` — D-Bus on Linux, build-tagged stubs elsewhere.
- `packaging/`, `config/`, `docs/SECURITY.md`, `README.md`, `AGENTS.md`,
  `scripts/smoke.sh`.

## Verified locally (WSL, Debian 12)

All of the following were run and passed:

| Check | Command |
|---|---|
| Formatting | `gofmt -l .` (empty) |
| Vet | `go vet ./...` |
| Tests | `go test ./...` and `go test -race ./...` |
| Minimum Go | `GOTOOLCHAIN=go1.22.12 go test ./...` |
| Cross-build | `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./...` |
| Static Go binaries | `make build`; `ldd bin/pcd` → "not a dynamic executable" |
| PAM module | `make pam` with `libpam0g-dev` |
| Install layout | `make install DESTDIR=/tmp/pc-install` |
| End-to-end | `bash scripts/smoke.sh` |

Smoke test result:

```
pam smoke-kid -> ALLOW 1800 within allowed schedule
pam unknown-user -> ALLOW 0 unmanaged account
pam smoke-kid after 0 budget -> DENY time budget exhausted
smoke test OK
```

The smoke test uses temporary config/database/sockets, a throwaway bcrypt hash
and passwordless `sudo` to reach the PAM socket as uid 0. It never edits
`/etc/pam.d` and removes its temp directory.

## Not verified yet

- **Real logind enforcement.** WSL has no logind, so `logind.enabled = false`
  in every local run. Session accounting and terminate/lock enforcement have
  only been exercised through the `logind.Manager` interface, not against a
  live systemd.
- **The PAM module inside a real PAM stack.** It compiles cleanly but has never
  been loaded by `pam_unix`/`common-account` in a live login.
- **The full systemd unit sandbox.** Units were installed to a `DESTDIR`, not
  started under systemd.
- **Zorin OS specifics.** PAM layout is assumed Ubuntu-like
  (`/etc/pam.d/common-account`, `/usr/lib/x86_64-linux-gnu/security`); this has
  not been confirmed on the VM.

## Next steps: Zorin OS VM (VMware)

1. Snapshot the VM before any PAM change.
2. Create the web user and directories, generate a real bcrypt hash, install
   with `make install` (see `README.md`).
3. Create a dedicated child account **without sudo**; keep the admin account
   unmanaged.
4. Keep a root TTY open (Ctrl+Alt+F3) or a second SSH session.
5. Add `@include parental-control` to `/etc/pam.d/common-account`, then verify:
   - allowed login inside the schedule;
   - denial outside the schedule;
   - denial at a zero budget;
   - `pcd` terminates/locks an active session after the budget expires;
   - `journalctl -u parental-control -f` shows the expected decisions.
6. Test recovery: remove the include line, confirm login works again.
7. Check `timedatectl` — windows and daily usage keys use local time.

## Environment notes

- Go, make, gcc are **only in WSL**, not on the Windows PATH. Use
  `wsl.exe -e sh -lc "cd /mnt/f/dev/parentalControl && ..."`.
- WSL has Go 1.27.3; `go.mod` stays at `go 1.22`. Do not let `go mod tidy`
  raise it (see the dependency pinning note in `AGENTS.md`).
- `libpam0g-dev` is installed in WSL so `make pam` works there.
- Go caches were cleaned on 2026-11-07: the build/test cache
  (`~/.cache/go-build`) was cleared and the `go1.22.12` toolchain directory was
  removed. The module cache (`~/go/pkg/mod`, ~1.1 GB) is intentionally kept so
  builds stay offline; remove it with `go clean -modcache` if space is needed.
  `GOTOOLCHAIN=go1.22.12 go test ./...` will re-download the toolchain.

## Housekeeping

- No git repository exists. To start tracking history:
  `git init && git add -A && git commit -m "initial scaffold"`.
- Keep `.gitignore` as-is; it already excludes `bin/` and `pam/*.so`.
