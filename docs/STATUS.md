# Status and handoff

Updated: 2026-11-11

This note records what is done, what was actually verified, and what remains.
`AGENTS.md` is the durable contributor guide; this file is the snapshot.

## Current state

The repository is a **source-only scaffold**. No build artifacts are checked in
(`bin/`, `pam/*.so`, `dist/` are absent from git and ignored). It is tracked in
git at `github.com/mur4s4m3/parental-control` (`main`).

`v0.0.8` is the current GitHub Release (private repository). It installs a
`pam-auth-update` profile with `--enable-pam`, so the login check survives
`common-account` regeneration, and warns when that file lost the hook.
`v0.0.7` added `pcd -check-account`, which prints the stored rules and the exact
PAM decision for one account, and quiets the `-check-pam` report (backups are
ignored). `v0.0.6` added `pcd -check-pam`, the startup PAM wiring warning,
autologin detection and autologin service wiring in the installer. `v0.0.5`
added the opt-in installer
PAM wiring and the grace-period desktop warning, `v0.0.4` added journal
logging, `v0.0.3` fixed installer ownership and unit reloading, `v0.0.2` fixed
logind session listing and `v0.0.1` was the first. All ship a self-installing
Linux amd64 archive. See **Releases** below.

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
- Journal logging for PAM decisions, session start/end, near-expiry warnings,
  terminate/lock actions and a 5-minute logged-in heartbeat (see the Logs
  section in `README.md`).
- `internal/notify` — grace-period `zenity` dialog or desktop notification to
  the affected user; platform stubs keep Windows builds working.
- `install.sh --enable-pam` — opt-in PAM wiring with a timestamped backup, for
  `common-account` and for any `*-autologin` service that exists; installs the
  fragment only by default.
- `internal/pamhook` + `pcd -check-pam` — resolves `@include` chains under
  `/etc/pam.d` and reports whether a login can actually be refused, and which
  autologin services bypass the account check. `pcd` logs the same result at
  startup and warns once per account when a session came from an autologin
  service.
- `scripts/install-release.sh` — installer for release tarballs (`install.sh` in the
  archive); creates the web user, installs files, preserves existing configs and
  edits `/etc/pam.d` only with `--enable-pam`.
- `make release VERSION=x.y.z` — builds `dist/parental-control_*_linux_amd64.tar.gz`
  with the installer, archive Makefile and `SHA256SUMS`.
- `packaging/`, `config/`, `docs/SECURITY.md`, `docs/STATUS.md`,
  `CHANGELOG.md`, `README.md`, `AGENTS.md`, `scripts/smoke.sh`.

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
| Release build | `make release VERSION=0.0.1` |
| Tarball installer | `install.sh --destdir /tmp/pc-stage --no-user`, plus archive `make install DESTDIR=...` |
| Release asset | downloaded `v0.0.1` archive; `sha256sum -c` OK |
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

## Releases

`v0.0.8` (2026-11-11) is the current release. It adds the `pam-auth-update`
profile installed by `--enable-pam` (the login check then survives
`common-account` regeneration) and the stale-`common-account` warning. Notes:
`docs/releases/v0.0.8.md`.

`v0.0.7` added `pcd -check-account`, a dry run of the PAM decision with the
stored rules, and stops listing installer backups as PAM services.

`v0.0.6` added `pcd -check-pam`, the startup PAM wiring warning, autologin
detection and autologin service wiring in the installer.

`v0.0.5` added the opt-in `install.sh --enable-pam` PAM wiring (timestamped
backup, idempotent) and the grace-period desktop warning.

`v0.0.4` added journal logging: PAM allow/deny decisions, session start/end,
near-expiry warnings, terminate/lock actions and a 5-minute logged-in
heartbeat. `v0.0.3` fixed the installer: `web.toml` is group-owned by
`parental-control-web` so `pcweb` can read it, the group is created and passed to
`useradd`, and `systemctl daemon-reload` runs automatically. `v0.0.2` fixed
logind session listing and `v0.0.1` (2026-11-08) was the first.

Each archive contains static `pcd`/`pcweb`, the PAM module, units, PAM fragment,
example configs, docs, `install.sh` and an archive `Makefile`, plus a
`SHA256SUMS` file. Release notes are kept in `docs/releases/` so they survive
the gitignored `dist/` directory.

To publish a new release:

```sh
make release VERSION=x.y.z
git tag -a vx.y.z -m "vx.y.z"
git push origin vx.y.z
gh release create vx.y.z dist/parental-control_x.y.z_linux_amd64.tar.gz \
  dist/SHA256SUMS --title vx.y.z --notes-file docs/releases/vx.y.z.md
```

Keep credentials out of the repository; use `gh auth login` or a short-lived
`GH_TOKEN`.

## Not verified yet

- **Real logind enforcement.** Session accounting and terminate/lock enforcement
  have only been exercised through the `logind.Manager` interface, not against a
  live desktop session. The `ListSessions` interface fix in v0.0.2 still needs
  confirmation on the Zorin OS VM.
- **The PAM module inside a real PAM stack.** It compiles cleanly but has never
  been loaded by `pam_unix`/`common-account` in a live login. The `pamhook`
  scanner proves the include chain, not that the module loaded.
- **The full systemd unit sandbox.** Units were installed to a `DESTDIR`, not
  started under systemd.
- **Zorin OS specifics.** PAM layout is assumed Ubuntu-like
  (`/etc/pam.d/common-account`, `/usr/lib/x86_64-linux-gnu/security`); this has
  not been confirmed on the VM.

## Next steps: Zorin OS VM (VMware)

1. Snapshot the VM before any PAM change.
2. Install from the `v0.0.8` tarball: `sudo ./install.sh --enable-pam` wires the
   PAM include for you (via the pam-auth-update profile where available, plus
   autologin services); `sudo ./install.sh` leaves it manual. Generate a real
   bcrypt hash.
3. Create a dedicated child account **without sudo**; keep the admin account
   unmanaged.
4. Keep a root TTY open (Ctrl+Alt+F3) or a second SSH session.
5. Run `sudo pcd -check-pam`; it must say `login checks: ACTIVE` and
   `autologin: none detected`. Then `sudo pcd -check-account <child>` must say
   `managed: yes` and `pam decision: DENY` during off hours. Then verify:
   - allowed login inside the schedule;
   - denial outside the schedule;
   - denial at a zero budget;
   - a `zenity` warning appears during `grace_seconds`;
   - `pcd` terminates/locks an active session after the budget expires;
   - `journalctl -u parental-control -f` shows the expected decisions.
6. Test recovery: remove the include line (or restore the backup), confirm login
   works again.
7. Check `timedatectl` — windows and daily usage keys use local time.

## Environment notes

- Go, make, gcc are **only in WSL**, not on the Windows PATH. Use
  `wsl.exe -e sh -lc "cd /mnt/f/dev/parentalControl && ..."`.
- WSL has Go 1.27.3; `go.mod` stays at `go 1.22`. Do not let `go mod tidy`
  raise it (see the dependency pinning note in `AGENTS.md`).
- `libpam0g-dev` (1.5.2-6+deb12u2) and `gh` (2.23.0) are installed in WSL so
  `make pam` and release publishing work there.
- Go caches were last cleaned on 2026-11-08: the build/test cache
  (`~/.cache/go-build`) was cleared and the `go1.22.12` toolchain directory was
  removed. The module cache (`~/go/pkg/mod`, ~1.1 GB) is intentionally kept so
  builds stay offline; remove it with `go clean -modcache` if space is needed.
  `GOTOOLCHAIN=go1.22.12 go test ./...` will re-download the toolchain.
- `gh` was used only with an inline `GH_TOKEN`; it is not logged in and has no
  stored config (`~/.config/gh` does not exist).

## Housekeeping

- History lives at `github.com/mur4s4m3/parental-control`; commit and push from
  WSL. `.gitignore` excludes `bin/`, `dist/`, `*.so` and local `*.db*` files.
- `dist/` holds the locally built `v0.0.1` archive, checksum and release notes;
  it is not tracked. The published release is the source of truth.
