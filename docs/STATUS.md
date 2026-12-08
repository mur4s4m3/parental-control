# Status and handoff

Updated: 2026-12-08

This note records what is done, what was actually verified, and what remains.
`AGENTS.md` is the durable contributor guide; this file is the snapshot.

## Current state

The repository is a **source-only scaffold**. No build artifacts are checked in
(`bin/`, `pam/*.so`, `dist/` are absent from git and ignored). It is tracked in
git at `github.com/mur4s4m3/parental-control` (`main`).

`v0.0.10` is the current intended release (notes prepared). It makes PAM
backend failures non-fatal by default: the shipped action maps only a real
policy `DENY` to failure (`[success=ok perm_denied=bad default=ignore]`) while
backend errors are ignored, so a broken/missing `pcd` cannot lock out logins.
Strict fail-closed mode remains opt-in (`--enable-pam --on-error=deny`). It
also adds a root short-circuit in the PAM module, systemd PAM socket
activation (`parental-control-pam.socket` + `LISTEN_FDS` inheritance), and a
systemd watchdog (`Type=notify`, `WatchdogSec`, periodic `WATCHDOG=1`).

`v0.0.9` hardened the boot path so a fail-closed hook could not lock the
machine out by accident: the PAM socket is created first, logind is connected
lazily with retries, a broken admin socket/web user is non-fatal, the unit
restarts forever and is ordered before `systemd-user-sessions`/the display
manager, and the installer refuses to wire PAM unless `pcd -check-daemon`
answers.

`v0.0.8` installs the `pam-auth-update` profile with `--enable-pam`, so the
login check survives `common-account` regeneration, and warns when that file
lost the hook. `v0.0.7` added `pcd -check-account`, which prints the stored
rules and the exact PAM decision for one account, and quiets the `-check-pam`
report (backups are ignored). `v0.0.6` added `pcd -check-pam`, the startup PAM
wiring warning, autologin detection and autologin service wiring in the
installer. `v0.0.5` added the opt-in installer PAM wiring and the grace-period
desktop warning, `v0.0.4` added journal logging, `v0.0.3` fixed installer
ownership and unit reloading, `v0.0.2` fixed logind session listing and
`v0.0.1` was the first. All ship a self-installing Linux amd64 archive. See
**Releases** below.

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

`v0.0.10` (2026-12-08) is the current intended release (notes prepared). It
makes PAM backend failures non-fatal by default (policy DENY still enforced;
backend errors ignored) with an opt-in strict `--on-error=deny` mode, adds a
root PAM recovery short-circuit, systemd socket activation for the PAM socket,
and a watchdog for hung daemons. Notes: `docs/releases/v0.0.10.md`.

`v0.0.9` (2026-11-28) hardened the boot path: PAM socket first, lazy logind
with retries, non-fatal admin socket/web user, restart-without-limit, ordered
before user sessions/display manager, and the installer refused to wire PAM
unless the daemon answered. Notes: `docs/releases/v0.0.9.md`.

`v0.0.8` added the `pam-auth-update` profile installed by `--enable-pam` (the
login check then survives `common-account` regeneration) and the
stale-`common-account` warning.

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

## Verified on the Zorin OS VM

- logind session listing and accounting, and `terminate` enforcement: an
  off-hours session was closed at the first tick with `grace_seconds = 0`
  (`session started` → `session over limit` → `session action applied` →
  `session ended`).
- `pcd -check-pam` and `pcd -check-account` against a live `/etc/pam.d`.
- **Login denial through the PAM module.** Once the hook was in the effective
  account stack (via the `pam-auth-update` profile), an off-hours login was
  refused before a session started. Getting there also proved that
  `pam-auth-update` regenerating `common-account` silently drops a manually
  appended `@include parental-control` — hence the profile in v0.0.8.

## Boot hazard: autologin plus a network ordering

After the denial worked, a boot with the hook enabled appeared to depend on
`network-online`, a `sssd.service` start job was reported failed, and disabling
the hook from recovery restored the boot. It reproduces with automatic login
enabled, and adding `network-online.target` to the unit did not help: the boot
stops just before GDM would show the login screen. No journal from a failed
boot has been captured.

SSSD itself was a bystander, not a cause: it runs no PAM check to start, and a
fail-closed module cannot make it exit. A failed `sssd.service` job is what a
start delayed behind the display manager looks like when its timeout expires,
and its users' logins are simply part of the same shared `common-account` stack.

Two mechanisms fit, and v0.0.9 addresses both:

1. **Automatic login for the managed account.** GDM runs the account stack
   before the desktop appears; outside the account's hours the PAM check refuses
   that login, and GDM has nobody to ask for a password. `pcd -check-pam` now
   names the configured account (`configured autologin: ...`), and the daemon
   and installer warn when it is managed.
2. **`network-online.target` on `parental-control.service`.** The unit starts
   before the display manager, so `network-online → pcd → display-manager` makes
   the login screen wait for Wi-Fi. Nothing here uses the network. The installer
   now reports this ordering; the README explains how to remove the drop-in.

A third possibility is covered by the daemon hardening: a fail-closed hook with
no backend refuses every account check. `pcd -check-daemon` distinguishes it.

If it recurs, capture from the failing boot (Ctrl+Alt+F3 on the stuck screen):
`systemctl list-jobs`, `systemctl show -p After --value parental-control`, and
afterwards `journalctl -b -1 -o short-monotonic --no-pager | tail -200`,
`journalctl -b -1 -u parental-control -u gdm -u sssd`,
`systemctl list-units --failed`.

## Not verified yet

- `on_expiry = "lock"` against a live session.
- The grace-period `zenity` dialog / session-bus notification on a real desktop.
- The full systemd unit sandbox (units have been installed to a `DESTDIR`, not
  started under systemd) and a zero-budget login denial.
- The recovery procedure on the VM (only unit-tested).
- v0.0.9 on a **cold boot with the network down**: the daemon must answer
  before the display manager, and `-check-daemon` must succeed immediately
  after boot.

## Remaining VM checks

1. Snapshot the VM before changing PAM.
2. Reboot with Wi-Fi disconnected and confirm the machine boots normally with
   the hook enabled; then run `sudo pcd -check-daemon`.
3. With automatic login **disabled** for the managed account, confirm the
   greeter appears at boot and an off-hours password login is refused.
4. Set a zero daily budget for the child, confirm the login is refused, restore.
5. Set `on_expiry = "lock"` and `grace_seconds = 30`: confirm the dialog appears
   and the session locks instead of closing.
6. Test recovery: `sudo pam-auth-update --disable parental-control`, confirm the
   login works again, then re-enable.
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
