# Changelog

## 0.0.10 — 2026-12-08

### Changed

- Default PAM wiring is now resilient to backend failures: [success=ok perm_denied=bad default=ignore] so a real policy DENY still blocks login, but a missing/broken daemon (socket missing, timeout, bad response) does not lock out logins. --enable-pam --on-error=deny keeps strict 
equired (fail-closed) mode.
- The PAM module allows 
oot before consulting the socket as a recovery path (root authentication still required).
- pcd supports systemd socket activation for the PAM socket (LISTEN_PID/LISTEN_FDS); falls back to creating the socket itself when not socket-activated.
- Added parental-control-pam.socket; the service runs as Type=notify with WatchdogSec and pings the watchdog so a hung daemon is restarted.
- install.sh --enable-pam selects --on-error=allow|deny, rewrites the pam-auth-update profile/fragment accordingly, and enables/starts the PAM socket for verification. It still refuses to wire PAM until pcd -check-daemon succeeds.

## 0.0.9 — 2026-11-28

### Added

- `pcd -check-daemon`: asks the *running* daemon for a PAM decision over the
  PAM socket. It is the fastest way to tell "the daemon is down" (which refuses
  every login) from "the daemon is fine but the hook is missing" (which refuses
  none).
- `ipc.PAMClient`, a small Go client for the PAM socket, used by the new flag and
  by the installer.
- Automatic-login detection (`internal/autologin`, `pcd -check-autologin`).
  `pcd -check-pam` and `pcd -check-account USER` now name the account a display
  manager logs in at boot, and the daemon warns at startup when that account is
  managed. That combination is the one that looks like a boot failure: outside
  its hours the PAM check refuses the automatic login and no desktop starts.
  The installer warns too and suggests disabling automatic login.
- `install.sh --enable-pam --no-autologin-pam`: leaves `*-autologin` services
  out of the PAM check. That is the supported configuration when automatic
  login is required for a managed account: the login always succeeds (so it
  cannot stop the boot) and `pcd` terminates the session outside the allowed
  hours. The installer points out an existing include that would still gate it.
- `pcd -version`, matching `pcweb -version`.

### Fixed

- **A fail-closed hook could break the whole boot.** With `account required` in
  `common-account`, a daemon that is not answering fails the account phase of
  every login that reaches the stack: the display manager's, `su`, `sudo`, and
  sssd/LDAP users logging in through `pam_sss`. No desktop then starts. `pcd`
  now creates the PAM socket before anything that can fail, so a missing web
  user, a broken admin socket or an unreachable system bus cannot take the login
  gate down.
- `systemd-logind` is connected lazily on the first sweep and retried
  (`internal/logind`), instead of `pcd` exiting when the system bus is not ready
  at boot. A failed sweep is logged once per distinct error, not once per tick.
- A broken admin socket/web user no longer stops the daemon; only `pcweb` is
  affected and a warning says so.
- `parental-control.service`: `Restart=always` with `RestartSec=1s` and
  `StartLimitIntervalSec=0` (systemd may not give up while the PAM hook is
  active), and `Before=systemd-user-sessions.service display-manager.service`
  so the socket exists before the first login can race it.
- The PAM module retries a missing/refused socket within its timeout budget
  (50 ms steps, default 1500 ms), which covers a daemon that is still starting.
  A missing socket is logged as such, with the recovery command.
- `install.sh --enable-pam` now starts (and enables) `parental-control` and
  waits for `pcd -check-daemon` before touching PAM. If the daemon does not
  answer — typically because `password_hash` is still the placeholder — it
  leaves PAM untouched and prints how to fix it. A hook without a backend is a
  full lockout, so this is refused rather than warned about. Re-running the
  installer prints a warning when the hook is active but the daemon is down.
- `pam-auth-update --enable` is verified against `common-account`; if it did not
  actually add the module, the include fallback runs instead of silently
  reporting success.
- The installer reports `parental-control.service` being ordered after
  `network-online.target`. Because the unit starts before the display manager,
  that makes the login screen wait for Wi-Fi, which nothing here needs.
- `make build` now rebuilds when `VERSION` changes. Before, a binary built with
  the default `VERSION=dev` was reused for a release archive and the shipped
  daemon reported `dev`.

## 0.0.8 — 2026-11-11

### Added

- A `pam-auth-update` profile (`/usr/share/pam-configs/parental-control`),
  installed and enabled by `install.sh --enable-pam`. On Debian, Ubuntu and
  Zorin, `pam-auth-update` owns `/etc/pam.d/common-account` and regenerates it,
  silently dropping a manually appended `@include parental-control`; a package
  upgrade can therefore re-open the login gate. The profile survives that. The
  installer falls back to appending the include when `pam-auth-update` is not
  available, and prints which mechanism it used.
- `pamhook.Report.CommonAccountStale`: `pcd -check-pam` and the startup log now
  warn when `/etc/pam.d/common-account` exists without the hook, which is the
  state where almost every login silently skips the check.
- Shipped in the release archive as `share/pam-configs/parental-control`.

### Fixed

- Recovery instructions in the installer output cover both mechanisms.
- Reading the session's PAM `Service` from logind used `Session.Get`, which is
  not a D-Bus method; it must go through `org.freedesktop.DBus.Properties.Get`.
  The autologin warning and the `service=` field were therefore always empty.

## 0.0.7 — 2026-11-11

### Added

- `pcd -check-account USERNAME` prints the stored rules for that account (managed
  or not, budgets, configured windows, usage today and this week) and the exact
  `ALLOW`/`DENY` decision PAM would get right now, together with the PAM wiring
  summary. It answers "the hook is active but the login still works".
- `internal/service.ExplainAccount` backs the new flag and is unit-tested for the
  unmanaged, denied and unrestricted cases.

### Fixed

- The PAM scan no longer lists installer backups and package-manager leftovers
  (`*.parental-control.bak.<timestamp>`, `*.dpkg-old`, `*.orig`, `*~`, ...) as
  services, which made the `-check-pam` report noisy and confusing.

## 0.0.6 — 2026-11-11

### Added

- `pcd -check-pam` prints whether a login can actually be refused: which PAM
  services reach `pam_parentalcontrol.so` through `@include`, and which
  `*-autologin` services exist without it. Exits without touching anything.
- `pcd` logs the same report at startup: `pam login check active` or a warning
  that no PAM service is wired, instead of leaving "the session closes a few
  seconds after login" as the only symptom.
- `pcd` warns once per account when a managed account's session comes from an
  autologin service (`gdm-autologin`, `lightdm-autologin`, ...); those logins
  never pass the account stack, so the session check is all that applies.
- `install.sh --enable-pam` now also wires the autologin PAM services it finds,
  with the same timestamped backups and idempotence.
- `internal/pamhook` (Linux, portable stubs): resolves `@include` chains,
  handles include cycles, and ignores commented-out lines.

### Changed

- logind sessions now record the PAM service that created them (read from the
  `Service` property), used for the autologin warning and the audit trail.

## 0.0.5 — 2026-11-11

### Added

- `install.sh --enable-pam` (opt-in) wires `@include parental-control` into
  `/etc/pam.d/common-account`, after saving a timestamped backup. Logins outside
  the allowed hours, outside the budget, or on a disabled account are denied at
  the PAM account phase instead of being allowed and terminated afterwards. The
  default install still only drops the fragment and never edits PAM.
- When `grace_seconds > 0`, `pcd` shows a `zenity` warning (or a critical desktop
  notification when zenity is unavailable) explaining that the session will be
  closed/locked, why, and how much time is left.

## 0.0.4 — 2026-11-11

### Added

- Journal logging for the whole session lifecycle: PAM allow/deny decisions,
  `session started` / `session ended`, per-session `terminate`/`lock` actions and
  failures, and admin-initiated terminations.
- A warning when a managed account has less than 5 minutes of budget left. It is
  logged once per crossing, so raising the budget or starting a new day resets it.
- A 5-minute heartbeat (`session heartbeat` and one `active user` line per
  managed account) with the number of logged-in sessions and the used/remaining
  time.
- Tests with a fake `logind.Manager` that assert these log events.

## 0.0.3 — 2026-11-11

### Fixed

- The installer gives `/etc/parental-control/web.toml` to the
  `parental-control-web` group (`0640 root:parental-control-web`) and repairs the
  ownership on upgrades. With `0640 root:root`, the unprivileged `pcweb` service
  could not read its config and failed to start.
- The installer creates the `parental-control-web` group if it is missing and
  passes it to `useradd`, so the systemd unit's `Group=` exists.
- The installer runs `systemctl daemon-reload` after installing the units, so a
  freshly installed or upgraded unit takes effect without a manual step.

## 0.0.2 — 2026-11-11

### Fixed

- logind session listing sends the `org.freedesktop.login1.Manager` interface
  with the `ListSessions` D-Bus call. Without it, the system bus rejected the
  call: the admin UI showed
  `logind: ListSessions: unknown object '/org/freedesktop/login1'`, the daemon
  logged `logind sweep failed` every tick, and no usage was recorded or enforced.
- `pcd -hash-password` no longer appears to hang when run from a terminal. It now
  prompts twice with echo disabled and prints the bcrypt hash, instead of waiting
  for stdin to be closed. Piped input (`printf '%s\n' 'pw' | pcd -hash-password`)
  is unchanged and remains the scripted form. Passwords longer than bcrypt's
  72-byte limit and oversized stdin are rejected with a clear error.
- The installer's next-steps text now shows the same piped `-hash-password`
  invocation as the example config, instead of a bare command.

## 0.0.1 — 2026-11-08

First release.

- `pcd` root daemon: PAM account checks, systemd-logind session reconciliation,
  per-account daily/weekly usage, grace period and terminate/lock enforcement,
  SQLite storage and the admin socket.
- `pam_parentalcontrol.so`: account-phase PAM module over a root-only Unix
  socket with `SO_PEERCRED`, fail-closed defaults and `cron,crond,atd` exempt.
- `pcweb`: unprivileged admin UI with bcrypt login, CSRF protection, per-IP rate
  limiting, account budgets, weekly schedules, recent usage and session
  termination.
- Pure schedule/budget engine (local time, overnight windows, Monday week
  start, nil = unlimited vs. zero = deny).
- Linux amd64 release archive with static binaries, PAM module, systemd units,
  PAM fragment, example configs, docs, `install.sh` and a root `Makefile`.
- `make release VERSION=x.y.z` builds the archive and `SHA256SUMS`.

Verified with `gofmt`, `go vet`, `go test ./...`, `go test -race ./...`, Go
1.22.12 and 1.27.3, a Windows cross-build, PAM module compilation, a staged
install, and the end-to-end smoke test. Real logind enforcement and a live PAM
stack still need testing on the Zorin OS VM.
