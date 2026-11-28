# AGENTS.md

## What this is

Time-based login control for Linux, split into three deployables:

- `pcd` (root daemon): PAM checks, logind session accounting/enforcement, SQLite.
- `pam_parentalcontrol.so` (C): account-phase PAM check over a root-only Unix socket.
- `pcweb` (unprivileged): admin web UI; all mutations go through `pcd` over a second Unix socket.

Target is systemd/logind Linux. The test VM is **Zorin OS** (Ubuntu-based). Windows/macOS are not targets yet.
Module path: `github.com/mur4s4m3/parental-control`.

## Environment and exact commands

The checkout lives at `F:\dev\parentalControl` on Windows, but **Go, make and gcc are only in WSL** — they are not on the Windows PATH. Run:

```sh
wsl.exe -e sh -lc "cd /mnt/f/dev/parentalControl && go test ./..."
```

The WSL toolchain is Go 1.27.3. `go.mod` is pinned to `go 1.22` for Zorin/Ubuntu compatibility.
Verify the real minimum with `GOTOOLCHAIN=go1.22.12 go test ./...`.

- Standard loop: `gofmt -l .` (must be empty) → `go vet ./...` → `go test ./...` → `go build ./...`.
- Single test: `go test ./internal/policy -run TestBudgets -v`.
- Build binaries: `make build` → `bin/pcd`, `bin/pcweb`.
- Build PAM module: `make pam`; needs `libpam0g-dev` (Debian/Ubuntu/Zorin) or `pam-devel`.
  `make -C pam print-dir` shows the install dir; on Zorin/Ubuntu it is `/usr/lib/x86_64-linux-gnu/security`.
- Release archive: `make release VERSION=x.y.z` → `dist/parental-control_x.y.z_linux_amd64.tar.gz`
  plus `SHA256SUMS`. It includes `install.sh` (`scripts/install-release.sh`) and a small
  Makefile. Test it without touching the system:
  `dist/parental-control_x.y.z_linux_amd64/install.sh --destdir /tmp/pc-stage --no-user`.
- End-to-end smoke test: `bash scripts/smoke.sh`. Uses temporary config/database and passwordless `sudo`
  to connect to the PAM socket as uid 0. It does **not** touch `/etc/pam.d`.
- Live diagnostics (root): `pcd -check-daemon` (is the daemon answering?), `pcd -check-pam`
  (is the hook in any login path?), `pcd -check-account USER` (rules + decision).
- Boot-failure forensics from a working boot: `journalctl -b -1 -o short-monotonic --no-pager`,
  `journalctl -b -1 -u parental-control -u sssd -u systemd-user-sessions`, and
  `systemctl list-units --failed`.
- Cross-compile check: `GOOS=windows CGO_ENABLED=0 go build ./...` (platform stubs exist; runtime is Linux-only).
- There is a git repository at `origin` = `github.com:mur4s4m3/parental-control`
  (`main` branch). Run git through WSL; the Windows checkout is the same working tree.

### Dependency pinning gotcha

`go mod tidy` under a newer Go can silently raise the `go` directive. The transitive
`github.com/ncruces/go-strftime v1.1.0` requires Go 1.24, so it is pinned to `v0.1.9`.
Do not bump it or `modernc.org/sqlite` casually; after any dependency change re-run
`GOTOOLCHAIN=go1.22.12 go test ./...` and check `go.mod` still says `go 1.22`.

## Architecture constraints (do not undo)

- Keep PAM as a tiny C module over a Unix socket. Do **not** rewrite it as a Go
  `-buildmode=c-shared` plugin or expose PAM checks over TCP.
- `pcd` runs as root; `pcweb` must not. The web process has no database access, no
  capabilities, and no policy logic.
- Socket rules: PAM socket `0600 root:root`, daemon rejects any peer with uid != 0 via
  `SO_PEERCRED`; admin socket `0600` owned by `daemon.web_user`, accepts uid 0 or that user.
  `web_user` must exist before `pcd` starts (`os/user` lookup + socket chown).
- Go binaries are CGO-free: `make build` sets `CGO_ENABLED=0`. SQLite is `modernc.org/sqlite`; do not switch to `mattn/go-sqlite3`
  or add cgo to Go packages.
- `internal/policy` is pure and unit-tested. Keep it free of I/O. A nil budget means
  unlimited; a non-nil zero budget means deny — do not collapse that distinction.
- Usage is aggregated per OS account, keyed by **local** date. The week starts Monday.
  Windows with start > end cross midnight and belong to the opening weekday.
- `logind` is polled every `tick_seconds`; there is no D-Bus signal subscription yet.
  Keep D-Bus imports in `*_linux.go` and stubs in `*_other.go`, or Windows builds break.
- **Startup must never depend on logind, D-Bus or the web user.** `internal/logind`
  connects lazily on the first sweep and retries; `pcd` creates the PAM socket before
  the admin socket, and a broken admin socket only disables `pcweb`. With `account
  required` in `common-account`, a daemon that is absent refuses every login — the
  whole boot included. Do not make any of these fatal again.
- The systemd unit is ordered `Before=systemd-user-sessions.service
  display-manager.service` and uses `Restart=always`, `RestartSec=1s`,
  `StartLimitIntervalSec=0`. Keep all four; together they guarantee the socket exists
  before a login can race it and that systemd never leaves the hook without a backend.
- **Never order this unit after `network-online.target`.** It uses no network, and because
  it starts before the display manager, that ordering makes the login screen wait for
  Wi-Fi (`network-online → pcd → display-manager`). That misconfiguration caused a real
  boot stall; the installer warns when it sees it.
- **Automatic login for a managed account is contradictory.** The display manager runs the
  account stack at boot with no human to retry, so outside the account's hours PAM refuses
  the login and no desktop starts. `internal/autologin` detects it for `pcd -check-pam`,
  `pcd -check-account USER`, the daemon startup log and the installer. Do not suppress
  those warnings.
- Only accounts in the `accounts` table are managed; unknown accounts are allowed.
  `root` is rejected by the service. Preserve both safety rules.

## Enforcement semantics

- PAM gates login only. `pcd` reconciles logind sessions and after `grace_seconds`
  terminates (`on_expiry = "terminate"`) or locks (`"lock"`) all sessions of the account.
- A login is only refused when the PAM account hook is in that login's path. Adding the
  include to `common-account` does **not** cover `gdm-autologin`, `lightdm-autologin`,
  `sddm-autologin`, ... they have their own account stack. `internal/pamhook` resolves
  `@include` chains to prove which services reach the module; `pcd` runs it at startup and
  `pcd -check-pam` prints it. `pcd -check-account USER` shows the stored rules and the exact
  decision, which is how "the hook is active but the login works" is diagnosed. `pcd
  -check-daemon` asks the *running* daemon for a decision, which is how "the daemon is
  down" (refuses everything) is told apart from "the hook is missing" (refuses nothing).
  When a managed session comes from an autologin service, `pcd` warns once per account.
  Do not remove that warning: it is the only signal that a password-less login skipped
  the check.
- When `grace_seconds > 0`, `pcd` warns the affected user before enforcing: `zenity`
  dialog when the account has a graphical session, else a desktop notification over
  the user's session bus. This lives in `internal/notify` (`*_linux.go` + `*_other.go`)
  and is best-effort; it must never block the sweep.
- A single tick adds at most one normal tick of usage, capping suspend/clock-jump gaps.
- Count all logind sessions of a managed account, including locked/idle sessions.
  Aggregate accounting means two simultaneous sessions do not double the budget.
- PAM exempts `cron,crond,atd` by default (`exempt_services=`). `ssh`, `su`, `sudo` and
  display managers are intentionally not exempt.
- Terminating logind sessions does not kill detached user processes. Do not claim it is
  a sandbox; mention this limitation when discussing bypasses.

## PAM and deployment hazards

- A bad PAM line can lock out every login. The **default** install only drops the fragment;
  do not edit `/etc/pam.d` from code or tests. The release installer may, only when the
  operator explicitly passes `--enable-pam`, install and enable the
  `/usr/share/pam-configs/parental-control` profile (preferred: `pam-auth-update` owns and
  regenerates `common-account`, so a manual include is silently lost) or append
  `@include parental-control` to `/etc/pam.d/common-account` when that tool is missing, and
  append it to existing `*-autologin` services. It keeps a timestamped backup of every file
  and refuses to add the include twice. **It must also refuse to wire PAM unless the
  installed binary answers `pcd -check-daemon`**: a fail-closed hook with no backend fails
  the account phase of every login that reaches the stack (the display manager, `su`,
  `sudo`, and sssd/LDAP users through `pam_sss`), so the machine reaches no desktop at all.
  That is the v0.0.9 regression trap. Test in the Zorin VM snapshot with a
  root TTY (Ctrl+Alt+F3) open, and know recovery: `pam-auth-update --disable
  parental-control`, or remove `@include parental-control` from
  `/etc/pam.d/common-account` (or restore the backup).
- `account required` is fail-closed. Keep `fail_open=0` unless the user explicitly wants
  availability over enforcement.
- Admin UI defaults to `127.0.0.1:8090`. Plain HTTP on a LAN exposes the password; use the
  built-in TLS options or an SSH tunnel.
- `config/config.toml.example` has a placeholder hash that `config.Validate` rejects at
  startup. Generate one with `pcd -hash-password` and paste it into the config.
- Managed accounts must be non-root and must not have `sudo`; otherwise the daemon can be
  stopped or PAM bypassed. The admin account must stay unmanaged.
- Time zone affects everything: check `timedatectl` in the VM. The daemon uses local time
  for windows and local date keys for daily usage.
- WSL cannot exercise logind; the smoke test disables it. Real enforcement must be verified
  in the Zorin VM (`loginctl list-sessions`, `journalctl -u parental-control -f`).

## Layout

`cmd/{pcd,pcweb}` binaries · `internal/{config,store,policy,logind,ipc,service,webui,auth,notify,pamhook,autologin}` ·
`pam/` C module · `packaging/` systemd units, PAM fragment and release Makefile ·
`config/` examples · `scripts/install-release.sh` tarball installer ·
`docs/SECURITY.md` threat model · `docs/STATUS.md` current state/handoff ·
`docs/releases/` release notes · `CHANGELOG.md` release history ·
`scripts/smoke.sh` end-to-end test.

See `README.md` for install/recovery, `docs/SECURITY.md` for the threat model and
`docs/STATUS.md` for what has been verified and what remains.
