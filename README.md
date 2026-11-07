# Parental Control

Time-based login control for Linux, built as three pieces:

- `pcd` — root daemon. Answers PAM account checks, tracks active logind sessions, enforces daily/weekly budgets.
- `pam_parentalcontrol.so` — small C PAM module. Talks to `pcd` over a root-only Unix socket.
- `pcweb` — unprivileged admin UI. Talks to `pcd` over a separate Unix socket; holds no database credentials.

Schedules are evaluated in local time. Usage is aggregated per OS account: two simultaneous
sessions do not consume two minutes per minute.

## Security model (read this first)

- Only accounts explicitly added in the admin UI are restricted. Unknown/system accounts are allowed, so the module cannot lock out `root` or service accounts by accident.
- A managed account **must not** have `sudo`, root access, or write access to `/etc`, the `pcd` sockets, or the database. Anyone with those can disable the daemon. This is not a security boundary against local administrators.
- The admin UI is a web form protected by a username/bcrypt password. It binds to `127.0.0.1` by default. Plain HTTP on a LAN sends the password in clear text: use TLS or an SSH tunnel.
- A PAM mistake can lock you out. Test on a VM snapshot, keep another root console open, and know the recovery procedure before editing `/etc/pam.d`.

## Requirements

- Linux with systemd-logind (target: Zorin OS / Ubuntu, then other systemd distros).
- Go **1.22+** (tested with 1.22.12 and 1.27.3). If the distro Go is older, install the upstream tarball or snap.
- `gcc` and PAM headers (`libpam0g-dev` on Debian/Ubuntu, `pam-devel` on Fedora) to build the C module.
- No CGO is needed for the Go binaries; SQLite is `modernc.org/sqlite` (pure Go). `make build` sets `CGO_ENABLED=0`.

## Build and test

```sh
go build ./...
go test ./...
go vet ./...
gofmt -l .
make pam            # builds pam/pam_parentalcontrol.so; needs gcc + PAM headers
bash scripts/smoke.sh   # end-to-end daemon + web + PAM socket; uses sudo, temp config only
```

The smoke test starts everything with temporary paths and a throwaway database. It never edits
`/etc/pam.d`. Use it after changing the IPC, policy, service or admin-UI code.

## Install (Zorin OS / Ubuntu)

```sh
# 1. Unprivileged user for the web UI.
sudo useradd --system --no-create-home --shell /usr/sbin/nologin parental-control-web

# 2. Directories.
sudo install -d -m 0755 /etc/parental-control /run/parental-control
sudo install -d -m 0700 /var/lib/parental-control

# 3. Config with a bcrypt hash.
sudo install -m 0640 config/config.toml.example /etc/parental-control/config.toml
read -rsp 'Admin password: ' PW; echo
printf '%s\n' "$PW" | go run ./cmd/pcd -hash-password
sudo editor /etc/parental-control/config.toml   # paste password_hash
unset PW

sudo install -m 0640 config/web.toml.example /etc/parental-control/web.toml

# 4. Binaries, PAM module, systemd units.
sudo make install
sudo systemctl daemon-reload
sudo systemctl enable --now parental-control parental-control-web

# 5. Add the PAM check. Inspect the file first; keep a root shell open.
sudo editor /etc/pam.d/common-account            # add: @include parental-control
```

`account required` is intentional: a backend failure denies the login. If you prefer availability
over fail-closed behavior, pass `fail_open=0` explicitly (default) or use `fail_open=1` in the module line.

### Recovery if logins break

1. Keep or open a root TTY (Ctrl+Alt+F3) or boot a recovery shell.
2. Remove the `@include parental-control` line from `/etc/pam.d/common-account`.
3. Run `sudo pam-auth-update` if needed; log in again.
4. Fix the daemon: `journalctl -u parental-control -e`, `systemctl status parental-control`, and check socket permissions.

## Using it

1. Open the admin UI (`http://127.0.0.1:8090` by default) and sign in.
2. Add the child's existing OS username, budgets, and allowed hours.
3. Verify with `loginctl list-sessions` and `journalctl -u parental-control -f`.
4. Test a denial before relying on it: set a zero daily budget, log in as the child, then restore.

Budget accounting starts when `pcd` sees a logind session. Time while the screen is locked still
counts, because the session remains active. Sessions are terminated (or locked, with `on_expiry = "lock"`)
after `grace_seconds` once the budget is exhausted or the window closes.

## Layout

```
cmd/pcd, cmd/pcweb        binaries
internal/config           TOML config
internal/store            SQLite schema and queries
internal/policy           pure schedule/budget engine (unit tested)
internal/logind           logind D-Bus (Linux) behind an interface
internal/ipc              PAM text protocol and admin JSON protocol
internal/service          orchestration and enforcement
internal/webui            embedded templates/CSS
pam/                      C PAM module + Makefile
packaging/                systemd units and PAM snippet
config/                   example configs
docs/SECURITY.md          threat model
docs/STATUS.md            current state and next steps
scripts/smoke.sh          end-to-end smoke test
```

See `AGENTS.md` for contributor/agent notes, `docs/SECURITY.md` for the threat
model and `docs/STATUS.md` for what is verified and what remains.
