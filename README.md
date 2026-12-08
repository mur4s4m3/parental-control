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

## Build from source

Requires Go 1.22+ and, for the PAM module, `gcc` plus the PAM headers.

```sh
git clone https://github.com/mur4s4m3/parental-control.git
cd parental-control

# Debian / Ubuntu / Zorin build dependencies
sudo apt update
sudo apt install -y build-essential libpam0g-dev

# Build the Go binaries and the PAM module
make build          # bin/pcd, bin/pcweb (CGO_ENABLED=0)
make pam            # pam/pam_parentalcontrol.so

# Package a release archive with install.sh (also builds both)
make release VERSION=0.0.10  # dist/parental-control_0.0.10_linux_amd64.tar.gz

# Optional checks
go test ./...
go vet ./...
bash scripts/smoke.sh
```

`scripts/smoke.sh` starts both services with temporary paths and a throwaway
database, and uses passwordless `sudo` for the PAM socket check. It never edits
`/etc/pam.d`.

## Install on Zorin OS / Ubuntu

All paths below refer to the target machine and are created by the install
steps, not by the checkout. Run the commands from the repository directory.

```sh
# 1. Unprivileged user for the web UI. It must exist before pcd starts.
sudo useradd --system --no-create-home --shell /usr/sbin/nologin parental-control-web

# 2. Build as your normal user (Go is often not on sudo's PATH).
make build
make pam
sudo make install

# 3. Generate an admin password hash and put it in the daemon config.
#    Prompts twice and does not echo the input.
bin/pcd -hash-password
# Non-interactive alternative for scripts:
#   printf '%s\n' "$PW" | bin/pcd -hash-password
sudoedit /etc/parental-control/config.toml
# replace the example value with:
#   password_hash = "<hash printed above>"

# 4. Review web settings. Default listen address: 127.0.0.1:8090.
sudoedit /etc/parental-control/web.toml

# 5. Start both services.
sudo systemctl daemon-reload
sudo systemctl enable --now parental-control parental-control-web
systemctl status parental-control parental-control-web
```

Check the daemon log with `journalctl -u parental-control -e`. It refuses to
start while `password_hash` is still the example placeholder.

6. Open `http://127.0.0.1:8090`, sign in, and add the child account. Confirm the
   dashboard lists it before touching PAM.

What step 2 installs:

| Path | Contents |
|---|---|
| `/usr/local/bin/pcd`, `/usr/local/bin/pcweb` | daemon and admin UI |
| `/usr/lib/<multiarch>/security/pam_parentalcontrol.so` | PAM module (`make -C pam print-dir` prints the exact directory) |
| `/etc/pam.d/parental-control` | PAM fragment; inactive until included in step 7 |
| `/etc/systemd/system/parental-control*.service` | systemd units |
| `/etc/parental-control/config.toml`, `web.toml` | example configs, installed only if absent |
| `/usr/share/doc/parental-control/` | README and security notes |

`web.toml` is installed `0640 root:parental-control-web` because `pcweb` runs as
that user; `config.toml` stays `0640 root:root`.

These files do not exist in the checkout; they appear only after `sudo make
install`.

Then wire the PAM hook:

```sh
# 7. Keep a root TTY open (Ctrl+Alt+F3) while doing this.
#    Debian, Ubuntu and Zorin ship /etc/pam.d/common-account.
#    Confirm the daemon answers first; a hook without a backend refuses
#    every login:
#      sudo bin/pcd -check-daemon
#    The release installer can wire PAM for you (opt-in, verifies the daemon,
#    makes a backup):
#      sudo ./install.sh --enable-pam
#    Or add the include manually (pam-auth-update can drop it later):
ls -l /etc/pam.d/common-account
sudoedit /etc/pam.d/common-account
# add this line at the end:
#   @include parental-control
```

If `/etc/pam.d/common-account` does not exist, the PAM layout is non-standard:
check `ls /etc/pam.d/` and add the same include to the services you actually use
(`/etc/pam.d/login`, `/etc/pam.d/gdm-password`, `/etc/pam.d/sshd`, ...).

Confirm the hook is effective with `sudo pcd -check-pam`. It lists the services
that reach the module and warns when an `*-autologin` service does not: an
automatic login never enters the `common-account` stack, so it cannot be refused.

To see why one account is still allowed, run
`sudo pcd -check-account <username>`: it prints the stored budgets, windows and
usage together with the exact `ALLOW`/`DENY` the login would receive.

The default PAM line distinguishes a real policy denial from a backend error:

```
account [success=ok perm_denied=bad default=ignore] pam_parentalcontrol.so ...
```

So an explicit schedule/budget `DENY` still blocks the login, but a missing or
broken daemon is ignored and the login proceeds (session enforcement resumes on
the next sweep once `pcd` is back). For strict fail-closed mode, reinstall with
`sudo ./install.sh --enable-pam --on-error=deny` (or set the action to
`required`); in that mode a missing backend refuses every login.

### From a release tarball

If you downloaded `parental-control_<version>_linux_amd64.tar.gz` from the
releases page, the archive contains built binaries, the PAM module, and an
installer. Go and gcc are not needed on the target machine.

```sh
tar -xzf parental-control_0.0.10_linux_amd64.tar.gz
cd parental-control_0.0.10_linux_amd64

# Installs everything; PAM stays inactive until step 7.
sudo ./install.sh

# After the config is valid and the daemon answers, wire the login check:
sudo ./install.sh --enable-pam
```

The installer creates the `parental-control-web` user if missing, installs the
binaries under `/usr/local/bin`, auto-detects the PAM module directory, and
installs the units, PAM fragment, example configs and docs. It keeps existing
files in `/etc/parental-control`. By default it does **not** change PAM.
`--enable-pam` installs a `pam-auth-update` profile when that tool exists
(Debian, Ubuntu, Zorin), so the login check survives `common-account`
regeneration; otherwise it appends `@include parental-control` once. Every file
it changes gets a timestamped backup first.

Before wiring PAM, `--enable-pam` starts (and enables) `parental-control` and
waits for `pcd -check-daemon` to succeed; if the daemon does not answer — for
example because `password_hash` is still the placeholder — it leaves PAM
untouched and prints how to fix it. This matters most in strict
`--on-error=deny` mode (where a missing backend would refuse every login), but
the installer checks it in the default `on-error=allow` mode too so a broken
config never lands unnoticed. Configure the daemon, then rerun
`sudo ./install.sh --enable-pam --on-error=allow|deny`.

If the account that logs in automatically is a managed one, use
`--enable-pam --no-autologin-pam`: the `*-autologin` service is then left out of
the PAM check, so the automatic login cannot be refused at boot, and `pcd`
enforces the schedule by terminating the session instead. Without that flag the
automatic login is gated — outside the account's hours no desktop starts, which
is correct but looks like a boot failure.

`sudo make install` is equivalent. Use `./install.sh --help` for `--prefix`,
`--destdir`, `--pam-dir`, `--systemd-dir` and `--no-user`. Passing
`--destdir DIR` stages the install without root, which is useful for packaging
and tests.

## Troubleshooting a login that is not refused

`pcd` answers three questions; run these first, they are read-only.

```sh
sudo pcd -check-daemon              # is the daemon alive and answering?
sudo pcd -check-pam                 # can a login be refused at all?
sudo pcd -check-account <username>  # what would PAM be told right now?
```

Read them in that order: a dead daemon refuses *everything*, while a live
daemon with no PAM hook refuses *nothing*. The two failures look completely
different in the journal, and confusing them wastes time.

### Step 0: the daemon

```
PAM socket:  /run/parental-control/pam.sock
answered:    2ms
backend for: root
decision:    ALLOW unmanaged account
The daemon is answering; a login reaching the hook is checked.
```

`connect: no such file or directory` or `connection refused` means no backend.
With the default `on-error=allow` line the login proceeds and enforcement
resumes once `pcd` is back. With strict `--on-error=deny` (`required`) it is a
**full lockout**: the display manager, `su`, `sudo`, `sshd` and anything else
doing an account check is refused. The installer still refuses to wire PAM
until the daemon answers, so a broken config never lands unnoticed.

```sh
sudo systemctl restart parental-control
sudo journalctl -u parental-control -b --no-pager | tail -30
```

### Step 1: `-check-pam`

```
login checks:                ACTIVE (reached from common-account, gdm-password, login, ...)
autologin:                   none detected
```

`NOT ACTIVE`, or only `*-autologin` in the list, means no password login is
checked. Two causes:

1. **The include was never added, or it was lost.** On Debian, Ubuntu and Zorin,
   `pam-auth-update` **owns** `/etc/pam.d/common-account` and regenerates it from
   `/usr/share/pam-configs`; that silently drops a manually appended
   `@include parental-control`, and a package upgrade can trigger it.
   `sudo ./install.sh --enable-pam` installs a `pam-auth-update` profile that
   survives regeneration (falling back to the include if the tool is missing).
   The report then shows
   `warning: /etc/pam.d/common-account exists but does not include the
   parental-control hook`, and startup logs the same warning.
2. **Automatic login is on.** `gdm-autologin`, `lightdm-autologin` and
   `sddm-autologin` have their own account stack and do not include
   `common-account`. Disable automatic login, or rerun `--enable-pam`, which also
   wires those services. `pcd` logs `managed account was logged in automatically`
   when it sees such a session.

### Step 2: `-check-account`

```
managed:       NO
  This account is not in the database, so the PAM check allows it at any time.
  Managed accounts: Kid
```

Unmanaged accounts are allowed by design, so a case or spelling mismatch means
"no restriction at all".

```
managed:       yes (id 1, enabled)
allowed hours: none configured, so there is no time-of-day limit
pam decision:  ALLOW (within allowed schedule)
```

No windows means no time-of-day limit; only a day with both a start and an end
restricts, a day left empty means no login that day, and windows use **local**
time (`timedatectl`).

### Step 3: the journal

With the hook active and `pam decision: DENY`, the login must be refused and
leave `pam login denied user=<name> reason=...`. **No such line means the module
never saw the login**: unlocking a session or "switch user" inside a running
desktop does not run the account phase, and an unwired greeter uses its own PAM
service. `session started` without a preceding `pam login ...` line is the same
signal.

If neither login nor session is refused, the module answered `ALLOW`; go back to
step 2.

### Boot stalls, or stops just before the login screen

Two settings cause this, and neither is in the daemon's policy:

1. **`network-online.target` on `parental-control.service`.** The unit is
   ordered `Before=systemd-user-sessions.service display-manager.service` so the
   PAM socket exists before the first login. If it is also ordered after
   `network-online.target`, the display manager waits for Wi-Fi. On a Wi-Fi
   machine that can be a minute or more, and a saved network that needs a login
   may never satisfy it. Nothing in this stack uses the network.

   ```sh
   systemctl show -p After --value parental-control | tr ' ' '\n' | grep -x network-online.target
   ```

   An answer means a drop-in added it. Remove it with
   `sudo systemctl edit parental-control` (delete `Wants=`/`After=` for
   `network-online.target`), then `sudo systemctl daemon-reload`.

2. **Automatic login for a managed account.** GDM/LightDM/SDDM run the account
   stack before the desktop appears. Outside that account's hours the PAM check
   refuses the login, so no desktop starts: the policy is working, but the boot
   looks stuck. `sudo pcd -check-pam` prints the configured account:

   ```
   configured autologin:        kid (gdm: /etc/gdm3/custom.conf)
   ```

   `sudo pcd -check-account kid` repeats it. Disable automatic login for
   managed accounts and log in at the greeter instead; `install.sh` warns when
   it detects this combination. If automatic login is required, reinstall with
   `sudo ./install.sh --enable-pam --no-autologin-pam`: the automatic login is
   then not gated by PAM (so it cannot stop the boot), and `pcd` still
   terminates the session once the account is outside its hours — at the cost
   of a short desktop before the next tick.

If the machine is already stuck, press Ctrl+Alt+F3 and run `systemctl
list-jobs`. A `parental-control.service` job waiting there names the dependency
holding the display manager. From recovery, `journalctl -b -1
-o short-monotonic --no-pager | tail -200` shows what the previous boot was
waiting for, and `systemctl list-units --failed` lists what gave up.

### Recovery if logins break

1. Keep or open a root TTY (Ctrl+Alt+F3) or boot a recovery shell.
2. Find out whether the daemon is the problem:
   `sudo /usr/local/bin/pcd -check-daemon`. If it is not answering, start it
   (`sudo systemctl restart parental-control`) and check
   `journalctl -u parental-control -b`; that alone restores logins.
3. If the daemon is fine, disable the hook:
   - `sudo pam-auth-update --disable parental-control` if that profile is
     installed, otherwise remove the `@include parental-control` line from
     `/etc/pam.d/common-account`;
   - remove it from any `/etc/pam.d/*-autologin` file the installer changed
     (each file has a `.parental-control.bak.<timestamp>` next to it).
4. Run `sudo pam-auth-update` if needed; log in again.
5. Fix the daemon, then re-enable with `sudo ./install.sh --enable-pam`, which
   refuses to wire the hook while the daemon is down.

The daemon is designed not to get into that state: the PAM socket is created
before anything else, `systemd-logind` is contacted lazily (a slow or missing
system bus only pauses accounting), a broken admin socket or web user cannot
stop it, the unit is ordered `Before=systemd-user-sessions.service
display-manager.service`, and it restarts forever (`Restart=always`,
`StartLimitIntervalSec=0`).

## Using it

1. Open the admin UI (`http://127.0.0.1:8090` by default) and sign in.
2. Add the child's existing OS username, budgets, and allowed hours.
3. Verify with `loginctl list-sessions` and `journalctl -u parental-control -f`.
4. Test a denial before relying on it: set a zero daily budget, log in as the child, then restore.

Budget accounting starts when `pcd` sees a logind session. Time while the screen is locked still
counts, because the session remains active. Sessions are terminated (or locked, with `on_expiry = "lock"`)
after `grace_seconds` once the budget is exhausted or the window closes.

When `grace_seconds` is greater than zero, `pcd` shows a warning in the affected
desktop session before enforcing: a `zenity` dialog if the user is logged in
graphically, otherwise a critical desktop notification. It says whether the
session will be closed or locked, the reason, and how long is left. This is
best-effort; SSH-only sessions simply have no desktop to notify.

## Logs

`pcd` writes to the journal and logs every decision that affects a login or a
session. Use `journalctl -u parental-control -f` while testing.

| Message | When |
|---|---|
| `pam login allowed` / `pam login denied` | every PAM account check for a managed account (the refusal includes `reason`) |
| `pam login check active` / `pam login check is not wired into any PAM service` | once at startup: whether a login can actually be refused |
| `autologin PAM services bypass the login check` | once at startup, when an autologin service exists without the hook |
| `managed account was logged in automatically` | once per account when an autologin session is seen (it skips PAM) |
| `session started` / `session ended` | a managed account's logind session appears or disappears |
| `session budget nearly used` | less than 5 minutes of budget remain (once per crossing) |
| `session over limit; grace period started` | the budget or allowed window ended; `grace_s` counts down before enforcement |
| `expiry notice shown` | the grace-period dialog/notification was delivered to the user's desktop |
| `session action applied` | `terminate` or `lock` succeeded for one session |
| `session action failed` | logind rejected the action (the error is logged) |
| `enforced session limit` | all sessions of an account were handled |
| `session terminated by admin` | an admin used the web UI's terminate button |
| `session heartbeat` + `active user` | every 5 minutes while someone is logged in |

The heartbeat reports the total logind sessions (managed and unmanaged) and,
for each managed account with a session, the time used today and this week and
the remaining budget. No sessions means no heartbeat.

Examples:

```sh
# Only session-management events, without the 5-minute heartbeat
journalctl -u parental-control | grep -E 'session (started|ended|action|over limit)|enforced'

# Everything that happened to one account today
journalctl -u parental-control --since today | grep 'user=kid'

# Watch the heartbeat and the remaining budget
journalctl -u parental-control -f | grep -E 'heartbeat|active user|nearly used'
```

## Layout

```
cmd/pcd, cmd/pcweb        binaries
internal/config           TOML config
internal/store            SQLite schema and queries
internal/policy           pure schedule/budget engine (unit tested)
internal/logind           logind D-Bus (Linux) behind an interface
internal/notify           grace-period dialog/notification to the desktop (Linux) behind an interface
internal/pamhook          scans /etc/pam.d to prove a login actually reaches the PAM module
internal/ipc              PAM text protocol and admin JSON protocol
internal/service          orchestration and enforcement
internal/webui            embedded templates/CSS
pam/                      C PAM module + Makefile
packaging/                systemd units, PAM snippet, release Makefile
config/                   example configs
docs/SECURITY.md          threat model
docs/STATUS.md            current state and next steps
docs/releases/            per-version release notes
CHANGELOG.md              release history
scripts/install-release.sh  installer shipped in release tarballs
scripts/smoke.sh          end-to-end smoke test
```

See `AGENTS.md` for contributor/agent notes, `docs/SECURITY.md` for the threat
model, `docs/STATUS.md` for what is verified and what remains, and
`CHANGELOG.md` for release history.
