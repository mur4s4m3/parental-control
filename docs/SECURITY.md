# Threat model and security notes

## Assets

- The schedule and budget policy stored in SQLite.
- The admin password hash and the admin UI session tokens.
- The ability to terminate another user's logind session (root-level operation).

## Trust boundaries

| Component | Privilege | Reaches |
|---|---|---|
| `pam_parentalcontrol.so` | loaded into root PAM processes | root-only Unix socket |
| `pcd` | root | SQLite, system D-Bus/logind, user session bus (grace warnings), both sockets |
| `pcweb` | `parental-control-web` (no sudo) | admin Unix socket only |
| admin browser | network client | `pcweb` HTTP(S) |

The daemon verifies `SO_PEERCRED` on both sockets. The PAM socket is mode `0600`
root:root and rejects any peer with uid != 0. The admin socket is mode `0600`,
owned by the web user, and accepts only uid 0 or that user. `pcweb` stores no
database credentials and has no special capabilities.

`/etc/parental-control/config.toml` is `0640 root:root`; `web.toml` is
`0640 root:parental-control-web` so the unprivileged web process can read it.

The installer only drops `/etc/pam.d/parental-control` by default.
`install.sh --enable-pam` additionally appends `@include parental-control` to
`/etc/pam.d/common-account` after saving a timestamped backup; it is opt-in
because a broken PAM line can lock out every login. The daemon also sends
best-effort warning dialogs to the affected user's desktop during the grace
period; it runs `zenity` as that user or sends a session-bus notification and
never treats the dialog as part of enforcement.

## What is enforceable

This is a control for a **non-administrator** account. It cannot stop someone who
can:

- use `sudo`, `su` from an unmanaged admin account, or become root;
- stop/disable `parental-control.service`, edit `/etc/pam.d`, or replace the binaries;
- read or write `/var/lib/parental-control/state.db` or the daemon sockets;
- change the system clock, boot a different kernel, or access the VM host.

Those are out of scope. Keep the managed account out of the `sudo`/`admin` groups.

## Bypass paths considered

- **Keep an old session alive**: `pcd` reconciles `logind` sessions every
  `tick_seconds` and terminates/locks them after `grace_seconds`, not only at login.
- **Use SSH/TTY instead of the graphical session**: the PAM account check applies
  to every PAM service that includes the fragment. Do not limit the fragment to the
  display manager only.
- **Stack a second session**: usage is aggregated per OS account, so two sessions
  share one budget.
- **Suspend/clock jump**: a single tick can add at most one normal tick of usage;
  large elapsed gaps are capped.
- **Use `cron`/`at`**: these services are exempt by default so scheduled jobs do not
  consume or fail on budgets. Remove them from `exempt_services=` if you want them
  gated too.
- **Set the clock**: non-root users cannot. DST is handled by using local wall time
  for windows and local date keys for usage.
- Terminating logind sessions does not kill detached user processes (e.g. a `tmux`
  server or a user service). Consider `KillUserProcesses=yes` in `logind.conf` if that
  matters. This is not a process sandbox.
- **Backend down**: the default PAM action is `[success=ok perm_denied=bad default=ignore]`.
  A real policy `DENY` still blocks the login, but a missing/broken daemon (no
  socket, timeout, bad response) is ignored and the login proceeds; session
  enforcement resumes on the next sweep once `pcd` is back. This avoids a
  boot/login lockout when the backend is unavailable. Only root can make the
  backend unavailable (the socket and database are root-only, and `pcd` rejects
  non-root peers), so it is not an unprivileged bypass. For strict fail-closed
  mode install with `--enable-pam --on-error=deny` (action `required`), which
  refuses logins while the daemon is down — keep a root TTY/recovery path. The
  PAM module also allows `root` before consulting the socket as a last-resort
  recovery path (root authentication is still required).

## Admin UI

- Password is bcrypt (cost 12) and verified inside `pcd`, never in `pcweb`.
- Login attempts are limited to 10 per 5 minutes per source IP.
- Sessions are 256-bit random tokens held in `pcd` memory; TTL default 60 minutes.
- CSRF uses a double-submit cookie; cookies are `HttpOnly`, `SameSite=Strict`, and
  `Secure` when TLS is configured. CSP disables scripts and framing.
- Default bind is `127.0.0.1`. Binding to a LAN address over plain HTTP exposes the
  password to the network; use the built-in TLS options or a reverse proxy/SSH tunnel.
- Anyone who compromises `pcweb` can change policy and terminate sessions via the
  admin socket. That is why it runs unprivileged and with a minimal capability set.

## Logging and audit

Login decisions, limit events, admin changes and enforcements are written to the
systemd journal and, for state changes, to the `events` table. Neither is tamper-proof
against root.

## Testing safely (including Zorin OS in VMware)

1. Snapshot the VM before touching `/etc/pam.d`.
2. Create a dedicated child account **without sudo**; keep the admin account unmanaged.
3. Keep a root TTY (Ctrl+Alt+F3) or a second SSH session open.
4. Verify both allow and deny decisions with `journalctl -u parental-control -f`.
5. Test recovery: remove the include line from `/etc/pam.d/common-account` and confirm
   login works again. Then re-add it.
