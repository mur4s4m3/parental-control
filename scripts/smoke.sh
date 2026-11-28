#!/usr/bin/env bash
# End-to-end smoke test on Linux. Starts pcd and pcweb with temporary config,
# logs in through the web UI, adds an account, and queries the PAM socket as root.
#
# Requirements: bash, curl, python3, sudo (passwordless or cached) for the PAM
# socket check. Does not touch /etc/pam.d and does not use the system database.
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$PWD
PORT=${PORT:-18090}
WEB_USER=${WEB_USER:-$(id -un)}
TMP=$(mktemp -d)
PASSWORD="smoke-password"

PCD_PID=""
WEB_PID=""
cleanup() {
    [ -n "$WEB_PID" ] && kill "$WEB_PID" 2>/dev/null || true
    [ -n "$PCD_PID" ] && kill "$PCD_PID" 2>/dev/null || true
    wait 2>/dev/null || true
    rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 143' INT TERM

make build >/dev/null

HASH=$(printf '%s\n' "$PASSWORD" | "$ROOT/bin/pcd" -hash-password)

cat >"$TMP/config.toml" <<EOF
[daemon]
pam_socket = "$TMP/pam.sock"
admin_socket = "$TMP/admin.sock"
database = "$TMP/state.db"
web_user = "$WEB_USER"
tick_seconds = 1
grace_seconds = 0
on_expiry = "lock"

[admin]
username = "admin"
password_hash = "$HASH"
session_ttl_minutes = 60

[logind]
enabled = false
EOF

cat >"$TMP/web.toml" <<EOF
[web]
listen = "127.0.0.1:$PORT"
admin_socket = "$TMP/admin.sock"
EOF

"$ROOT/bin/pcd" -config "$TMP/config.toml" >"$TMP/pcd.log" 2>&1 &
PCD_PID=$!
"$ROOT/bin/pcweb" -config "$TMP/web.toml" >"$TMP/pcweb.log" 2>&1 &
WEB_PID=$!

for _ in $(seq 1 100); do
    if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then
        break
    fi
    sleep 0.1
done
curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null
[ -S "$TMP/pam.sock" ]
[ -S "$TMP/admin.sock" ]

# The installer refuses to wire a fail-closed hook unless this probe succeeds.
DAEMON_CHECK=$(sudo -n "$ROOT/bin/pcd" -config "$TMP/config.toml" -check-daemon)
printf '%s\n' "$DAEMON_CHECK" | grep -q 'decision:    ALLOW'
echo "check-daemon OK"

JAR=$TMP/cookies

csrf_from() {
    sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1
}

LOGIN_HTML=$(curl -fsS -c "$JAR" "http://127.0.0.1:$PORT/login")
CSRF=$(printf '%s' "$LOGIN_HTML" | csrf_from)
[ -n "$CSRF" ]

curl -fsS -o /dev/null -b "$JAR" -c "$JAR" \
    -d "csrf=$CSRF&username=admin&password=$PASSWORD" \
    "http://127.0.0.1:$PORT/login"

DASH=$(curl -fsS -b "$JAR" -c "$JAR" "http://127.0.0.1:$PORT/")
CSRF=$(printf '%s' "$DASH" | csrf_from)
[ -n "$CSRF" ]

curl -fsS -o /dev/null -b "$JAR" -c "$JAR" \
    -d "csrf=$CSRF&username=smoke-kid&daily_minutes=30&enabled=on" \
    "http://127.0.0.1:$PORT/accounts"

DASH=$(curl -fsS -b "$JAR" -c "$JAR" "http://127.0.0.1:$PORT/")
printf '%s' "$DASH" | grep -q "smoke-kid"
CSRF=$(printf '%s' "$DASH" | csrf_from)

PAM_REPLY=""
pam_check() {
    sudo -n python3 - "$TMP/pam.sock" "$1" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
s.connect(sys.argv[1])
s.sendall(("CHECK %s\n" % sys.argv[2]).encode())
print(s.recv(1024).decode().strip())
PY
}

PAM_REPLY=$(pam_check smoke-kid)
printf 'pam smoke-kid -> %s\n' "$PAM_REPLY"
printf '%s' "$PAM_REPLY" | grep -q '^ALLOW 1800'

PAM_REPLY=$(pam_check unknown-user)
printf 'pam unknown-user -> %s\n' "$PAM_REPLY"
printf '%s' "$PAM_REPLY" | grep -q '^ALLOW 0 unmanaged account'

# A zero budget must deny rather than mean unlimited.
curl -fsS -o /dev/null -b "$JAR" -c "$JAR" \
    -d "csrf=$CSRF&username=smoke-kid&daily_minutes=0&enabled=on" \
    "http://127.0.0.1:$PORT/accounts"
PAM_REPLY=$(pam_check smoke-kid)
printf 'pam smoke-kid after 0 budget -> %s\n' "$PAM_REPLY"
printf '%s' "$PAM_REPLY" | grep -q '^DENY'

curl -fsS -o /dev/null -b "$JAR" -c "$JAR" -d "csrf=$CSRF" "http://127.0.0.1:$PORT/logout"
echo "smoke test OK"
