#!/bin/sh
# Install Parental Control from a release archive.
#
# The archive is already built. This script only copies files into place. It
# does not edit /etc/pam.d/common-account unless --enable-pam is passed.
set -eu

PREFIX=/usr/local
DESTDIR=
PAM_DIR=
SYSTEMD_DIR=/etc/systemd/system
CREATE_USER=1
ENABLE_PAM=0

WEB_USER=parental-control-web
WEB_GROUP=parental-control-web

usage() {
    cat <<'EOF'
Usage: sudo ./install.sh [options]

Install Parental Control from this release archive.

Options:
  --prefix DIR        install binaries under DIR (default: /usr/local)
  --destdir DIR       stage the install under DIR instead of /
  --pam-dir DIR       PAM module directory (default: auto-detect)
  --systemd-dir DIR   systemd unit directory (default: /etc/systemd/system)
  --no-user           do not create the parental-control-web system user
  --enable-pam        enable login checks: installs a pam-auth-update profile
                      (Debian/Ubuntu/Zorin) or appends '@include
                      parental-control' to /etc/pam.d/common-account, and wires
                      any *-autologin service (off by default)
  -h, --help          show this help

By default the script never edits /etc/pam.d; it only installs the
parental-control fragment. --enable-pam is opt-in and makes a backup of every
file it changes. Existing files in /etc/parental-control are kept; example
configs are installed only when absent.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix)
            [ $# -ge 2 ] || { echo "missing value for --prefix" >&2; exit 2; }
            PREFIX=$2
            shift 2
            ;;
        --destdir)
            [ $# -ge 2 ] || { echo "missing value for --destdir" >&2; exit 2; }
            DESTDIR=$2
            shift 2
            ;;
        --pam-dir)
            [ $# -ge 2 ] || { echo "missing value for --pam-dir" >&2; exit 2; }
            PAM_DIR=$2
            shift 2
            ;;
        --systemd-dir)
            [ $# -ge 2 ] || { echo "missing value for --systemd-dir" >&2; exit 2; }
            SYSTEMD_DIR=$2
            shift 2
            ;;
        --no-user)
            CREATE_USER=0
            shift
            ;;
        --enable-pam)
            ENABLE_PAM=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
VERSION=$(cat "$SRC_DIR/VERSION" 2>/dev/null || echo unknown)

if [ -z "$DESTDIR" ] || [ "$DESTDIR" = "/" ]; then
    ROOT_INSTALL=1
else
    ROOT_INSTALL=0
fi

if [ "$ROOT_INSTALL" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "error: run as root (sudo ./install.sh) or use --destdir DIR" >&2
    exit 1
fi

for file in \
    bin/pcd \
    bin/pcweb \
    lib/security/pam_parentalcontrol.so \
    etc/pam.d/parental-control \
    etc/parental-control/config.toml.example \
    etc/parental-control/web.toml.example \
    etc/systemd/system/parental-control.service \
    etc/systemd/system/parental-control-web.service \
    share/doc/parental-control/README.md
do
    if [ ! -e "$SRC_DIR/$file" ]; then
        echo "error: $file is missing; run this script from the extracted archive" >&2
        exit 1
    fi
done

if [ -z "$PAM_DIR" ]; then
    if command -v pkg-config >/dev/null 2>&1; then
        PAM_DIR=$(pkg-config --variable=securedir pam 2>/dev/null || true)
    fi
fi
if [ -z "$PAM_DIR" ]; then
    MACHINE=
    if command -v gcc >/dev/null 2>&1; then
        MACHINE=$(gcc -dumpmachine 2>/dev/null || true)
    fi
    if [ -n "$MACHINE" ] && [ -d "/usr/lib/$MACHINE/security" ]; then
        PAM_DIR="/usr/lib/$MACHINE/security"
    elif [ -d /usr/lib64/security ]; then
        PAM_DIR=/usr/lib64/security
    elif [ -d /lib/security ]; then
        PAM_DIR=/lib/security
    else
        PAM_DIR=/usr/lib/security
        echo "warning: could not detect the PAM module directory; using $PAM_DIR" >&2
        echo "         override it with --pam-dir DIR" >&2
    fi
fi

PREFIX=${PREFIX%/}
[ -n "$PREFIX" ] || PREFIX=/

BIN_DIR="$DESTDIR$PREFIX/bin"
PAM_INSTALL_DIR="$DESTDIR$PAM_DIR"
PAM_RULE_DIR="$DESTDIR/etc/pam.d"
UNIT_DIR="$DESTDIR$SYSTEMD_DIR"
CONF_DIR="$DESTDIR/etc/parental-control"
DOC_DIR="$DESTDIR/usr/share/doc/parental-control"
STATE_DIR="$DESTDIR/var/lib/parental-control"
RUNTIME_DIR="$DESTDIR/run/parental-control"

if [ "$ROOT_INSTALL" -eq 1 ] && [ "$CREATE_USER" -eq 1 ]; then
    if ! getent group "$WEB_GROUP" >/dev/null 2>&1; then
        if command -v groupadd >/dev/null 2>&1; then
            groupadd --system "$WEB_GROUP" && echo "created system group $WEB_GROUP"
        else
            echo "warning: groupadd not found; create the $WEB_GROUP group manually" >&2
        fi
    fi
    if ! id -u "$WEB_USER" >/dev/null 2>&1; then
        if command -v useradd >/dev/null 2>&1; then
            if getent group "$WEB_GROUP" >/dev/null 2>&1; then
                useradd --system --gid "$WEB_GROUP" --no-create-home \
                    --shell /usr/sbin/nologin "$WEB_USER"
            else
                useradd --system --no-create-home \
                    --shell /usr/sbin/nologin "$WEB_USER"
            fi
            echo "created system user $WEB_USER"
        else
            echo "warning: useradd not found; create $WEB_USER manually" >&2
        fi
    fi
fi

# The web UI runs as WEB_USER, so its config must be group-readable. The
# daemon config stays root-only.
WEB_GROUP_NAME=
if getent group "$WEB_GROUP" >/dev/null 2>&1; then
    WEB_GROUP_NAME=$WEB_GROUP
fi

install -Dm0755 "$SRC_DIR/bin/pcd" "$BIN_DIR/pcd"
install -Dm0755 "$SRC_DIR/bin/pcweb" "$BIN_DIR/pcweb"
install -Dm0644 "$SRC_DIR/lib/security/pam_parentalcontrol.so" "$PAM_INSTALL_DIR/pam_parentalcontrol.so"
install -Dm0644 "$SRC_DIR/etc/pam.d/parental-control" "$PAM_RULE_DIR/parental-control"
install -Dm0644 "$SRC_DIR/etc/systemd/system/parental-control.service" "$UNIT_DIR/parental-control.service"
install -Dm0644 "$SRC_DIR/etc/systemd/system/parental-control-web.service" "$UNIT_DIR/parental-control-web.service"

# --enable-pam is the only way this script edits PAM. Every file it changes gets
# a timestamped backup first, and nothing happens unless the flag is passed.
#
# On Debian/Ubuntu/Zorin the preferred mechanism is a pam-auth-update profile:
# pam-auth-update owns /etc/pam.d/common-account and REGENERATES it, silently
# dropping a manually appended "@include parental-control" line. The profile
# below survives that, so it is installed and enabled when available. Otherwise
# the include is appended directly.
#
# Autologin services are handled separately: they do not include common-account,
# so without this an automatic login bypasses the check.
PAM_ENABLED=0
PAM_METHOD=none
if [ "$ENABLE_PAM" -eq 1 ]; then
    COMMON_ACCOUNT="$PAM_RULE_DIR/common-account"
    if [ -f "$COMMON_ACCOUNT" ]; then
        BACKUP="$COMMON_ACCOUNT.parental-control.bak.$(date +%Y%m%d%H%M%S)"
        cp -a "$COMMON_ACCOUNT" "$BACKUP"
    fi

    PROFILE_SRC="$SRC_DIR/share/pam-configs/parental-control"
    PROFILE_DEST="$DESTDIR/usr/share/pam-configs/parental-control"
    if [ -f "$PROFILE_SRC" ]; then
        install -Dm0644 "$PROFILE_SRC" "$PROFILE_DEST"
    fi
    if [ -z "$DESTDIR" ] && [ -f "$PROFILE_DEST" ] && command -v pam-auth-update >/dev/null 2>&1; then
        if pam-auth-update --enable parental-control; then
            PAM_ENABLED=1
            PAM_METHOD=pam-auth-update
            echo "enabled PAM login checks via pam-auth-update"
            echo "  profile: /usr/share/pam-configs/parental-control"
            echo "  this survives pam-auth-update regenerating /etc/pam.d/common-account"
        else
            echo "warning: pam-auth-update --enable parental-control failed; appending the include instead" >&2
        fi
    fi

    if [ "$PAM_ENABLED" -eq 0 ]; then
        if [ ! -f "$COMMON_ACCOUNT" ]; then
            echo "warning: $COMMON_ACCOUNT not found; enable the PAM hook manually" >&2
        elif grep -Eq '^[[:space:]]*@include[[:space:]]+parental-control([[:space:]]|$)|pam_parentalcontrol[.]so' "$COMMON_ACCOUNT"; then
            echo "PAM login checks already enabled in $COMMON_ACCOUNT"
            PAM_ENABLED=1
            PAM_METHOD=include
        else
            {
                echo ""
                echo "# Added by parental-control install.sh --enable-pam"
                echo "@include parental-control"
            } >> "$COMMON_ACCOUNT"
            PAM_ENABLED=1
            PAM_METHOD=include
            echo "enabled PAM login checks in $COMMON_ACCOUNT"
            echo "  backup: $BACKUP"
            echo "  WARNING: pam-auth-update can regenerate this file and drop the line."
            echo "           Keep a root TTY open. If logins break, remove the"
            echo "           '@include parental-control' line from $COMMON_ACCOUNT."
        fi
    fi

    # Display managers log in automatically through gdm-autologin,
    # lightdm-autologin, ... which have their own account stack. Wire the ones
    # that exist so automatic logins are checked too.
    for autologin in gdm-autologin lightdm-autologin sddm-autologin lxdm-autologin mdm-autologin; do
        file="$PAM_RULE_DIR/$autologin"
        [ -f "$file" ] || continue
        if grep -Eq '^[[:space:]]*@include[[:space:]]+parental-control([[:space:]]|$)|pam_parentalcontrol[.]so' "$file"; then
            echo "PAM login checks already enabled in $file"
            continue
        fi
        backup="$file.parental-control.bak.$(date +%Y%m%d%H%M%S)"
        cp -a "$file" "$backup"
        {
            echo ""
            echo "# Added by parental-control install.sh --enable-pam"
            echo "@include parental-control"
        } >> "$file"
        echo "enabled PAM login checks in $file (autologin)"
        echo "  backup: $backup"
    done
fi

install -d -m0755 "$CONF_DIR"
if [ -e "$CONF_DIR/config.toml" ]; then
    echo "keeping existing $CONF_DIR/config.toml"
else
    install -m0640 "$SRC_DIR/etc/parental-control/config.toml.example" "$CONF_DIR/config.toml"
fi
if [ -e "$CONF_DIR/web.toml" ]; then
    echo "keeping existing $CONF_DIR/web.toml"
    if [ -n "$WEB_GROUP_NAME" ] && [ "$(id -u)" -eq 0 ]; then
        chgrp "$WEB_GROUP_NAME" "$CONF_DIR/web.toml" 2>/dev/null || true
    fi
    chmod 0640 "$CONF_DIR/web.toml" 2>/dev/null || true
elif [ -n "$WEB_GROUP_NAME" ] && [ "$(id -u)" -eq 0 ]; then
    install -m0640 -g "$WEB_GROUP_NAME" \
        "$SRC_DIR/etc/parental-control/web.toml.example" "$CONF_DIR/web.toml"
else
    install -m0640 "$SRC_DIR/etc/parental-control/web.toml.example" "$CONF_DIR/web.toml"
fi

if [ "$ROOT_INSTALL" -eq 1 ] && command -v systemctl >/dev/null 2>&1; then
    if systemctl daemon-reload; then
        echo "systemd units reloaded"
    else
        echo "warning: systemctl daemon-reload failed; run it manually" >&2
    fi
fi

install -Dm0644 "$SRC_DIR/share/doc/parental-control/README.md" "$DOC_DIR/README.md"
if [ -e "$SRC_DIR/share/doc/parental-control/SECURITY.md" ]; then
    install -Dm0644 "$SRC_DIR/share/doc/parental-control/SECURITY.md" "$DOC_DIR/SECURITY.md"
fi
if [ -e "$SRC_DIR/share/doc/parental-control/STATUS.md" ]; then
    install -Dm0644 "$SRC_DIR/share/doc/parental-control/STATUS.md" "$DOC_DIR/STATUS.md"
fi
if [ -e "$SRC_DIR/share/doc/parental-control/CHANGELOG.md" ]; then
    install -Dm0644 "$SRC_DIR/share/doc/parental-control/CHANGELOG.md" "$DOC_DIR/CHANGELOG.md"
fi

install -d -m0700 "$STATE_DIR"
install -d -m0755 "$RUNTIME_DIR"

echo "Installed Parental Control $VERSION"
echo "  binaries:   $PREFIX/bin/pcd, $PREFIX/bin/pcweb"
echo "  PAM module: $PAM_DIR/pam_parentalcontrol.so"
if [ "$PAM_ENABLED" -eq 1 ]; then
    echo "  PAM rule:   /etc/pam.d/parental-control (active, $PAM_METHOD)"
else
    echo "  PAM rule:   /etc/pam.d/parental-control (inactive)"
fi
echo "  units:      $SYSTEMD_DIR/parental-control*.service"
echo "  config:     /etc/parental-control/{config,web}.toml"
echo "  docs:       /usr/share/doc/parental-control"

if [ -f "$CONF_DIR/config.toml" ] && grep -q 'REPLACE_WITH_A_REAL_BCRYPT_HASH' "$CONF_DIR/config.toml" 2>/dev/null; then
    echo
    echo "WARNING: password_hash is still the example placeholder."
    echo "         Set it before starting pcd, or the daemon will refuse to start."
fi

if [ "$ROOT_INSTALL" -eq 1 ]; then
    if [ "$PAM_ENABLED" -eq 1 ]; then
        PAM_ADVICE="  5. PAM login checks are enabled. Verify with: $PREFIX/bin/pcd -check-pam
     Keep a root TTY open.
     Recovery: sudo pam-auth-update --disable parental-control  (if available),
     or remove '@include parental-control' from /etc/pam.d/common-account,
     and from any /etc/pam.d/*-autologin file this run changed."
    else
        PAM_ADVICE="  5. Only then wire the PAM hook (or rerun with --enable-pam):
       sudo $PREFIX/bin/pcd -check-pam   # shows what is still missing
       echo '@include parental-control' | sudo tee -a /etc/pam.d/common-account
     Keep a root TTY open; see /usr/share/doc/parental-control/README.md."
    fi
    cat <<EOF

Next steps:
  1. Set the admin password, exactly as shown in the example config:
       printf '%s\\n' 'your-password' | $PREFIX/bin/pcd -hash-password
     Put the printed hash in /etc/parental-control/config.toml as:
       password_hash = "<hash>"
  2. Review /etc/parental-control/web.toml (default: 127.0.0.1:8090).
  3. Start the services (units were already reloaded):
       systemctl enable --now parental-control parental-control-web
  4. Open http://127.0.0.1:8090 and add the child account.
$PAM_ADVICE
EOF
else
    echo
    echo "Staged installation under $DESTDIR (no user or service changes)."
fi
