#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/wslogin}"
SERVICE="${SERVICE:-wslogin}"
RUN_USER="${RUN_USER:-wslogin}"
CONFIG_FILE="${CONFIG_FILE:-/etc/wslogin/config.ini}"
SCRIPT_PATH="$(readlink -f "$0")"
SOURCE_DIR="$(dirname "$SCRIPT_PATH")"

if [[ "${EUID}" -ne 0 ]]; then
  exec sudo -- "$SCRIPT_PATH" "$@"
fi

if [[ ! -d "$SOURCE_DIR/.git" ]]; then
  echo "error: $SOURCE_DIR is not a git checkout" >&2
  exit 1
fi

for cmd in rsync npm node; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: $cmd is required" >&2
    exit 1
  fi
done

echo "Deploying $SOURCE_DIR to $APP_DIR"
mkdir -p "$APP_DIR"

if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  echo "Creating system user $RUN_USER"
  useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$RUN_USER"
fi
RUN_GROUP="$(id -gn "$RUN_USER")"

# termd registry base; termd-bridge.js creates the per-user socket dirs
# below it. Create the base here so a fresh install does not fail on the
# chmod below; only the base is chowned, the per-user dirs below belong to
# their users.
mkdir -p /run/wslogin/termd
chown "$RUN_USER":"$RUN_GROUP" /run/wslogin /run/wslogin/termd
chmod 755 /run/wslogin /run/wslogin/termd
if ! grep -qsw /run/wslogin /etc/tmpfiles.d/wslogin.conf 2>/dev/null; then
  echo "Installing /etc/tmpfiles.d/wslogin.conf"
  printf 'd /run/wslogin 0755 %s %s\n' "$RUN_USER" "$RUN_GROUP" > /etc/tmpfiles.d/wslogin.conf
fi
if command -v setfacl >/dev/null 2>&1; then
  # default ACLs so user-owned socket directories and the daemon sockets
  # inside them stay accessible for the service user (see termd-bridge.js);
  # the x bit is required for the service user to traverse into the
  # user-owned socket directories
  setfacl -d -m "u:$RUN_USER:rwx" -d -m 'm::rwx' /run/wslogin/termd
else
  echo "warning: setfacl not installed, wslogin cannot reach the daemon sockets" >&2
fi

if getent group shadow >/dev/null 2>&1; then
  if ! id -nG "$RUN_USER" | tr ' ' '\n' | grep -qx shadow; then
    echo "Adding $RUN_USER to the shadow group (PAM password login)"
    usermod -aG shadow "$RUN_USER"
  fi
fi

# sudo-rs (Ubuntu >= 25.10) ignores the !root exclusion, so the deny for
# root must be a later, password-only rule (last match wins).
SUDOERS="/etc/sudoers.d/$RUN_USER"
SUDOERS_RULE="$RUN_USER ALL=(ALL:!root) NOPASSWD: ALL"
SUDOERS_DENY="$RUN_USER ALL=(root) ALL"
if [[ ! -e "$SUDOERS" ]] || ! grep -qxF "$SUDOERS_DENY" "$SUDOERS" 2>/dev/null; then
  echo "Installing $SUDOERS"
  TMP_SUDOERS="$(mktemp)"
  printf '%s\n%s\n' "$SUDOERS_RULE" "$SUDOERS_DENY" > "$TMP_SUDOERS"
  visudo -cf "$TMP_SUDOERS" >/dev/null
  install -o root -g root -m 0440 "$TMP_SUDOERS" "$SUDOERS"
  rm -f "$TMP_SUDOERS"
fi

if [[ "$SOURCE_DIR" != "$APP_DIR" ]]; then
  rsync -a --delete --chown="$RUN_USER":"$RUN_GROUP" \
    --exclude='.git/' \
    --include='*.example.ini' \
    --exclude='node_modules/' \
    --exclude='sessions/' \
    --exclude='cookies/' \
    --exclude='ssl/' \
    --exclude='*.key' \
    --exclude='*.crt' \
    --exclude='*.cert' \
    --exclude='*.pem' \
    --exclude='playback-cache/' \
    --exclude='*.ini' \
    --exclude='*.swp' \
    --exclude='*.swo' \
    --exclude='*~' \
    "$SOURCE_DIR/" "$APP_DIR/"
fi

echo "Installing dependencies"
(cd "$APP_DIR" && npm install --omit=dev --no-audit --no-fund --legacy-peer-deps)

echo "Handing $APP_DIR to $RUN_USER"
chown -R "$RUN_USER":"$RUN_GROUP" "$APP_DIR"

# setuid helper for per-user commands (see wslogin-run.c): only root can
# become the session user; the helper drops privileges and execs the
# command directly, without sudo's forked parent in the process list.
# Built after the chown so it keeps root ownership and the setuid bit.
# wslogin-server falls back to sudo -u when it is not installed.
if command -v gcc >/dev/null 2>&1; then
  echo "Building setuid helper wslogin-run"
  gcc -O2 -Wall -DWSLOGIN_RUN_CALLER="\"$RUN_USER\"" \
    -o "$APP_DIR/wslogin-run.new" "$APP_DIR/wslogin-run.c"
  chown root:root "$APP_DIR/wslogin-run.new"
  chmod 4755 "$APP_DIR/wslogin-run.new"
  mv -f "$APP_DIR/wslogin-run.new" "$APP_DIR/wslogin-run"
else
  echo "warning: gcc not found, wslogin-run helper not built; per-user commands fall back to sudo" >&2
fi

if [[ -r "${AUTH_CONF:-/etc/apache2/auth.conf}" ]]; then
  AUTH_INI="${AUTH_INI:-/etc/wslogin/auth.ini}" "$APP_DIR/sync-auth-conf.sh"
fi

# ini_value <section> <key>: read a value from $CONFIG_FILE. An empty
# section selects the top-level keys before the first [section] header.
ini_value() {
  awk -v section="$1" -v key="$2" '
    BEGIN { active = (section == "") }
    /^[[:space:]]*[#;]/ { next }
    /^[[:space:]]*\[/ {
      name = $0
      sub(/^[[:space:]]*\[/, "", name)
      sub(/\].*$/, "", name)
      active = (section != "" && name == section)
      next
    }
    active {
      eq = index($0, "=")
      if (eq == 0) next
      k = substr($0, 1, eq - 1)
      sub(/^[[:space:]]*/, "", k)
      sub(/[[:space:]]*$/, "", k)
      if (k != key) next
      v = substr($0, eq + 1)
      sub(/^[[:space:]]*/, "", v)
      sub(/[[:space:]]*$/, "", v)
      gsub(/^"|"$/, "", v)
      print v
      exit
    }' "$CONFIG_FILE"
}

# Local-session cookie dir. The root start path created this (mode 1777)
# before dropping privileges; systemd now starts the daemon directly as
# $RUN_USER, so create/normalize it here or cookie logins silently fall
# back to password auth. Relative paths are resolved against $APP_DIR,
# matching the unit's WorkingDirectory.
COOKIE_DIR=""
if [[ -r "$CONFIG_FILE" ]]; then
  COOKIE_DIR="$(ini_value "" cookie_dir)"
fi
if [[ -n "$COOKIE_DIR" ]]; then
  case "$COOKIE_DIR" in
    /*) ;;
    *) COOKIE_DIR="$APP_DIR/$COOKIE_DIR" ;;
  esac
  echo "Preparing cookie dir $COOKIE_DIR"
  mkdir -p "$COOKIE_DIR"
  chown "$RUN_USER":"$RUN_GROUP" "$COOKIE_DIR"
  # cookie files are written by the session users, not the service user
  chmod 1777 "$COOKIE_DIR"
fi

# The unit now starts the daemon directly as $RUN_USER (no root phase), so
# the config and any explicitly configured TLS key/cert must be readable by
# that user. Warn instead of changing permissions on admin-managed files.
service_can_read() {
  local file="$1"
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$RUN_USER" -- test -r "$file"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "$RUN_USER" -- test -r "$file"
  else
    return 0
  fi
}
readable_hint() {
  echo "  fix: chgrp '$RUN_GROUP' '$1' && chmod 640 '$1'" >&2
}
if ! service_can_read "$CONFIG_FILE"; then
  echo "warning: $RUN_USER cannot read $CONFIG_FILE; the service will fail at startup" >&2
  readable_hint "$CONFIG_FILE"
fi
https_active="$(ini_value https active)"
if [[ -z "$https_active" ]]; then
  https_active="$(ini_value https enabled)"
fi
if [[ -z "$https_active" ]]; then
  if [[ -n "$(ini_value https key)" && -n "$(ini_value https cert)" ]]; then
    https_active=1
  else
    https_active=0
  fi
fi
case "$(printf '%s' "$https_active" | tr '[:upper:]' '[:lower:]')" in
  1|true|yes|on)
    for ssl_name in key cert; do
      ssl_file="$(ini_value https "$ssl_name")"
      [[ -n "$ssl_file" ]] || continue
      case "$ssl_file" in
        /*) ;;
        *) ssl_file="$APP_DIR/$ssl_file" ;;
      esac
      if ! service_can_read "$ssl_file"; then
        echo "warning: $RUN_USER cannot read ssl $ssl_name $ssl_file; https will fail at startup" >&2
        readable_hint "$ssl_file"
      fi
    done
    ;;
esac

# command-line client: symlink so node resolves its requires from $APP_DIR
echo "Installing wslogin command in /usr/local/bin"
chmod 0755 "$APP_DIR/wslogin-cli.js"
ln -sf "$APP_DIR/wslogin-cli.js" /usr/local/bin/wslogin

if [[ ! -e /etc/pam.d/wslogin ]]; then
  echo "Installing /etc/pam.d/wslogin from wslogin.pam.example"
  cp "$APP_DIR/wslogin.pam.example" /etc/pam.d/wslogin
fi

NODE_BIN="$(command -v node)"

echo "Installing systemd service ${SERVICE}.service"
cat > "/etc/systemd/system/${SERVICE}.service" <<UNIT
[Unit]
Description=wslogin terminal session server
Documentation=file://$APP_DIR/config.example.ini
After=network-online.target
Wants=network-online.target

[Service]
# Run the service directly as the session user: the sudo handover in
# wslogin-server.js only fires when root starts the server, so the systemd
# main process is the daemon itself and Type=exec tracks it without a
# PIDFile. (Type=forking could not: the handover detaches the daemon with
# setsid and the root launcher exits before the daemon appears in the unit
# cgroup, so systemd considered the service stopped and left the daemon
# untracked.) KillMode=process: reattachable termd session daemons and
# their shells live in the unit cgroup and must survive a server restart.
# This also means systemctl stop/disable leaves them running; stop the
# whole cgroup explicitly (systemctl kill --kill-whom=all ${SERVICE}) if
# that is not wanted. KillMode=mixed cannot be used: a restart is a stop
# plus a start, so mixed would kill the session daemons there too.
Type=exec
User=$RUN_USER
KillMode=process
WorkingDirectory=$APP_DIR
Environment=WSLOGIN_CONFIG=$CONFIG_FILE
Environment=NODE_ENV=production
ExecStart=$NODE_BIN $APP_DIR/wslogin-server.js
Restart=on-failure
RestartSec=2
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
chmod 0644 "/etc/systemd/system/${SERVICE}.service"

# Node 22's libuv io_uring backend deadlocks spawnSync on kernel >= 7
# (the event loop freezes on a zombie child), which hangs session
# creation; disable io_uring for the server via a drop-in (it applies
# directly now that the daemon runs under systemd; the sudo handover on a
# root start re-passes this variable explicitly).
DROPIN_DIR="/etc/systemd/system/${SERVICE}.service.d"
if [[ ! -e "$DROPIN_DIR/io_uring.conf" ]]; then
  echo "Installing $DROPIN_DIR/io_uring.conf (UV_USE_IO_URING=0)"
  mkdir -p "$DROPIN_DIR"
  printf '[Service]\nEnvironment=UV_USE_IO_URING=0\n' > "$DROPIN_DIR/io_uring.conf"
fi

# Daemons started before this unit (or outside systemd) survived unit
# restarts and kept holding the port, failing the new instance with
# EADDRINUSE. Kill leftovers before the first tracked start.
LEFTOVER_PIDS="$(pgrep -x wslogin || true)"
if [[ -n "$LEFTOVER_PIDS" ]]; then
  echo "Stopping leftover ${SERVICE} server processes: $(echo "$LEFTOVER_PIDS" | tr '\n' ' ')"
  kill $LEFTOVER_PIDS 2>/dev/null || true
  sleep 1
fi

echo "Restarting ${SERVICE}.service"
systemctl daemon-reload
systemctl enable "${SERVICE}.service" >/dev/null 2>&1 || true
systemctl restart "${SERVICE}.service"
systemctl --no-pager --lines=0 status "${SERVICE}.service"

echo "Deployment complete"
