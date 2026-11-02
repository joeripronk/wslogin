#!/usr/bin/env bash
set -euo pipefail

# Generates the audit signing keypair on a source machine and wires up what
# it can: this machine's uploader configuration gets audit_enabled and
# audit_sign_key (and the uploader service is restarted when it runs), and
# when the audit server runs on this machine (its receiver configuration
# exists) the public key is stored directly as
# <audit_pubkey_dir>/<hostname>/pubkeys/<keyid>. The server policy keys
# (audit_require_signature, receiver_require_hostkey, audit_api,
# audit_alert_command) stay for the audit server admin to flip once every
# source machine is onboarded. Run this once per host and once per key
# rotation: the audit server keeps every pubkey a chain references, so old
# signatures keep validating after a new key is added.
#
# Override defaults with environment variables, for example:
#   KEY_PATH=/srv/wslogin/audit-ed25519.pem KEY_GROUP=wslogin ./install-audit.sh

KEY_PATH="${KEY_PATH:-/etc/wslogin/audit-ed25519.pem}"
KEY_GROUP="${KEY_GROUP:-wslogin}"
CONFIG_FILE="${CONFIG_FILE:-/etc/wslogin/config.ini}"
AUDIT_CONFIG="${AUDIT_CONFIG:-/etc/wslogin/receiver.ini}"
AUDIT_APP_DIR="${AUDIT_APP_DIR:-/opt/wslogin-receiver}"
AUDIT_SERVICE_USER="${AUDIT_SERVICE_USER:-wslogin-upload}"
UPLOADER_SERVICE="${UPLOADER_SERVICE:-wslogin-uploader}"

SCRIPT_PATH="$(readlink -f "$0")"

if [[ "${EUID}" -ne 0 ]]; then
  exec sudo -- env KEY_PATH="$KEY_PATH" KEY_GROUP="$KEY_GROUP" \
    CONFIG_FILE="$CONFIG_FILE" AUDIT_CONFIG="$AUDIT_CONFIG" \
    AUDIT_APP_DIR="$AUDIT_APP_DIR" AUDIT_SERVICE_USER="$AUDIT_SERVICE_USER" \
    UPLOADER_SERVICE="$UPLOADER_SERVICE" \
    "$SCRIPT_PATH" "$@"
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "error: openssl is required" >&2
  exit 1
fi
if ! getent group "$KEY_GROUP" >/dev/null 2>&1; then
  echo "error: group $KEY_GROUP does not exist; the uploader reads the key through it" >&2
  exit 1
fi

if [[ "$KEY_PATH" != /* ]]; then
  echo "error: KEY_PATH must be absolute" >&2
  exit 1
fi

if [[ -e "$KEY_PATH" ]]; then
  echo "error: $KEY_PATH already exists; rotation means generating a new file and adding the new pubkey on the audit server" >&2
  exit 1
fi

# Read one key from the top-level section of an ini file (spaces around the
# separator and inline comments are allowed, like the ini parser the daemons
# use).
ini_get() {
  local file="$1" key="$2"
  awk -v key="$key" '
    {
      line = $0
      sub(/^[[:space:]]+/, "", line)
      if (substr(line, 1, 1) == "[") exit
      if (line ~ ("^" key "[[:space:]]*=")) {
        sub(/^[^=]*=[[:space:]]*/, "", line)
        sub(/[[:space:]]*;.*$/, "", line)
        sub(/[[:space:]]+$/, "", line)
        print line
        exit
      }
    }
  ' "$file"
}

# Set one key in the top-level section of an ini file: replace the live or
# commented line for this key, otherwise insert before the first section
# header (or append when there is none). Preserves owner and mode.
ini_set() {
  local file="$1" key="$2" value="$3" owner mode
  owner="$(stat -c '%u:%g' "$file")"
  mode="$(stat -c '%a' "$file")"
  awk -v key="$key" -v value="$value" '
    BEGIN { top = 1; done = 0; inserted = 0 }
    {
      if (top && ($0 ~ ("^[[:space:]]*" key "[[:space:]]*=") \
          || $0 ~ ("^[;#][[:space:]]*" key "[[:space:]]*="))) {
        print key "=" value
        done = 1
        next
      }
      if ($0 ~ "^[[:space:]]*\\[") {
        if (top && !done && !inserted) { print key "=" value; inserted = 1 }
        top = 0
      }
      print
    }
    END { if (!done && !inserted) print key "=" value }
  ' "$file" > "$file.tmp.$$"
  mv "$file.tmp.$$" "$file"
  chown "$owner" "$file"
  chmod "$mode" "$file"
}

echo "Generating ed25519 signing key $KEY_PATH"
install -d -o root -g "$KEY_GROUP" -m 0755 "$(dirname "$KEY_PATH")"
umask 077
openssl genpkey -algorithm ed25519 -out "$KEY_PATH"
chown root:"$KEY_GROUP" "$KEY_PATH"
chmod 0640 "$KEY_PATH"

KEYID="$(openssl pkey -in "$KEY_PATH" -pubout -outform DER \
  | sha256sum | cut -c1-16)"
PUBKEY="$(openssl pkey -in "$KEY_PATH" -pubout)"

if [[ -f "$CONFIG_FILE" ]]; then
  echo "Configuring $CONFIG_FILE"
  ini_set "$CONFIG_FILE" audit_enabled true
  ini_set "$CONFIG_FILE" audit_sign_key "$KEY_PATH"
else
  echo "No uploader configuration at $CONFIG_FILE; set there"
  echo "  audit_enabled=true"
  echo "  audit_sign_key=$KEY_PATH"
fi

if [[ -f "$AUDIT_CONFIG" ]]; then
  PUBKEY_DIR="$(ini_get "$AUDIT_CONFIG" audit_pubkey_dir)"
  if [[ -z "$PUBKEY_DIR" ]]; then
    PUBKEY_DIR="$(ini_get "$AUDIT_CONFIG" receiver_data_dir)"
  fi
  if [[ -z "$PUBKEY_DIR" ]]; then
    PUBKEY_DIR="$AUDIT_APP_DIR/uploads"
  fi
  if [[ "$PUBKEY_DIR" != /* ]]; then
    PUBKEY_DIR="$AUDIT_APP_DIR/$PUBKEY_DIR"
  fi
  HOSTDIR="$PUBKEY_DIR/$(hostname)"
  KEY_FILE="$HOSTDIR/pubkeys/$KEYID"
  if [[ -e "$KEY_FILE" ]]; then
    echo "Public key already registered at $KEY_FILE"
  else
    echo "Registering public key $KEY_FILE"
    if [[ ! -d "$PUBKEY_DIR" ]]; then
      mkdir -p "$PUBKEY_DIR"
      chown "$AUDIT_SERVICE_USER":"$AUDIT_SERVICE_USER" "$PUBKEY_DIR"
      chmod 0750 "$PUBKEY_DIR"
    fi
    if [[ ! -d "$HOSTDIR" ]]; then
      mkdir -p "$HOSTDIR"
      chown "$AUDIT_SERVICE_USER":"$AUDIT_SERVICE_USER" "$HOSTDIR"
      chmod 0750 "$HOSTDIR"
    fi
    install -d -o root -g "$AUDIT_SERVICE_USER" -m 0750 "$HOSTDIR/pubkeys"
    printf '%s\n' "$PUBKEY" > "$KEY_FILE"
    chown "root:$AUDIT_SERVICE_USER" "$KEY_FILE"
    chmod 0644 "$KEY_FILE"
  fi
  echo "The audit server reads pubkeys live; its policy keys"
  echo "(audit_require_signature, receiver_require_hostkey, audit_api,"
  echo "audit_alert_command) stay for the admin."
else
  echo
  echo "Store this public key on the audit server as"
  echo "  <audit_pubkey_dir>/$(hostname)/pubkeys/$KEYID"
  echo
  printf '%s\n' "$PUBKEY"
fi

if [[ -f "$CONFIG_FILE" ]] && systemctl is-active --quiet "$UPLOADER_SERVICE.service"; then
  echo "Restarting $UPLOADER_SERVICE.service"
  systemctl restart "$UPLOADER_SERVICE.service"
fi
