#!/usr/bin/env bash
set -euo pipefail

# Generates the audit signing keypair on a source machine. The private key
# lives at the audit_sign_key path from the uploader configuration (the
# uploader signs every announce with it), and the public key is printed for
# the audit server admin to store as <hostname>/pubkeys/<keyid> under the
# receiver data directory. Run this once per host and once per key rotation:
# the audit server keeps every pubkey a chain references, so old signatures
# keep validating after a new key is added.
#
# Override defaults with environment variables, for example:
#   KEY_PATH=/srv/wslogin/audit-ed25519.pem KEY_GROUP=wslogin ./install-audit.sh

KEY_PATH="${KEY_PATH:-/etc/wslogin/audit-ed25519.pem}"
KEY_GROUP="${KEY_GROUP:-wslogin}"

SCRIPT_PATH="$(readlink -f "$0")"

if [[ "${EUID}" -ne 0 ]]; then
  exec sudo -- env KEY_PATH="$KEY_PATH" KEY_GROUP="$KEY_GROUP" \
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

echo "Generating ed25519 signing key $KEY_PATH"
install -d -o root -g "$KEY_GROUP" -m 0755 "$(dirname "$KEY_PATH")"
umask 077
openssl genpkey -algorithm ed25519 -out "$KEY_PATH"
chown root:"$KEY_GROUP" "$KEY_PATH"
chmod 0640 "$KEY_PATH"

KEYID="$(openssl pkey -in "$KEY_PATH" -pubout -outform DER \
  | sha256sum | cut -c1-16)"

echo
echo "Store this public key on the audit server as"
echo "  <audit_pubkey_dir>/$(hostname)/pubkeys/${KEYID}"
echo "so the uploader can sign with audit_enabled=true and"
echo "  audit_sign_key=${KEY_PATH}"
echo
openssl pkey -in "$KEY_PATH" -pubout
