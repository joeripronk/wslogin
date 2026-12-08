#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [[ -z "${SONAR_TOKEN:-}" ]]; then
  token_file="${XDG_DATA_HOME:-$HOME/.local/share}/wslogin/sonar-token"
  if [[ -f "$token_file" ]]; then
    export SONAR_TOKEN="$(cat "$token_file")"
  fi
fi

exec sonar-scanner "$@"
