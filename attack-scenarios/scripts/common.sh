#!/usr/bin/env bash
set -euo pipefail

require_lab_authorization() {
  if [[ "${LAB_AUTHORIZED:-}" != "yes" ]]; then
    echo "Refusing to run. Set LAB_AUTHORIZED=yes only inside the isolated project lab." >&2
    exit 2
  fi
}

require_private_ipv4() {
  local target="$1"
  python3 - "$target" <<'PY'
import ipaddress
import sys

try:
    address = ipaddress.ip_address(sys.argv[1])
except ValueError:
    raise SystemExit("Target must be a literal IPv4 address")

allowed = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
if address.version != 4 or not any(address in network for network in allowed):
    raise SystemExit("Target must be an RFC 1918 private IPv4 address")
PY
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Required command not found: $1" >&2
    exit 3
  }
}

new_run_directory() {
  local scenario="$1"
  local target="$2"
  local stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local directory="${EVIDENCE_ROOT:-evidence}/${stamp}_${scenario}_${target//./-}"
  mkdir -p "$directory"
  printf '%s\n' "$directory"
}

write_manifest() {
  local directory="$1"
  local scenario="$2"
  local target="$3"
  {
    echo "scenario=$scenario"
    echo "target=$target"
    echo "started_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "operator=${USER:-unknown}"
    echo "authorization=LAB_AUTHORIZED"
  } > "$directory/manifest.txt"
}
