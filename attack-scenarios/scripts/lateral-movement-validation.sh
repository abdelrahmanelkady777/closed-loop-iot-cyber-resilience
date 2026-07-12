#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

target="${1:?Usage: $0 <private-critical-server-ip>}"
require_lab_authorization
require_private_ipv4 "$target"
require_command nmap

run_dir="$(new_run_directory lateral-movement "$target")"
write_manifest "$run_dir" lateral-movement "$target"

nmap -sS -Pn -p 21,22,23,80,139,443,445,3306,5432,8080 \
  "$target" -oA "$run_dir/protected-service-probe"

echo "completed_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$run_dir/manifest.txt"
echo "Lateral-movement validation evidence written to $run_dir"
