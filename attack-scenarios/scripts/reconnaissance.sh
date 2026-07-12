#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

target="${1:?Usage: $0 <private-lab-target-ip>}"
require_lab_authorization
require_private_ipv4 "$target"
require_command nmap

run_dir="$(new_run_directory reconnaissance "$target")"
write_manifest "$run_dir" reconnaissance "$target"

nmap -sS -Pn -p 21,22,23,80,443,1883,2121,2222,2323,3306,8080 \
  "$target" -oA "$run_dir/syn-service-scan"
nmap -A -Pn -p 2222,2323,1883,8080 \
  "$target" -oA "$run_dir/service-enumeration"

echo "completed_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$run_dir/manifest.txt"
echo "Reconnaissance evidence written to $run_dir"
