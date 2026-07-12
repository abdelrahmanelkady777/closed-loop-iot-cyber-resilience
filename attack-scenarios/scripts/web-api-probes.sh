#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=common.sh
source "$SCRIPT_DIR/common.sh"

target="${1:?Usage: $0 <private-lab-target-ip> [port]}"
port="${2:-8080}"
require_lab_authorization
require_private_ipv4 "$target"
require_command curl

if ! [[ "$port" =~ ^[0-9]+$ ]] || ((port < 1 || port > 65535)); then
  echo "Port must be between 1 and 65535" >&2
  exit 2
fi

run_dir="$(new_run_directory web-api-probes "$target")"
write_manifest "$run_dir" web-api-probes "$target"

base_url="http://${target}:${port}"
for path in / /cgi-bin/ /admin /api /config; do
  safe_name="${path//\//_}"
  curl --silent --show-error --include --max-time 10 \
    "$base_url$path" > "$run_dir/http${safe_name:-_root}.txt" || true
done

echo "completed_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$run_dir/manifest.txt"
echo "Web/API evidence written to $run_dir"
