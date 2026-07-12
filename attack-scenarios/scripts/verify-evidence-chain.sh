#!/usr/bin/env bash
set -euo pipefail

run_dir="${1:?Usage: $0 <run-evidence-directory>}"
if [[ ! -d "$run_dir" ]]; then
  echo "Evidence directory not found: $run_dir" >&2
  exit 2
fi

if [[ ! -s "$run_dir/manifest.txt" ]]; then
  echo "Missing run manifest" >&2
  exit 1
fi

echo "Run evidence: $run_dir"
echo "T0 command manifest: present"
find "$run_dir" -maxdepth 1 -type f -printf '  %f\n' | sort

cat <<'EOF'

Collect and link the remaining evidence before marking the run complete:
  [ ] T1 raw Suricata/FortiGate/honeypot event
  [ ] T2 normalized Elasticsearch document
  [ ] T3 decision record
  [ ] T4 containment/response execution
  [ ] T5 recovery completion, when applicable
  [ ] T6 verified outcome
  [ ] T7 SQLite/Elasticsearch audit record
EOF
