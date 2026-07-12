#!/usr/bin/env bash
set -euo pipefail

LOGSTASH_HOST="${LOGSTASH_HOST:-192.168.193.157}"

echo "== Local interfaces and routes =="
ip -br addr
ip route

echo "== Gateway and protected-path probes =="
for target in 192.168.1.1 10.0.0.1 10.0.5.2 10.0.7.1 10.0.7.2; do
  ping -c 1 -W 2 "$target" || true
done

echo "== Logstash listener reachability =="
for port in 5044 5045 5514; do
  nc -vz -w 2 "$LOGSTASH_HOST" "$port" || true
done

echo "== Inline bridge state, if present =="
bridge link || true

echo "Verification probes completed; review failures against the node's role."
