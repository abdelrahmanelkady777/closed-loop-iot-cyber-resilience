#!/usr/bin/env bash
set -euo pipefail

INTERFACE="${INTERFACE:-eth0}"

ip addr flush dev "$INTERFACE"
ip addr add 10.0.7.2/24 dev "$INTERFACE"
ip link set "$INTERFACE" up
ip route replace default via 10.0.7.1 dev "$INTERFACE"
ip route replace 10.0.0.0/16 via 10.0.7.1 dev "$INTERFACE"

ip -br addr show "$INTERFACE"
ip route
