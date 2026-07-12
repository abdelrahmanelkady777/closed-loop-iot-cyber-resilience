#!/usr/bin/env bash
set -euo pipefail

# Persistent EVE-NG pnet0/ZeroTier routing from the updated lab configuration.
ZT_INTERFACE="${ZT_INTERFACE:-ztaaghnztk}"

sleep 10
ip addr add 10.0.10.254/24 dev pnet0 2>/dev/null || true
ip link set pnet0 up
sysctl -w net.ipv4.ip_forward=1
ip route replace 10.0.0.0/16 via 10.0.10.1 dev pnet0

iptables -t nat -F POSTROUTING
iptables -F FORWARD
iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o "$ZT_INTERFACE" -j MASQUERADE
iptables -A FORWARD -i pnet0 -o "$ZT_INTERFACE" -j ACCEPT
iptables -A FORWARD -i "$ZT_INTERFACE" -o pnet0 -j ACCEPT
iptables -P FORWARD ACCEPT

echo "EVE pnet0 network setup complete"
