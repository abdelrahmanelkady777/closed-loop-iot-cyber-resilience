#!/usr/bin/env bash
set -euo pipefail

# Persistent ELK-side pnet1/ZeroTier routing from the updated lab configuration.
ZT_INTERFACE="${ZT_INTERFACE:-ztyxaryqv3}"

sleep 10
ip addr add 10.0.6.254/24 dev pnet1 2>/dev/null || true
ip link set pnet1 up
sysctl -w net.ipv4.ip_forward=1
ip route replace 10.0.0.0/16 via 10.0.6.1 dev pnet1
ip route replace 10.0.7.0/24 via 10.0.6.1 dev pnet1
ip route replace 10.0.8.0/24 via 10.0.6.1 dev pnet1

iptables -t nat -F POSTROUTING
iptables -F FORWARD
iptables -t nat -A POSTROUTING -s 10.0.0.0/16 -o "$ZT_INTERFACE" -j MASQUERADE
iptables -A FORWARD -i pnet1 -o "$ZT_INTERFACE" -j ACCEPT
iptables -A FORWARD -i "$ZT_INTERFACE" -o pnet1 -j ACCEPT
iptables -P FORWARD ACCEPT

echo "ELK pnet1 network setup complete"
