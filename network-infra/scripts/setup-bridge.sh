#!/usr/bin/env bash
set -euo pipefail

# Defaults match the updated network documentation. Override for each VM:
#   INLINE_IFACE_A=eth1 INLINE_IFACE_B=eth2 ./setup-bridge.sh
INLINE_IFACE_A="${INLINE_IFACE_A:-ens4}"
INLINE_IFACE_B="${INLINE_IFACE_B:-ens5}"
BRIDGE_NAME="${BRIDGE_NAME:-br0}"

ip link set "$INLINE_IFACE_A" up
ip link set "$INLINE_IFACE_B" up
ip link add "$BRIDGE_NAME" type bridge 2>/dev/null || true
ip link set "$BRIDGE_NAME" up
ip link set "$INLINE_IFACE_A" master "$BRIDGE_NAME"
ip link set "$INLINE_IFACE_B" master "$BRIDGE_NAME"
ip link set "$INLINE_IFACE_A" up
ip link set "$INLINE_IFACE_B" up

bridge link
