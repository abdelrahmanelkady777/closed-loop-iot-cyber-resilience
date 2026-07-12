#!/usr/bin/env bash
set -euo pipefail

IMAGE="${IMAGE:-bookworm-lab}"
CONTAINER_NAME="${CONTAINER_NAME:-web_server_1}"

docker rm -f "$CONTAINER_NAME" 2>/dev/null || true

docker run -d \
  --name "$CONTAINER_NAME" \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  -p 8080:80 \
  -p 8443:443 \
  -p 1886:1883 \
  -p 2224:22 \
  -p 2121:21 \
  -p 2323:23 \
  -p 3307:3306 \
  -p 8554:8554 \
  -p 554:554 \
  -p 6379:6379 \
  -p 161:161/udp \
  -p 1900:1900/udp \
  -p 9993:9993/udp \
  "$IMAGE"

echo "Started $CONTAINER_NAME from $IMAGE"
echo "Authorize the joined member in ZeroTier Central before overlay testing."
