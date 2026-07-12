#!/usr/bin/env bash
set -euo pipefail

# Multi-service Debian Bookworm vulnerable-node startup from the implementation
# notes. Run only inside the isolated project cyber range.
mkdir -p /run/mosquitto
chown mosquitto:mosquitto /run/mosquitto

mosquitto -c /etc/mosquitto/mosquitto.conf -d
apachectl start
vsftpd /etc/vsftpd.conf &
redis-server /etc/redis/redis.conf &
snmpd -f &
telnetd &
miniupnpd -f /etc/miniupnpd/miniupnpd.conf &

while true; do
  printf 'RTSP/1.0 200 OK\r\nServer: IP Camera\r\n\r\n' | nc -l -p 554
done &

python3 /opt/ssdp_server.py &
echo "All services started."
