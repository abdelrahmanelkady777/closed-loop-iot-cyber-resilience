# Vulnerable IoT Container Testbed

## Purpose

The container layer supplies reproducible IoT-like endpoints that can be
scanned, compromised, monitored, healed, and reset between controlled runs.
The implementation notes describe a Debian 12 Bookworm multi-service node and
the final report also shows a broader Cowrie/MQTT/FTP/HTTP/sensor/Nginx
honeypot suite.

![Running Docker containers from the final project documentation](../screenshots/containers/running-containers.jpg)

![Honeypot security-event dashboard](../screenshots/containers/honeypot-dashboard.jpg)

## Source-backed runnable artifacts

| File | Purpose |
|---|---|
| [`scripts/run-vulnerable-container.sh`](scripts/run-vulnerable-container.sh) | Valid shell translation of the documented `docker run` command |
| [`docker-compose.yml`](docker-compose.yml) | Compose translation using the same image, ports, capability, and TUN device |
| [`scripts/start-services.sh`](scripts/start-services.sh) | Starts the documented Mosquitto, Apache, vsftpd, Redis, SNMP, Telnet, UPnP, RTSP-banner, and SSDP services |

Both runtime definitions expect an already provisioned image called
`bookworm-lab`. The original Dockerfile was not present in the supplied
implementation bundle, so the repository does not claim byte-for-byte image
reconstruction from a public base image.

## Documented attack surface

| Internal port | Host mapping | Service | Intended weakness |
|---:|---:|---|---|
| 21 | 2121 | vsftpd | Anonymous FTP upload |
| 22 | 2224 | SSH | Default credentials in the isolated lab |
| 23 | 2323 | Telnet | Weak/plaintext legacy access |
| 80 | 8080 | Apache HTTP | Unauthenticated command-execution endpoint |
| 443 | 8443 | Apache HTTPS | TLS-enabled web surface |
| 1883 | 1886 | Mosquitto MQTT | Open broker |
| 3306 | 3307 | MariaDB/MySQL | Weak root authentication in the lab image |
| 6379 | 6379 | Redis | No authentication in the vulnerable baseline |
| 161/UDP | 161/UDP | SNMP | `public` community for fingerprinting |
| 1900/UDP | 1900/UDP | UPnP/SSDP | Unauthenticated discovery |
| 554/8554 | 554/8554 | RTSP-like camera service | Exposed banner/stream surface |
| 9993/UDP | 9993/UDP | ZeroTier | Overlay control path |

The HTTP endpoint described in the implementation notes intentionally passes a
request parameter to the operating-system shell. It must exist only in the
isolated cyber range.

## Run, initialize, and checkpoint

```bash
cd container-testbed
sudo ./scripts/run-vulnerable-container.sh

docker cp scripts/start-services.sh web_server_1:/start-services.sh
docker exec web_server_1 chmod +x /start-services.sh
docker exec web_server_1 /start-services.sh

# Join only the private project overlay, then authorize the member centrally.
docker exec -it web_server_1 zerotier-cli join <NETWORK_ID>

# Preserve the trusted provisioned state.
docker commit web_server_1 bookworm-lab-v2
```

The same runtime mapping can be started with:

```bash
docker compose up -d
```

## Verification and evidence

```bash
docker inspect web_server_1
docker exec web_server_1 ss -tulnp
docker image inspect bookworm-lab-v2
zerotier-cli listnetworks

nmap -sV -p21,22,23,80,1886,2121,2323,3307,6379,161,1900,554 <target-ip>
curl "http://<target-ip>:8080/cmd.php?cmd=id"
mosquitto_sub -h <target-ip> -t '#'
redis-cli -h <target-ip> PING
```

Capture `docker inspect`, the listening-service output, image checkpoint, and
ZeroTier authorization/managed route as live evidence. The supplied documents
contain the commands and expected state, but not those four exact screenshots.

## Reset discipline

1. Start from the clean committed image.
2. Initialize the self-healing baseline only after all expected services and
   configuration files are in their trusted state.
3. Run one controlled scenario.
4. Preserve T0-T7 logs and database/audit exports.
5. Remove transient firewall rules, credentials, files, and processes.
6. Restore the clean checkpoint before the next run.

## Safety

This image is intentionally insecure. Never expose its ports or ZeroTier member
to a production network or the public Internet.
