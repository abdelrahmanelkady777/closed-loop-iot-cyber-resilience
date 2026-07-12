# Individual Contribution Scope

This repository is intentionally centered on the implementation completed by **Abdelrahman Elkady**. It documents the broader Observer closed loop only where that context is necessary to explain how these components exchange evidence and response signals.

## Primary implementation contribution

### Network infrastructure

- Designed and deployed the segmented EVE-NG cyber range.
- Integrated a perimeter FortiGate and a separate internal FortiGate; these devices are **not** an HA pair.
- Connected the firewall boundaries through two inline Linux inspection nodes with a Cisco vIOS router between them.
- Implemented the routing, subnet separation, attacker path, protected-server path, management connectivity, and VLAN-based containment design, including quarantine VLAN 99 in the project architecture.
- Integrated FortiGate telemetry and the network enforcement points used by the response workflow.
- Preserved the final Cisco, FortiGate, host-routing, bridge, persistence, and verification configurations under `network-infra/`.

### Visibility layer

- Deployed Suricata and Filebeat on both inline Linux inspection nodes.
- Separated the two Suricata feeds at Logstash inputs `5044` and `5045`.
- Integrated Filebeat, Logstash, Elasticsearch, and Kibana for collection, normalization, indexing, search, visualization, and evidence preservation.
- Integrated FortiGate TCP syslog on `5514` and self-healing JSON events on `5000`.
- Consolidated the final lab Suricata ruleset around the observed reconnaissance signatures and the documented attack-lifecycle rules.

### Vulnerable container environment

- Created and provisioned Debian 12 Bookworm-based vulnerable IoT containers.
- Configured intentionally exposed HTTP, SSH, Telnet, FTP, MQTT, Redis, MariaDB, SNMP, SSDP/UPnP, and RTSP-style services documented in the implementation notes.
- Built the supporting container/honeypot environment used to generate reproducible benign and malicious telemetry.
- Configured container networking, state preservation, service startup, and ZeroTier access where required.
- Added runnable single-container shell/Compose definitions from the documented runtime state; the missing original image Dockerfile is not claimed.

### On-device self-healing

- Implemented and documented the Python self-healing agents for SHA-256 file integrity monitoring and restoration, credential rotation, CVE scanning and bounded remediation decisions, process validation/whitelisting, service recovery, brute-force monitoring, structured telemetry, and SQLite audit logging.
- Implemented verification and safe-escalation behavior rather than treating action execution alone as success.
- Recovered the exact runtime SQLite table schemas and externalized the supplied policy defaults into code-backed JSON configuration without committing live databases or credentials.

### Red-team execution for evaluation data

- Executed controlled reconnaissance, brute-force, web/API probing, C2-like traffic, DoS, lateral-movement, service-failure, file-tampering, suspicious-process, and CVE-handling scenarios inside the isolated cyber range.
- Collected the T0-T7 evidence chain used for evaluation: trigger, raw detection, enrichment, decision, action, recovery, verification, and audit.

## Other project components

The deterministic SOAR engine and SOARGanism V5 AI-SOAR layer are summarized for integration context and for faithful reporting of whole-project results. This repository does not claim those subsystems as Abdelrahman Elkady's individual implementation contribution.
