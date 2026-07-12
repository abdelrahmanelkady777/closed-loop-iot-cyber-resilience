# Visibility Layer: Dual Suricata, Filebeat, and ELK

## Role

The visibility layer converts packets and distributed device/firewall events into source-identifiable, normalized, searchable evidence. Both inline Linux machines run **Suricata v6.0.13** and **Filebeat v8.9.0**. Their feeds remain distinct during ingestion so the same activity can be located relative to the router and firewall boundaries.

```mermaid
flowchart LR
    S1["Suricata 1<br/>EVE JSON"] -->|"Filebeat :5044"| L["Logstash 8.9.0"]
    S2["Suricata 2<br/>EVE JSON"] -->|"Filebeat :5045"| L
    FG["FortiGate telemetry"] -->|"reliable TCP syslog :5514"| L
    SH["Self-healing JSON"] -->|"TCP JSON :5000"| L
    HP["Host / honeypot logs"] -->|"Filebeat :5044"| L
    L --> E["Elasticsearch 8.9.0"]
    E --> K["Kibana 8.9.0"]
    E --> D["Decision layers"]
```

![Log processing and evidence pipeline](../screenshots/visibility/log-processing-flow.jpg)

## Collection points

| Source | Transport/input | Evidence |
|---|---|---|
| Suricata 1 | Filebeat → Logstash `5044` | Attacker/perimeter-to-core alerts and EVE JSON |
| Suricata 2 | Filebeat → Logstash `5045` | Core/protected-side alerts and EVE JSON |
| FortiGate 1 and 2 | Reliable TCP syslog → Logstash `5514` | Policy, interface, action, service, byte, and anomaly context |
| Self-healing agents | TCP JSON → Logstash `5000` | Detection, action, recovery, verification, and audit events |
| Honeypot/device logs | Filebeat → Logstash `5044` | Authentication, command, MQTT, HTTP, FTP, and device events |

The dedicated `5045` input is important: it prevents the second Suricata source from being treated as an indistinguishable duplicate of the first sensor. Final sanitized files are provided for [Suricata 1](filebeat/filebeat-suricata1.yml), [Suricata 2](filebeat/filebeat-suricata2.yml), and the shared [Suricata module](filebeat/suricata-module.yml).

## Suricata configuration responsibilities

Each sensor must:

- capture the correct inline interfaces/bridge path;
- emit EVE JSON with alerts and useful protocol/flow records;
- preserve sensor identity in the event or Filebeat metadata;
- use rules appropriate to the evaluated traffic: reconnaissance, brute force, HTTP/web exploitation, C2-like behavior, DoS/flooding, and lateral movement;
- forward without modifying the original event timestamp required for T1 timing.

The accepted paper describes Suricata as combining signature and anomaly-oriented evidence. The final results measure **Suricata + ELK** as a visibility layer, not Suricata in isolation. The consolidated lab rules and their provenance are maintained under [`network-infra/ids/`](../network-infra/ids/).

## Filebeat responsibilities

Filebeat tails Suricata `eve.json`, adds observer metadata, and forwards each sensor to the correct Logstash input. The final mapping is:

```text
Suricata 1: /var/log/suricata/eve.json -> 192.168.193.157:5044
Suricata 2: /var/log/suricata/eve.json -> 192.168.193.157:5045
```

The repository files combine the documented output/module fragments with explicit sanitized `observer` fields so downstream records retain sensor identity.

## Logstash processing

[`logstash/network-lab-inputs.conf`](logstash/network-lab-inputs.conf) implements the final listeners on `5044/TCP`, `5045/TCP`, and `5514/TCP`. The final documentation identifies five wider processing responsibilities:

1. Source-specific input parsing.
2. Field normalization into a common security-event contract.
3. Context enrichment, including attack-phase, device/zone, criticality, and MISP-derived IOC context where available.
4. Deduplication and score calculation.
5. Routing to Elasticsearch index families.

Core normalized fields include `@timestamp`, `event_type`, `tags`, `src_ip`, `dst_ip`, `src_port`, and `dst_port`. Source-specific fields preserve Suricata signature/category/severity, FortiGate action/service/interfaces, authentication results, HTTP evidence, self-healing action/verification state, and original-event references.

## Elasticsearch index families

The documents reference these logical families:

- `suricata-alerts-*`
- `iot-security-*`
- `iot-auth-*`
- `fortigate-traffic-*`
- `fortigate-anomaly-*`
- `iot-selfheal-*`
- `soar-actions-*`
- `soarganism-v3-decisions-*`

Index separation preserves source semantics and supports different data views without losing the normalized cross-source fields used for correlation.

## Kibana evidence

![Kibana core security data views](../screenshots/visibility/kibana-data-views.jpg)

![Kibana operational dashboard view 1](../screenshots/visibility/kibana-operational-dashboard-1.jpg)

![Kibana operational dashboard view 2](../screenshots/visibility/kibana-operational-dashboard-2.jpg)

Kibana was used for operational review rather than as the system of record. Elasticsearch is the shared evidence store; Kibana provides data views, searches, dashboards, and review screenshots.

## Validation sequence

1. Generate one benign packet and one known test alert across each inspection path.
2. Confirm both `eve.json` files receive a local T1 event.
3. Confirm Filebeat can reach the intended Logstash port.
4. Confirm Logstash preserves sensor identity and normalizes addresses/ports.
5. Confirm the event is indexed at T2 in the expected index family.
6. Confirm Kibana can locate the event by sensor, source IP, destination, signature, and time.
7. Confirm FortiGate and self-healing inputs remain distinguishable from Suricata records.

## Evaluated visibility performance

Suricata + ELK produced the strongest macro-average recall of the three evaluated detection layers at **86.71%**. Per-attack recall was 96.59% reconnaissance, 93.85% brute force, 92.19% web exploitation, 74.92% C&C, 100.00% DoS, and 62.74% lateral movement. Full denominators and comparisons are in [Project results](../docs/results.md).

## Additional screenshots to add if available

- `[INSERT SCREENSHOT: Suricata 1 eve.json alert and Filebeat service status]`
- `[INSERT SCREENSHOT: Suricata 2 eve.json alert and Filebeat service status]`
- `[INSERT SCREENSHOT: Logstash pipeline status showing inputs 5044, 5045, 5000, and 5514]`
- `[INSERT SCREENSHOT: Elasticsearch document showing normalized source and attack-phase fields]`
