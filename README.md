# Closed-Loop Cyber Resilience for Segmented IoT Networks

Implementation repository for the graduation project **Closed-Loop Cyber Resilience for Segmented IoT Networks Using Hybrid SOAR and On-Device Self-Healing**. The associated paper, **"Detecting and Mitigating IoT-Based Threats Through Automated Self-Healing Defenses,"** was presented at IEEE 3SCEA 2026 and is published in [IEEE Xplore](https://ieeexplore.ieee.org/document/11602931).

## Abstract

The project implements a segmented IoT cyber range that moves beyond alert-only monitoring by connecting network detection, centralized evidence processing, response orchestration, containment, device recovery, verification, and audit. The environment uses EVE-NG, a perimeter and an internal FortiGate, a Cisco vIOS router, two inline Linux nodes running Suricata and Filebeat, an Elasticsearch-Logstash-Kibana pipeline, and Debian-based vulnerable IoT containers. On-device Python agents provide file restoration, credential rotation, CVE handling, unauthorized-process response, service recovery, brute-force monitoring, and SQLite-backed audit logging. Controlled multi-stage attacks were executed to evaluate visibility, containment, recovery correctness, and the complete T0-T7 evidence chain.

> **Scope.** The detailed implementation documentation focuses on the network infrastructure, visibility pipeline, vulnerable container environment, on-device self-healing agents, and attacks executed to collect evaluation evidence. SOAR components are covered at integration level. Whole-project metrics are preserved in [Project results](docs/results.md).

## Table of contents

- [Architecture](#architecture)
- [Repository guide](#repository-guide)
- [Documented implementation baseline](#documented-implementation-baseline)
- [Main network and log paths](#main-network-and-log-paths)
- [Closed-loop evidence chain](#closed-loop-evidence-chain)
- [Results at a glance](#results-at-a-glance)
- [Implementation artifacts](#implementation-artifacts)
- [Reproduction order](#reproduction-order)
- [Safety](#safety)
- [Licensing](#licensing)
- [Paper and citation](#paper-and-citation)

## Architecture

```mermaid
flowchart LR
    A["Kali attacker"] --> F1["Perimeter FortiGate"]
    F1 --> S1["Inline Linux IDS 1<br/>Suricata + Filebeat"]
    S1 --> R["Cisco vIOS router"]
    R --> S2["Inline Linux IDS 2<br/>Suricata + Filebeat"]
    S2 --> F2["Internal FortiGate"]
    F2 --> T["Protected and vulnerable targets"]
    S1 -. "5044" .-> L["Logstash"]
    S2 -. "5045" .-> L
    F1 -. "TCP syslog 5514" .-> L
    F2 -. "TCP syslog 5514" .-> L
    H["On-device self-healing"] -. "JSON 5000" .-> L
    L --> E["Elasticsearch"]
    E --> K["Kibana"]
    E --> O["SOAR decision layers"]
    O --> C["Containment / recovery trigger"]
    C --> F1
    C --> F2
    C --> H
```

The management links shown in the EVE-NG topology are out-of-band access paths; they are not part of the inspected attacker-to-target data path.

![EVE-NG topology showing the perimeter firewall, two inline Linux inspection nodes, central router, internal firewall, and target](screenshots/network/eve-ng-topology.png)

## Repository guide

| Area | Purpose |
|---|---|
| [Network infrastructure](network-infra/README.md) | Firewall boundaries, inline placement, routing, subnets, VLAN isolation, management paths, and traffic flow |
| [Visibility layer](visibility-layer/README.md) | Dual Suricata/Filebeat collection and ELK ingestion, normalization, indexing, and dashboarding |
| [Container testbed](container-testbed/README.md) | Vulnerable Debian container creation, exposed services, provisioning, startup, and networking |
| [Self-healing agents](self-healing-agents/README.md) | FIM, restoration, credential rotation, CVE handling, process policy, service recovery, telemetry, and SQLite audit |
| [Attack scenarios](attack-scenarios/README.md) | Commands, evidence expectations, safety constraints, and T0-T7 collection |
| [SOAR integration](soar-integration/README.md) | Summary of how normalized evidence and self-healing events connect to response orchestration |
| [Results](docs/results.md) | Complete live closed-loop and offline benchmark metrics from the final documentation |
| [Contribution statement](CONTRIBUTIONS.md) | Explicit individual contribution boundary |

## Implementation artifacts

The repository contains source-backed implementation material, not only narrative documentation:

| Contribution area | Included artifacts |
|---|---|
| Network infrastructure | Cisco vIOS configuration; both FortiGate interface/route/policy/syslog configurations; EVE and ELK ZeroTier routing scripts; systemd persistence; critical-server addressing; dual-IDS bridge helper |
| Visibility | Final consolidated Suricata local rules; AF-Packet/EVE fragment; per-sensor Filebeat configurations; Suricata module configuration; Logstash listeners for `5044`, `5045`, and reliable FortiGate TCP `5514` |
| Container testbed | Valid single-container runtime script, Compose translation, documented service-start script, port/attack-surface map, checkpoint and verification procedure |
| Self-healing | Original Python agents; exact SQLite schemas; external JSON policy; code-backed configuration loader; sanitized process-whitelist example |

Start with [network-infra/README.md](network-infra/README.md), [visibility-layer/README.md](visibility-layer/README.md), [container-testbed/README.md](container-testbed/README.md), and [self-healing-agents/README.md](self-healing-agents/README.md) for file-level deployment instructions and provenance boundaries.

## Documented implementation baseline

| Component | Documented baseline |
|---|---|
| Cyber range | EVE-NG Community Edition v5.0.1-1 |
| Firewalls | Two FortiGate instances: perimeter and internal boundaries; not HA |
| Routing | Cisco vIOS router |
| IDS | Suricata v6.0.13 on two inline Linux nodes |
| Log shipper | Filebeat v8.9.0 on both IDS nodes |
| SIEM pipeline | Elasticsearch, Logstash, and Kibana v8.9.0 |
| IoT container OS | Debian 12 Bookworm |
| Rule-based SOAR baseline | Python 3.9.2 with Paramiko 2.11.0 |
| Self-healing persistence | SQLite plus structured JSON event files |

## Main network and log paths

| Path | Function |
|---|---|
| `192.168.1.0/24` | Kali/Red Team attack segment |
| `10.0.0.0/24` | Perimeter FortiGate-to-core path monitored by Suricata 1 |
| `10.0.8.0/24` | Protected-side inspection segment monitored by Suricata 2 |
| `10.0.7.0/24` | Critical target segment; `10.0.7.2` is the documented target |
| `10.0.6.0/24` | ELK/Logstash connectivity path |
| `5044/tcp` | Filebeat/default Suricata and beat-shipped telemetry input |
| `5045/tcp` | Dedicated second-Suricata input |
| `5000/tcp` | Self-healing structured JSON input |
| `5514/tcp` | FortiGate syslog input |

Additional lab and management paths documented in the final report include `10.0.1.0/24`, `10.0.3.0/24`, `10.0.5.0/24`, `10.0.10.0/24`, `192.168.193.0/24`, and `192.168.195.0/24`. Their roles are described in the network module rather than inferred from the simplified data path.

## Closed-loop evidence chain

```mermaid
flowchart TD
    T0["T0: Attack or fault triggered"] --> T1["T1: Raw IDS, firewall, host, or honeypot event"]
    T1 --> T2["T2: Normalized and enriched Elasticsearch record"]
    T2 --> T3["T3: SOAR decision record"]
    T3 --> T4["T4: Containment or response executed"]
    T4 --> T5["T5: Device recovery completed, when applicable"]
    T5 --> T6["T6: Trusted-state verification"]
    T6 --> T7["T7: Audit evidence stored"]
    T6 -. "verification failure" .-> T3
```

## Results at a glance

- All seven evaluated live scenarios completed detection, enrichment, decision, response/recovery, verification, and audit stages.
- Suricata + ELK achieved **86.71% macro-average recall** across the documented attack families.
- The framework achieved **30 successful outcomes out of 34 evaluated recovery, containment, or safe-escalation cases (88.24%)**.
- Mean detection-to-action latency was **21.95 s**; mean action-to-playbook containment time was **2.70 s**; mean total closed-loop latency was **25.50 s**.
- Detailed results, denominators, P95 values, per-class figures, policy metrics, and the separation between live and offline measurements are in [docs/results.md](docs/results.md).

## Reproduction order

1. Build the isolated EVE-NG topology and management reachability described in [network-infra/README.md](network-infra/README.md).
2. Configure the two firewall boundaries, routing, and the two inline Linux bridges.
3. Deploy Suricata and Filebeat on each inspection node, then verify the separate `5044` and `5045` Logstash inputs.
4. Deploy Elasticsearch, Logstash, and Kibana and validate source-specific indices before adding response logic.
5. Build the vulnerable container environment using [container-testbed/README.md](container-testbed/README.md).
6. Install and initialize the self-healing agents using [self-healing-agents/README.md](self-healing-agents/README.md).
7. Run the controlled scenarios in [attack-scenarios/README.md](attack-scenarios/README.md) only inside the isolated lab.
8. Record T0-T7 evidence and compare outcomes using [docs/results.md](docs/results.md).

## Safety

This repository documents intentionally vulnerable services and active attack commands. Run them only in the isolated EVE-NG/Docker cyber range on systems you own or are explicitly authorized to test. Do not expose the vulnerable containers, management interfaces, default credentials, or attack services to a production network or the public Internet.

## Licensing

Original code is licensed under the MIT License and original documentation/diagrams under CC BY 4.0. The accepted manuscript, third-party rules/software, vendor interfaces, screenshots, and trademarks are excluded from relicensing. See [LICENSE](LICENSE), [LICENSE-CODE](LICENSE-CODE), and [LICENSE-DOCUMENTATION](LICENSE-DOCUMENTATION).

## Paper and citation

The accepted manuscript is included at [paper/ieee-3scea-2026-accepted-paper.pdf](https://github.com/abdelrahmanelkady777/closed-loop-iot-cyber-resilience/blob/main/paper/ieee-3scea-2026-accepted-paper.pdf). The published version is available on [IEEE Xplore](https://ieeexplore.ieee.org/document/11602931).
