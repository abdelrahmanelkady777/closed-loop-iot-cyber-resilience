# Network Infrastructure

## Purpose and design

The network infrastructure creates two controlled security boundaries around the routed core. A perimeter FortiGate separates the Kali attack segment from the core. An internal FortiGate separates the core/inspection side from protected targets and external connectivity. The firewalls serve different roles and are **not configured as an HA pair**.

Two Linux machines are placed inline with the Cisco vIOS router between them. Each Linux node runs Suricata and Filebeat, allowing the project to preserve evidence on both sides of the routed core instead of relying on a single observation point.

```mermaid
flowchart LR
    K["Kali<br/>192.168.1.0/24"] --> P["Perimeter FortiGate"]
    P --> I1["Inline IDS 1<br/>Suricata + Filebeat"]
    I1 --> R["Cisco vIOS<br/>core routing"]
    R --> I2["Inline IDS 2<br/>Suricata + Filebeat"]
    I2 --> F["Internal FortiGate"]
    F --> C["Critical server<br/>10.0.7.2"]
    F --> N["External network"]
    K -.-> M["Management cloud"]
    I1 -.-> M
    R -.-> M
    I2 -.-> M
```

![EVE-NG topology with interface labels](../screenshots/network/eve-ng-topology.png)

## Interface-level topology from the supplied diagram

The topology image documents the following physical/logical arrangement:

- Kali `e0` connects to perimeter FortiGate `port2`.
- Perimeter FortiGate `port1` connects to the first inline Linux node.
- The first Linux node connects onward to the Cisco vIOS router and has a separate management interface.
- The vIOS router sits between the two inline Linux inspection nodes.
- The second Linux node connects to the internal FortiGate and has a separate management interface.
- The internal FortiGate connects to the protected/Metasploitable target through `port4` and to an external network through `port3`.

The final bridge membership must follow the imported EVE-NG node interfaces. The source-backed persistence helper defaults to `ens4`/`ens5` and permits per-node overrides through `INLINE_IFACE_A` and `INLINE_IFACE_B`; inspect `ip -br link` before enabling the service.

## Documented segments

| Subnet/segment | Connected components | Role |
|---|---|---|
| `192.168.1.0/24` | Kali and perimeter FortiGate | Red Team source segment |
| `10.0.0.0/24` | Perimeter FortiGate, inline IDS 1, main router | Perimeter-to-core inspection path |
| `10.0.1.0/24` | Main router internal interface | Internal lab segment |
| `10.0.3.0/24` | Main router internal interface | Internal lab segment |
| `10.0.5.0/24` | Main router and internal FortiGate | Internal firewall uplink |
| `10.0.6.0/24` | Internal FortiGate and ELK connectivity | Logstash/ELK path |
| `10.0.7.0/24` | Internal FortiGate and protected target | Critical server segment; target `10.0.7.2` |
| `10.0.8.0/24` | Internal FortiGate and inline IDS 2 | Protected-side inspection segment |
| `10.0.10.0/24` | Main router and EVE `pnet0` | External/management connectivity |
| `192.168.193.0/24` | ELK management path | ELK access and management |
| `192.168.195.0/24` | EVE host reachability path | Host-side reachability/ZeroTier routing |

The accepted conference paper also describes a three-domain model—External, DMZ, and Internal—and quarantine **VLAN 99** for isolating compromised devices. The table above reflects the detailed final-report deployment addresses; the zone names describe security roles rather than replacing the actual subnets.

## Traffic and control planes

### Inspected data plane

The attacker-to-target route crosses the perimeter FortiGate, the first inline Suricata node, the Cisco router, the second inline Suricata node, and the internal FortiGate. This placement supports:

- pre-/post-boundary comparison;
- detection of attack traffic entering from the Kali segment;
- observation of routed and lateral-movement traffic toward protected networks;
- source-specific evidence from each Suricata sensor;
- firewall enforcement and telemetry at both trust boundaries.

### Management and logging plane

The downward links in the EVE-NG diagram provide management access to Kali, both IDS nodes, and the router. The ZeroTier routing guide documents reachability between the EVE-NG/VMware lab and the `192.168.195.0/24` overlay. These paths must not be described as inspected attack traffic unless a scenario explicitly uses them.

## Firewall responsibilities

### Perimeter FortiGate

- Enforces policy between the Kali/Red Team network and the core.
- Exports traffic and anomaly telemetry to Logstash using reliable syslog over TCP `5514`.
- Provides the first network enforcement point for source blocking.

### Internal FortiGate

- Enforces policy between the routed core/inspection segments and protected targets.
- Protects the `10.0.7.0/24` critical-server segment.
- Exports firewall telemetry to the same reliable TCP `5514` Logstash input.
- Supports containment decisions that prevent a compromised IoT node from progressing toward internal assets.

### Quarantine and VLAN isolation

VLAN 99 is the documented quarantine mechanism. A response is not considered complete merely because a rule was issued: the evaluation requires verification using IDS alerts, firewall logs, action records, and connectivity checks. The updated network documentation supplies the final lab interface, route, policy, logging, and verification blocks. They are preserved as executable/reference artifacts under `configs/`, with broad test policies clearly identified as cyber-range settings.

## Source-backed implementation files

| Artifact | Repository path | Role |
|---|---|---|
| Cisco vIOS configuration | [`configs/mainrouter.cfg`](configs/mainrouter.cfg) | Five routed interfaces, OSPF area 0, return routes, ELK/EVE paths, and the protected `10.0.7.0/24` route |
| Perimeter FortiGate | [`configs/fortigate1.conf`](configs/fortigate1.conf) | Interfaces, nine static routes, two directional test policies, and TCP `5514` syslog |
| Internal FortiGate | [`configs/fortigate2.conf`](configs/fortigate2.conf) | Four interfaces, seven static routes, seven core/IDS/server/ELK policies, and TCP `5514` syslog |
| EVE host routing | [`scripts/eve-network-setup.sh`](scripts/eve-network-setup.sh) | `pnet0`, IP forwarding, `10.0.0.0/16` route, and ZeroTier NAT/forwarding |
| ELK-side routing | [`scripts/elk-network-setup.sh`](scripts/elk-network-setup.sh) | `pnet1`, protected/IDS routes, forwarding, and ZeroTier NAT |
| Inline bridge | [`scripts/setup-bridge.sh`](scripts/setup-bridge.sh) | Idempotent `br0` creation and data-interface membership |
| Critical server addressing | [`scripts/configure-critical-server.sh`](scripts/configure-critical-server.sh) | Temporary `10.0.7.2/24` addressing and routes |
| Persistence units | [`systemd/`](systemd/) | EVE, ELK, and IDS bridge startup services |
| Suricata capture fragment | [`ids/suricata-lab.yaml`](ids/suricata-lab.yaml) | HOME_NET, AF-Packet, rule files, and EVE JSON types |
| Final local rules | [`ids/local.rules`](ids/local.rules) | Reconnaissance through DoS lifecycle coverage |

## Final interface and route plan

| Device interface | Address | Function |
|---|---|---|
| Kali `eth0` | `192.168.1.2/24` | Controlled attack source |
| FortiGate 1 `port2` | `192.168.1.1/24` | Attack-segment gateway |
| FortiGate 1 `port1` | `10.0.0.2/24` | Perimeter-to-core uplink |
| Router `Gi0/2` | `10.0.0.1/24` | FortiGate 1/core path |
| Router `Gi0/1` | `10.0.1.1/24` | Internal routed segment |
| Router `Gi0/4` | `10.0.3.1/24` | Internal routed segment |
| Router `Gi0/0` | `10.0.5.1/24` | FortiGate 2 uplink |
| Router `Gi0/3` | `10.0.10.1/24` | EVE `pnet0` path |
| FortiGate 2 `port1` | `10.0.5.2/24` | Core-facing interface |
| FortiGate 2 `port2` | `10.0.8.1/24` | IDS/inspection segment |
| FortiGate 2 `port3` | `10.0.6.1/24` | ELK/logging side |
| FortiGate 2 `port4` | `10.0.7.1/24` | Critical-server gateway |
| Critical server | `10.0.7.2/24` | Protected vulnerable target |
| EVE `pnet0` | `10.0.10.254/24` | EVE/ZeroTier bridge |
| ELK `pnet1` | `10.0.6.254/24` | ELK-side bridge |

The router advertises its directly connected `10.0.0.0/24`, `10.0.1.0/24`, `10.0.3.0/24`, `10.0.5.0/24`, and `10.0.10.0/24` networks in OSPF area 0. Static routes provide return paths to Kali, ELK management, EVE/ZeroTier, the IDS segment, and the critical server.

## Firewall policy summary

The supplied configuration reproduces the permissive test state used to validate routing and logging. Every policy has `logtraffic all`; `ALL` services must be narrowed before any production-like exercise.

| Firewall | Policy | Direction | NAT |
|---|---|---|---:|
| FG1 | `KALI_to_CORE` | `port2` to `port1` | Enabled |
| FG1 | `CORE_to_KALI_TESTING` | `port1` to `port2` | Disabled |
| FG2 | `CORE_to_IDS_SEGMENT` | `port1` to `port2` | Enabled |
| FG2 | `IDS_SEGMENT_to_CORE` | `port2` to `port1` | Disabled |
| FG2 | `CORE_to_CRITICAL_SERVER` | `port1` to `port4` | Enabled |
| FG2 | `CRITICAL_SERVER_to_CORE` | `port4` to `port1` | Disabled |
| FG2 | `SURICATA_to_ELK_LOGSTASH` | `port2` to `port3` | Enabled |
| FG2 | `CORE_to_ELK` | `port1` to `port3` | Enabled |
| FG2 | `CRITICAL_SERVER_to_ELK` | `port4` to `port3` | Enabled |

## IDS persistence and validation

Install `setup-bridge.sh` as `/usr/local/bin/setup-bridge.sh`, copy the matching unit from `systemd/`, and change its interface environment variables if necessary. Confirm the bridge before starting packet capture:

```bash
ip -br addr
ip -br link
bridge link
sudo tcpdump -i br0 -n
sudo suricata -T -c /etc/suricata/suricata.yaml
```

The consolidated rule set includes the two observed reconnaissance identities (`1000011`, `1000013`) and the documented lifecycle rules. See [`ids/RULE_PROVENANCE.md`](ids/RULE_PROVENANCE.md) before citing it as historical evidence.

## Reproduction checkpoints

1. Confirm each routed subnet can reach only its intended next hop.
2. Confirm the management path remains available without bypassing the inspected data path.
3. Verify the first Linux node sees Kali-to-core traffic.
4. Verify the second Linux node sees core-to-protected traffic.
5. Confirm both FortiGates send reliable TCP syslog to Logstash `5514`.
6. Confirm the critical target `10.0.7.2` is unreachable when the relevant internal firewall policy or quarantine action is active.
7. Record screenshots of the EVE-NG topology, firewall traffic logs, router interfaces/routes, and both Suricata interfaces.

## Evidence still requiring live capture

- `[INSERT SCREENSHOT: perimeter FortiGate interface and policy table]`
- `[INSERT SCREENSHOT: internal FortiGate interface and policy table]`
- `[INSERT SCREENSHOT: Cisco vIOS routing table and VLAN 99 configuration]`
- `[INSERT SCREENSHOT: Linux bridge/interface state on inline IDS 1]`
- `[INSERT SCREENSHOT: Linux bridge/interface state on inline IDS 2]`
