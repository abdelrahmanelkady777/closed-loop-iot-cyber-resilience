# Project Metrics and Experimental Results

This document preserves the project-level results reported in the final technical documentation. It separates **live closed-loop measurements** from **offline SOARGanism V5 benchmarks** because they use different datasets, timing definitions, and denominators.

## Evaluation scope

The live evaluation covered seven closed-loop scenarios: reconnaissance, brute force, web/API probing, C2-like behavior, lateral movement, service disruption, and file/process anomaly handling. Evidence was tracked from T0 trigger through T7 audit.

### Full closed-loop scenario outcomes

| ID | Scenario | Detection | Enrichment | Decision | Response/recovery | Verification | Audit | Result |
|---|---|---|---|---|---|---|---|---|
| CL-01 | Reconnaissance against exposed IoT services | Completed | Completed | Completed | Alert/low-impact response | Completed | Completed | Successful |
| CL-02 | Brute-force activity against IoT service | Completed | Completed | Completed | Block, escalation, or controlled response | Completed | Completed | Successful |
| CL-03 | Web probing against fake device interface | Completed | Completed | Completed | Alert, escalation, or controlled response | Completed | Completed | Successful |
| CL-04 | C2-like outbound behavior | Completed | Completed | Completed | Block, escalation, or controlled response | Completed | Completed | Successful |
| CL-05 | Lateral movement toward internal assets | Completed | Completed | Completed | Containment, escalation, or controlled response | Completed | Completed | Successful |
| CL-06 | Service disruption on IoT/edge device | Completed | Completed | Completed | Self-healing recovery | Completed | Completed | Successful |
| CL-07 | File/process anomaly on device | Completed | Completed | Completed | Self-healing recovery or escalation | Completed | Completed | Successful |

All seven scenarios completed the required evidence-chain stages in the final report.

## Detection recall

| Attack type | Support | Suricata + ELK | Rule-Based SOAR | SOARGanism V5 AI-SOAR |
|---|---:|---:|---:|---:|
| Reconnaissance / port scan | 11,655 | 96.59% | 66.67% | 92.95% |
| Brute force | 9,662 | 93.85% | 80.00% | 80.42% |
| Web exploitation | 13,831 | 92.19% | 80.00% | 75.64% |
| C&C | 248 | 74.92% | 45.45% | 75.00% |
| DoS | 14,355 | 100.00% | 87.50% | 80.00% |
| Lateral movement | 49,459 | 62.74% | 75.00% | 92.86% |

![Detection recall per attack type](../screenshots/results/detection-recall.jpg)

### Macro-average recall

| Detection layer | Macro-average recall |
|---|---:|
| Suricata + ELK | 86.71% |
| Rule-Based SOAR | 72.44% |
| SOARGanism V5 AI-SOAR | 82.81% |

![Macro-average recall](../screenshots/results/macro-recall.jpg)

The final report identifies Suricata + ELK as the strongest raw-evidence layer overall. It also notes complementary behavior: deterministic rules perform well where explicit patterns exist, while SOARGanism V5 is strong on reconnaissance and lateral-movement support.

## Live response latency and containment

| Metric | Rule-Based SOAR | SOARGanism V5 AI-SOAR | Full Observer framework |
|---|---:|---:|---:|
| Mean detection latency | 21.95 s | Not measured | 21.95 s |
| Median detection latency | 16.62 s | Not measured | 16.62 s |
| Mean AI decision cadence | — | 2.75 s | — |
| Median AI decision cadence | — | 0.05 s | — |
| Mean containment time | 2.70 s | Not applicable | 2.70 s |
| Median containment time | 1.97 s | Not applicable | 1.97 s |
| Mean total closed-loop latency | 25.50 s | Not applicable | 25.50 s |
| P95 total closed-loop latency | 78.90 s | Not applicable | 78.90 s |

### Stage breakdown

| Stage | n | Mean | Median | P95 | Min | Max |
|---|---:|---:|---:|---:|---:|---:|
| Detection to action | 58 | 21.95 s | 16.62 s | 72.55 s | 5.28 s | 126.97 s |
| Action to playbook | 53 | 2.70 s | 1.97 s | 6.60 s | 0.38 s | 10.18 s |
| Total closed loop | 53 | 25.50 s | 20.00 s | 78.90 s | 9.87 s | 128.32 s |
| AI network-ext decision cadence | 555 | 2.75 s | 0.05 s | 20.43 s | — | — |

![Response-latency distributions](../screenshots/results/latency-distributions.jpg)

The report explicitly warns that AI cadence measures intervals between consecutive network-ext decisions, not event-to-completed-response latency. AI event-to-decision latency was not measured reliably in the live pipeline because decision records could not always be linked to the original event timestamp.

## Recovery correctness and lateral-movement prevention

| Scenario/test case | Successful | Failed/partial | Verification | Success rate |
|---|---:|---:|---|---:|
| File-integrity tampering | 5 | 1 | File hash/content verification | 83.3% |
| Service failure | 6 | 0 | Service status check | 100.00% |
| Suspicious process activity | 5 | 1 | Process check/action log | 83.33% |
| Brute-force activity | 6 | 0 | Authentication log and block/escalation confirmation | 100% |
| CVE/vulnerability decision | 3 | 1 | Decision record/safety check | 75.00% |
| Lateral-movement attempt | 5 | 1 | IDS alert, firewall log, and action record | 83.33% |
| **Overall** | **30** | **4** | Combined verification evidence | **88.24%** |

The strongest deterministic outcomes were service recovery and brute-force handling. File integrity, suspicious-process handling, and lateral-movement prevention were strong but not perfect. CVE decisions were the least successful because remediation is constrained by stability and safety requirements.

### Additional self-healing summary in the final report

The comparison table later in the report uses a different summary vocabulary: **service recovery 100%; suspicious-process full recovery 83.33%; evidence logging 100%; file integrity 50% full / 50% partial; brute-force partial handling**. This is not silently merged with the 5/6 file-integrity success figure above because the two tables categorize “full,” “partial,” and “successful/safely handled” differently.

## Live response-policy evaluation

| Policy | Action correctness | Legal action selection | Illegal action rate | Over-escalation | Under-escalation | Mean decision latency |
|---|---:|---:|---:|---:|---:|---:|
| Rule-Based SOAR baseline | 95.76% | 95.76% | 4.24% | 28.45% | 0.00% | 0.1487 ms |
| SOARGanism V5 with stage-aware masking | 98.32% | 99.26% | 0.74% | 0.80% | 9.09% | 4.08 ms |
| Full Observer hybrid policy | 98.08% | 99.10% | 0.90% | 12.55% | 0.04% | 2.11 ms |

The final report treats the hybrid policy as a diagnostic integration result. SOARGanism V5 with stage-aware masking produced the strongest response-policy figures in this comparison, while the hybrid layer remained useful as a safety and coordination mechanism.

## Offline SOARGanism V5 benchmark

These metrics come from **43,697 evaluated windows** and must not be presented as live T0-T7 timing.

### Benchmark summary

| Metric | Result |
|---|---:|
| Macro F1 | 0.8860 |
| Binary F1 | 0.9988 |
| Anomaly true-positive rate | 99.95% |
| Anomaly false-positive rate | 3.35% |
| Anomaly precision | 99.46% |
| Anomaly F1 | 99.70% |
| Action correctness | 91.43% |
| Legal action selection | 99.26% |
| Over-escalation rate | 0.80% |
| Under-escalation rate | 9.09% |
| Mean inference latency | 4.08 ms |
| Throughput | 245.98 windows/s |

### Classification comparison

| Metric | Rule-Based SOAR | SOARGanism V5 |
|---|---:|---:|
| Macro F1 | 0.2132 | 0.8860 |
| Binary F1 | 0.9272 | 0.9988 |
| Evaluated windows | 43,697 | 43,697 |

### Per-class F1

| Class | Rule-Based SOAR | SOARGanism V5 |
|---|---:|---:|
| Benign | 0.7097 | 0.9930 |
| DDoS | 0.0000 | 0.8885 |
| DoS | 0.0000 | 0.6895 |
| Recon | 0.0000 | 0.9635 |
| Mirai | 0.0000 | 0.9898 |
| C&C | 0.2088 | 0.6791 |
| Spoofing | 1.0000 | 0.8364 |
| Web | 0.0000 | 0.9804 |
| BruteForce | 0.0000 | 0.8971 |

### Sequential anomaly detection

| Metric | Rule-Based SOAR | SOARGanism V5 |
|---|---:|---:|
| True-positive rate | 93.80% | 99.95% |
| False-positive rate | 30.00% | 3.35% |
| Precision | — | 99.46% |
| Anomaly F1 | 94.45% | 99.70% |

### Action selection and escalation

| Metric | Rule-Based SOAR | SOARGanism V5 |
|---|---:|---:|
| Action correctness/correct escalation | 71.34% | 91.43% |
| Legal action selection | 98.16% | 99.26% |
| Over-escalation rate | 28.45% | 0.80% |
| Under-escalation rate | 0.00% | 9.09% |
| Unique actions used | 6/18 | 17/18 |

### Offline latency and throughput

| Metric | Rule-Based SOAR | SOARGanism V5 |
|---|---:|---:|
| Mean latency | 0.1487 ms | 4.08 ms |
| Median latency | 0.1483 ms | 4.2498 ms |
| Standard deviation | 0.0384 ms | 0.3813 ms |
| P95 latency | 0.2064 ms | 5.1744 ms |
| Throughput | 6,725 events/s | 245.98 windows/s |

## Accepted-paper results

The accepted IEEE 3SCEA paper reports qualitative functional verification rather than the later report's complete quantitative tables:

- the Suricata-ELK pipeline detected the modeled reconnaissance, credential-abuse, lateral-movement, and post-compromise activity;
- VLAN 99 isolated compromised devices and blocked progress toward internal assets;
- self-healing rotated Telnet/SSH/FTP credentials, terminated malicious processes, and restarted services;
- the Python orchestrator coordinated firewall updates, VLAN isolation, and device-level recovery;
- complete automation prevented lateral movement and restored trusted operation without manual intervention in the tested scenarios.

The paper also states that a full quantitative false-positive/false-negative and availability-impact study was deferred. The later final technical report supplies the quantitative tables reproduced above; the two documents should not be described as if they contained identical evaluation depth.

## Interpretation constraints

- The testbed is virtualized and container-based, not a physical IoT fleet.
- Recall values are tied to the documented support/run sets and attack profiles.
- Detection-to-action delay dominates live closed-loop timing; action execution is comparatively fast.
- Offline neural inference latency is not equivalent to live event-to-response latency.
- Safe escalation is treated as a valid outcome where automatic remediation would be unsafe.
- Results should not be generalized to radio-layer, firmware-persistence, or large-scale production conditions without additional testing.

