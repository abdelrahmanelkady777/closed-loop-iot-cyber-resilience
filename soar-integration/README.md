# SOAR Integration Summary

The SOAR subsystems are outside the detailed individual-contribution scope of this repository. They are documented here only to explain how the network, visibility, container, and self-healing components participate in the closed loop.

The deterministic Python SOAR reads normalized Elasticsearch evidence, correlates known behaviors over time windows, calculates threat context, and writes structured action records. Response actions can include alerting, rate limiting, firewall blocking, VLAN isolation, recovery triggers, and escalation. The adaptive SOARGanism V5 layer consumes normalized multimodal windows and proposes stage-aware response actions. Safety, legality, proportionality, and audit controls remain necessary before execution.

```mermaid
sequenceDiagram
    participant IDS as Suricata/Filebeat
    participant ELK as Logstash/Elasticsearch
    participant SOAR as Decision layers
    participant NET as FortiGate/VLAN controls
    participant SH as Self-healing agents
    IDS->>ELK: Raw EVE JSON
    ELK->>SOAR: Normalized and enriched event
    SOAR->>NET: Block or isolate when justified
    SOAR->>SH: Recovery trigger when required
    SH->>ELK: Action and verification event
    NET->>ELK: Enforcement telemetry
    ELK->>SOAR: Verified outcome / audit feedback
```

The important integration contract is evidence-driven: source identity and timestamps must survive ingestion; every action must write a reviewable record; local recovery must report verification; and failed or unsafe actions must escalate rather than disappear.

