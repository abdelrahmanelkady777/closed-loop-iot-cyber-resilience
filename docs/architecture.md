# Architecture Notes

The deployed data path is:

```text
Kali → perimeter FortiGate → inline Suricata/Filebeat 1 → Cisco vIOS router
     → inline Suricata/Filebeat 2 → internal FortiGate → protected targets
```

This is separate from the management plane connecting EVE-NG nodes to host/ZeroTier reachability. Both firewall devices enforce different boundaries; there is no FortiGate HA cluster. Both Linux inspection nodes participate in the visibility layer and forward to separate Logstash inputs.

The system's closed-loop property comes from verified feedback: packet/event collection leads to normalized evidence and a response decision, network or device actions are executed, and the resulting state is checked and written back into the audit pipeline.

