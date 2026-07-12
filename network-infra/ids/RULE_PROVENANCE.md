# Suricata rule provenance

`local.rules` is the final consolidated lab ruleset prepared for this
repository. It combines two forms of supplied evidence:

- The real reconnaissance screenshot shows alerts from SID `1000011`
  (`LOCAL RECON Slow TCP SYN Scan`) and SID `1000013`
  (`LOCAL RECON High-Risk Service Probe`). Their final repository rules retain
  those identifiers and messages; threshold details are consolidated from the
  documented scan-detection policy because the screenshot does not contain the
  historical rule bodies.
- The updated network documentation supplies the remaining lifecycle rule
  bodies for NULL/Xmas scans, ICMP sweeps, SSH attempts, web/API probes, MQTT,
  lateral movement, C2/exfiltration-like traffic, and DoS.

The resulting file is reproducible and consistent with the documented attack
coverage, but it should not be represented as a byte-for-byte export of either
historical sensor. Validate it on the deployed Suricata version with:

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml
sudo systemctl restart suricata
sudo tail -f /var/log/suricata/eve.json | jq 'select(.event_type == "alert")'
```
