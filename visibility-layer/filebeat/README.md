# Dual-sensor Filebeat configuration

The two sensors read the same Suricata EVE path but use separate Beats inputs:

| Sensor | Log source | Logstash destination |
|---|---|---:|
| Suricata 1 | `/var/log/suricata/eve.json` | `192.168.193.157:5044` |
| Suricata 2 | `/var/log/suricata/eve.json` | `192.168.193.157:5045` |

Install Filebeat 8.x from Elastic's package repository, enable the Suricata
module, then copy the correct sensor file to `/etc/filebeat/filebeat.yml` and
the shared module file to `/etc/filebeat/modules.d/suricata.yml`.

```bash
sudo filebeat modules enable suricata
sudo filebeat test config
sudo filebeat test output
sudo systemctl enable filebeat
sudo systemctl restart filebeat
sudo systemctl status filebeat --no-pager
sudo journalctl -u filebeat -n 50 --no-pager
ss -tnp | grep -E '5044|5045'
```

The `observer` additions are sanitized repository metadata. They make the two
feeds distinguishable even after normalization. If the final deployed
pipeline already assigns an authoritative sensor identifier, keep one source
of truth and remove the duplicate processor.
