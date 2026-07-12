# Logstash network inputs

`network-lab-inputs.conf` implements the final transport mapping:

| Source | Listener |
|---|---:|
| Suricata 1 / Filebeat | TCP `5044` |
| Suricata 2 / Filebeat | TCP `5045` |
| FortiGate 1 and 2 | reliable syslog over TCP `5514` |

The uploaded network document contained an earlier `5140/UDP` FortiGate
example. The final project selection is `5514/TCP`, as confirmed by the
contributor and used by the evaluation-flow documentation. The earlier input
is intentionally not enabled here.

Validate before restarting Logstash:

```bash
sudo /usr/share/logstash/bin/logstash --config.test_and_exit \
  -f /etc/logstash/conf.d
sudo ss -lntp | egrep '5044|5045|5514'
curl -s localhost:9600/_node/pipelines?pretty
```

This file implements ingestion only. The supplied sources describe the wider
normalization/enrichment contract but do not contain a byte-for-byte export of
the complete production filter/output pipeline.
