# Network-device configuration

These files reproduce the final documented lab addressing and policy state.
They are intended for the isolated EVE-NG range and should be reviewed before
paste/import because virtual interface names can change between appliance
images.

## Apply and verify

### Cisco vIOS

Apply `mainrouter.cfg`, then verify and save:

```cisco
show ip interface brief
show ip route
show ip route 10.0.7.0
ping 10.0.5.2
ping 10.0.7.2
copy running-config startup-config
```

### FortiGate

Apply the matching configuration interactively. The final logging transport is
reliable TCP `5514`, expressed by `set mode reliable`.

```text
get system interface physical
get router info routing-table all
show router static
show firewall policy
show log syslogd setting
show log syslogd filter
execute ping 192.168.193.157
```

Verify the reliable syslog path on the ELK host with:

```bash
sudo ss -lntp | grep 5514
sudo tcpdump -ni any tcp port 5514
sudo journalctl -u logstash -f
```

The policies use `ALL` services to reproduce the evaluation test state and
have `logtraffic all` enabled. Narrow them to the explicitly required services
for production-like segmentation tests.

## VLAN 99 boundary

The paper and final evaluation document quarantine VLAN 99 as an implemented
containment mechanism, but the supplied configuration sources do not provide
its authoritative SVI address, switchport IDs, or final IOS command block.
Those values are therefore not fabricated here. Add the real exported VLAN 99
section when available and retain it alongside `mainrouter.cfg`.

## Protected-path troubleshooting

```text
diagnose sniffer packet any 'host 10.0.7.2' 4 0 a
diagnose debug reset
diagnose debug flow filter addr 10.0.7.2
diagnose debug flow show console enable
diagnose debug enable
diagnose debug flow trace start 20
diagnose debug disable
```

## Persistence and backup

```cisco
copy running-config startup-config
show startup-config
```

```text
show system interface
show router static
show firewall policy
show log syslogd setting
execute backup config flash network_lab_fgt_backup.conf
execute backup config tftp network_lab_fgt_backup.conf 192.168.193.157
```

After reboot, verify interface/bridge state, routing, policies, Suricata,
Filebeat, Logstash listeners, and one controlled alert before starting an
evaluation run.
