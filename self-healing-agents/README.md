# On-Device Self-Healing Agents

## Overview

The self-healing layer runs locally inside the Debian-based IoT container. It handles deterministic recovery actions on-device and reports events that require cross-device correlation or human judgment. The supplied implementation consists of Python agents under `/opt/self_healing/`, a shared SQLite database, JSON state files, per-module logs, and a telemetry spool.

![Self-healing agent deployment flow from the final report](../screenshots/self-healing/agent-deployment-flow.jpg)

```mermaid
flowchart TD
    M["Monitor device state"] --> D{"Violation or fault?"}
    D -- "No" --> M
    D -- "Yes" --> P["Apply safety/policy checks"]
    P --> A["Restore, rotate, restart, block, kill, patch, or escalate"]
    A --> V["Verify file, service, process, package, or block state"]
    V --> Q["Write SQLite action record"]
    Q --> J["Emit structured JSON event"]
    J --> E["Logstash :5000 → Elasticsearch"]
    V -- "failed/unsafe" --> X["Escalate to SOAR or analyst"]
```

## Included source modules

The [src](src/) directory contains the supplied Python implementation, including:

- `fim_agent.py`
- `process_monitor.py`
- `service_monitor.py`
- `bruteforce_monitor.py`
- `cve_scanner_agent.py`
- `trivy_scanner_agent.py`
- `fix_version_resolver.py`
- `decision_engine.py`
- `telemetry_daemon.py`
- `service_port_map.py`
- CVE cache and diagnostic helpers

The earlier all-in-one package-patching prototype was intentionally removed.
It duplicated the mature scanner/resolver/decision pipeline and
performed package upgrades without the decision engine's bounded retries,
verification, rollback, audit, or escalation controls. Vulnerability handling
now has one authoritative path:

```text
cve_scanner_agent.py / trivy_scanner_agent.py
  -> fix_version_resolver.py
  -> decision_engine.py
  -> action_log + structured events
```

Generated databases, caches, rotated credentials, runtime baselines, backups, telemetry queues, and scan reports are deliberately excluded from version control.

## Reproducible schemas and policy

The supplied runtime databases were inspected directly. Their exact table definitions are now preserved as:

- [`schema/cve_cache.sql`](schema/cve_cache.sql) - `cve_cache` and the shared `action_log`;
- [`schema/telemetry.sql`](schema/telemetry.sql) - `telemetry_queue`;
- [`schema/schema.sql`](schema/schema.sql) - combined review copy with the database boundary documented.

The supplied database snapshot contained 1,005 CVE-cache rows and 453 action-log rows; the telemetry snapshot contained three queued records. Runtime rows are not committed because they are environment-specific evidence rather than initialization data.

Policy constants were externalized without changing the supplied defaults:

- [`config/self_healing_policy.json`](config/self_healing_policy.json) - decision, Trivy, brute-force, service, and telemetry policy;
- [`config/process_policy.json`](config/process_policy.json) - trusted parents/paths and malicious/suspicious process patterns;
- [`config/fim_policy.json`](config/fim_policy.json) - monitored files, rotation handlers, ownership restoration, and non-secret account targets;
- [`src/config_loader.py`](src/config_loader.py) - standard-library JSON loader used by the agents.

The loader honors `SELF_HEALING_CONFIG_DIR` and otherwise checks the repository layout and `/opt/self_healing/config`. The sanitized runtime-derived whitelist is [`examples/process_whitelist.example.json`](examples/process_whitelist.example.json); the active whitelist must still be generated and reviewed on the trusted target image.

## Shared paths and persistence

| Artifact | Path | Purpose |
|---|---|---|
| Main SQLite DB | `/opt/self_healing/cve_cache.db` | CVE cache and shared `action_log` |
| FIM state | `/opt/self_healing/fim/` | Baseline, backups, process whitelist, block state, credential metadata |
| FIM events | `/var/log/self_healing/fim_events.log` | Structured integrity/recovery events |
| Module logs | `/var/log/self_healing/` | Operational and JSON evidence |
| Telemetry queue | `/opt/self_healing/telemetry/telemetry.db` | Store-and-forward telemetry state |

The shared action log uses a common `cve_id` discriminator such as a real CVE identifier, `FIM`, `PROCESS`, `SERVICE`, or `BRUTEFORCE`, allowing a single queryable timeline across local security functions.

## File integrity monitoring and recovery

`fim_agent.py` monitors critical configuration and agent files using SHA-256 hashes. Initialization creates a trusted baseline and local backups. A normal integrity check is scheduled every ten minutes in the technical reference:

```cron
*/10 * * * * /usr/bin/python3 /opt/self_healing/fim_agent.py --check >> /var/log/self_healing/fim.log 2>&1
```

On a mismatch outside an authorized maintenance window, the response sequence is:

1. Restore the known-good file from `/opt/self_healing/fim/backups/`.
2. Rotate service credentials when the affected file can expose or modify them.
3. Restore expected ownership.
4. Restart the affected service when required.
5. Re-hash the post-recovery file and update the baseline when credential rotation legitimately changed it.
6. Write an SQLite action record and structured JSON event.

The post-rotation re-hash is essential. Without it, the legitimate credential update would be detected as another tamper event, creating an infinite response loop.

### Maintenance window

Authorized administrative changes are recorded rather than silently ignored:

```bash
python3 /opt/self_healing/fim_agent.py --authorize --duration 60 --reason "planned configuration change"
python3 /opt/self_healing/fim_agent.py --status
python3 /opt/self_healing/fim_agent.py --revoke
```

## Credential rotation

The supplied FIM implementation contains service-specific handlers for:

- Redis
- MariaDB
- Mosquitto
- vsftpd

Password/shadow changes are treated more conservatively and escalated for review. Rotated values are runtime secrets and must never be committed. The repository ignores `fim/rotated_credentials.json`, writes it with mode `0600`, and emits only redacted credential-rotation metadata to the ELK event log.

## CVE scanning and decision handling

The technical reference describes two scanners:

| Agent | Scanner/scope | Schedule |
|---|---|---|
| `cve_scanner_agent.py` | Debsecan/Debian package CVEs | Every 6 hours |
| `trivy_scanner_agent.py` | Trivy filesystem scan | Daily at 03:30 |

`fix_version_resolver.py` associates findings with available fixes, while `decision_engine.py` applies severity/exposure-aware policy. The documented behavior distinguishes:

- high/critical findings with a fix;
- findings with no fix, where an exposed service port may be blocked and escalated;
- shared-library findings requiring dependent-service assessment;
- medium findings for notify/log handling;
- low findings for record-only handling;
- failed or unsafe remediation that must be preserved and escalated.

Trivy is the main resource bottleneck, with the reference estimating approximately 200-400 MB during scanning. Its schedule/scope must be reduced on memory-constrained devices.

## Process validation and whitelisting

`process_monitor.py` uses a validated dynamic whitelist rather than blindly trusting every process present at initialization. The documented decision states are:

| State | Condition | Response |
|---|---|---|
| Clean | In whitelist and passes validation | Log as expected |
| Malicious | Not in whitelist and fails validation | Terminate immediately |
| Unwhitelisted but clean | Not in whitelist but passes validation layers | Escalate for review; do not kill |
| Whitelisted but invalid | In whitelist but fails identity/integrity validation | Terminate immediately |

This avoids treating “not previously seen” as equivalent to “malicious,” while still preventing whitelist poisoning from bypassing validation.

## Service recovery

`service_monitor.py` checks critical services and attempts restart. After three failed attempts, the documented policy blocks the service port with `iptables` and escalates. Container restrictions may prevent full firewall enforcement; a run can therefore succeed at detection/logging while enforcement is recorded as partial.

## Brute-force monitoring

`bruteforce_monitor.py` counts authentication failures, updates local block state, applies progressive handling, and emits evidence. Below-threshold activity is logged; repeated/threshold-crossing activity attempts a local block and may escalate to centralized orchestration.

## Telemetry and audit

`telemetry_daemon.py` stores samples in a SQLite `telemetry_queue`, batches unsent records, transfers them to the configured collector, and marks sent/failed state. Security events are also emitted as JSON so Logstash can route them to `iot-selfheal-*`.

An action is only counted as successful after verification, for example:

- restored file hash matches the trusted baseline;
- restarted service reports active;
- suspicious process is absent;
- block/escalation state is recorded;
- CVE decision passes the safety check;
- audit evidence exists in SQLite and ELK.

## Deployment

1. Copy the reviewed scripts to `/opt/self_healing/`.
2. Install the Python dependency with `python3 -m pip install -r requirements.txt`, then create `/var/log/self_healing/` with appropriate ownership.
3. Copy `schema/` and `config/` beside the deployed agents, then initialize the CVE database/cache with `init_cve_db.py`.
4. Initialize FIM only after the container is in its trusted state.
5. Review the dynamic process whitelist and monitored services.
6. Configure schedules for scanners, resolver, decision engine, FIM, and telemetry.
7. Configure Logstash `5000/tcp` and validate one JSON event end-to-end.
8. Run the SH-001 through SH-005 scenarios in the isolated testbed.

## Evaluated outcomes

| Case | Success |
|---|---:|
| File-integrity tampering | 5/6 (83.3%) |
| Service failure | 6/6 (100.00%) |
| Suspicious process activity | 5/6 (83.33%) |
| Brute-force activity | 6/6 (100%) |
| CVE/vulnerability decision | 3/4 (75.00%) |

These values are part of the 30/34 overall recovery/containment/safe-escalation result. See [Project results](../docs/results.md) for the complete project metrics and the distinction between live and offline evaluation.

## Known limitations preserved from the sources

- Same-device FIM backups are less robust than read-only or remote backups.
- The maintenance window should be combined with stronger source/identity trust.
- Dynamic process initialization can be poisoned if the device is already compromised.
- `iptables` may be unavailable or restricted inside containers; an nftables fallback is not implemented in the supplied bundle.
- Trivy can exceed the comfortable memory budget of very small IoT hardware.
- Automated vulnerability remediation must remain safety-bounded to avoid breaking services.
