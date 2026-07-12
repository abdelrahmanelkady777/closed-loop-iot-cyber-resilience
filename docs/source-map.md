# Source Map

| Repository content | Primary supplied source |
|---|---|
| IEEE publication title and conference-paper narrative | `2026048203.pdf` |
| Full project architecture, implementation, figures, and quantitative results | `FinalFinal.pdf` |
| Extended research architecture and later AI-SOAR framing | `IoT_self_healing_Q1 (45).pdf` |
| Self-healing modules, policies, schedules, and limitations | `self_healing_complete (1).pdf` |
| Executable self-healing Python modules | `self_healing_files (2).tar.gz` |
| Vulnerable Debian container provisioning and service configuration | `VulnLab_Documentation.docx` |
| Live attack/fault commands and T0-T7 evidence design | `Observer_Live_Attack_Scenarios (1).docx` |
| Overlay and host-to-lab routing | `EVE-NG ZeroTier Network Routing Configuration Guide.pdf` |
| Final network device, routing, IDS, Filebeat, logging, persistence, and verification blocks | `network_lab_documentation_updated (1).pdf` plus contributor confirmation that final FortiGate transport is reliable TCP `5514` |
| Corrected physical topology and interfaces | `Screenshot (766).png` plus user clarification |

Where the sources use different system/version labels, this repository preserves the label appropriate to the cited result rather than silently merging versions.

## Constructed implementation boundaries

- `network-infra/ids/local.rules` is a final consolidated ruleset. The two reconnaissance SIDs/messages are grounded in the real alert screenshot; their missing historical threshold clauses are consolidated with the updated documented rule policy. Remaining lifecycle rules come from the updated network documentation.
- The Filebeat files combine the documented real destination/module fragments with sanitized `observer` metadata so the two sensors remain distinguishable.
- `container-testbed/docker-compose.yml` is a syntax-correct translation of the documented `docker run` state. It does not claim to be the missing original Compose file or Dockerfile.
- The self-healing JSON files externalize constants from the supplied Python implementation. The agents were refactored to read those files, preserving the original default policy.
- The updated network PDF contains an earlier FortiGate `5140/UDP` example. The repository uses the contributor-confirmed final `5514/TCP` transport throughout.
