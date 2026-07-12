# Self-healing policy configuration

The supplied agents originally embedded policy constants directly in Python.
This directory externalizes the same values without changing their defaults.
`src/config_loader.py` loads these files and validates basic types.

The CVE scanner policy also fixes the Debian suite, fixed-vulnerability filter,
and subprocess timeout. Scanner commands are passed as argument vectors and
never use a command shell.

Set `SELF_HEALING_CONFIG_DIR` to override the configuration location. The
loader otherwise checks the repository layout and `/opt/self_healing/config`.

`process_whitelist.example.json` is deliberately stored under `examples/`, not
`config/`: the active whitelist is generated from the trusted running state by
`process_monitor.py --init`. Do not copy the example blindly to a different
image.

Runtime databases, FIM hashes, blocked-IP state, backups, and rotated
credentials are intentionally excluded. The supplied archive contained a
generated Redis credential, which is not reproduced in this repository.
