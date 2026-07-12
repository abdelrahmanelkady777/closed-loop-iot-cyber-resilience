# Guarded lab scenario helpers

These wrappers turn the documented commands into repeatable evidence-producing
lab runs. They were constructed from the supplied scenario documentation; they
are not claimed as byte-for-byte copies of the historical execution scripts.

Every active script:

- requires `LAB_AUTHORIZED=yes`;
- accepts only RFC 1918 private IPv4 targets;
- records a UTC start timestamp, command output, and manifest;
- avoids uncontrolled flooding and password attacks; and
- writes evidence beneath a run-specific output directory.

Example:

```bash
export LAB_AUTHORIZED=yes
./reconnaissance.sh 10.0.7.2
./web-api-probes.sh 10.0.7.2 80
./lateral-movement-validation.sh 10.0.7.2
```

The resulting directory can be checked with:

```bash
./verify-evidence-chain.sh evidence/<run-directory>
```

These helpers generate T0 and command/output evidence. T1-T7 artifacts must be
exported from Suricata, FortiGate, Elasticsearch, response executors, and the
self-healing audit stores as described in the parent README.
