-- Canonical schema inventory for the self-healing implementation.
--
-- Deployment note: cve_cache and action_log live in cve_cache.db, while
-- telemetry_queue lives in telemetry/telemetry.db. This combined file is for
-- review and documentation; use cve_cache.sql and telemetry.sql to initialize
-- their respective databases.

CREATE TABLE IF NOT EXISTS cve_cache (
    cve_id TEXT,
    package TEXT,
    severity TEXT,
    score REAL,
    last_checked TEXT,
    fix_version TEXT,
    is_latest INTEGER DEFAULT NULL,
    PRIMARY KEY (cve_id, package)
);

CREATE TABLE IF NOT EXISTS action_log (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id           TEXT,
    package          TEXT,
    severity         TEXT,
    action_taken     TEXT,
    result           TEXT,
    attempt_count    INTEGER DEFAULT 1,
    previous_version TEXT,
    reason           TEXT,
    timestamp        TEXT
);

CREATE TABLE IF NOT EXISTS telemetry_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    last_attempt_at TEXT,
    remote_filename TEXT
);
