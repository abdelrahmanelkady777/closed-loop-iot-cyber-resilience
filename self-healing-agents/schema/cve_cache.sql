-- Runtime schema recovered from the supplied cve_cache.db.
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
