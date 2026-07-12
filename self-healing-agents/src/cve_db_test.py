import sqlite3

DB_PATH = "/opt/self_healing/cve_cache.db"


def store_cve(cve_id, severity, score):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT OR REPLACE INTO cve_cache
        (cve_id, severity, score, last_checked)
        VALUES (?, ?, ?, datetime('now'))
        """,
        (cve_id, severity, score)
    )

    conn.commit()
    conn.close()

    print("Stored CVE:", cve_id)


def get_cached_cve(cve_id):

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute(
        "SELECT severity, score FROM cve_cache WHERE cve_id=?",
        (cve_id,)
    )

    result = cursor.fetchone()

    conn.close()

    return result


# ---- TEST ----

store_cve("CVE-TEST-0001", "CRITICAL", 9.8)

result = get_cached_cve("CVE-TEST-0001")

print("Database returned:", result)
