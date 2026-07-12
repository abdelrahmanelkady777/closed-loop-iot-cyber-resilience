import sqlite3

DB_PATH = "/opt/self_healing/cve_cache.db"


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


# ----- TEST -----

cve = "CVE-TEST-0001"

result = get_cached_cve(cve)

if result:

    severity, score = result

    print("CVE found in cache:")
    print("Severity:", severity)
    print("Score:", score)

else:

    print("CVE not found in cache")
