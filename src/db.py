import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("leakguard.db")


def init_db(db_path: Path = DB_PATH) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS findings (
                sha256_hash TEXT PRIMARY KEY,
                rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                masked_value TEXT NOT NULL,
                entropy REAL NOT NULL,
                source TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                hit_count INTEGER NOT NULL DEFAULT 1
            )
            """
        )


def upsert_finding(finding: dict, source: str = "paste", db_path: Path = DB_PATH) -> bool:
    """Stores a masked finding deduplicated by SHA-256 hash. Returns True if new."""
    init_db(db_path)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with sqlite3.connect(db_path) as conn:
        exists = conn.execute(
            "SELECT 1 FROM findings WHERE sha256_hash = ?",
            (finding["sha256_hash"],),
        ).fetchone()
        conn.execute(
            """
            INSERT INTO findings
              (sha256_hash, rule, severity, masked_value, entropy, source, first_seen, last_seen, hit_count)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            ON CONFLICT(sha256_hash) DO UPDATE SET
              last_seen = excluded.last_seen,
              hit_count = hit_count + 1
            """,
            (
                finding["sha256_hash"],
                finding["rule"],
                finding["severity"],
                finding["masked_value"],
                finding["entropy"],
                source,
                now,
                now,
            ),
        )
    return exists is None


def get_findings(limit: int = 50, db_path: Path = DB_PATH) -> list:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT sha256_hash, rule, severity, masked_value, entropy, source,
                   first_seen, last_seen, hit_count
            FROM findings
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_metrics(db_path: Path = DB_PATH) -> dict:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        unique_secrets, total_hits = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(hit_count), 0) FROM findings"
        ).fetchone()
        by_sev = dict(
            conn.execute(
                "SELECT severity, COUNT(*) FROM findings GROUP BY severity"
            ).fetchall()
        )
    return {
        "unique_secrets": unique_secrets,
        "total_hits": total_hits,
        "by_severity": {
            "CRITICAL": by_sev.get("CRITICAL", 0),
            "HIGH": by_sev.get("HIGH", 0),
            "MEDIUM": by_sev.get("MEDIUM", 0),
        },
    }
