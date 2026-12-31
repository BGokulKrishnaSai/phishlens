"""SQLite storage for scanned emails and the connected Gmail account."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from .config import DB_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS emails (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    from_name TEXT NOT NULL DEFAULT '',
    from_email TEXT NOT NULL DEFAULT '',
    to_email TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    received_at TEXT NOT NULL,
    score REAL NOT NULL,
    verdict TEXT NOT NULL,
    signals TEXT NOT NULL DEFAULT '[]',
    links TEXT NOT NULL DEFAULT '[]',
    scanned_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_emails_source_time
    ON emails (source, received_at DESC);

CREATE TABLE IF NOT EXISTS account (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    email TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    picture TEXT NOT NULL DEFAULT '',
    access_token TEXT NOT NULL,
    refresh_token TEXT NOT NULL DEFAULT '',
    token_expiry REAL NOT NULL DEFAULT 0,
    connected_at TEXT NOT NULL
);
"""


def utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH, timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA journal_mode=WAL")
    return connection


def init_db() -> None:
    with get_connection() as connection:
        connection.executescript(SCHEMA)


def insert_email(record: dict[str, Any]) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT OR IGNORE INTO emails (
                id, source, from_name, from_email, to_email, subject,
                snippet, body, received_at, score, verdict, signals, links,
                scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["id"],
                record["source"],
                record["from_name"],
                record["from_email"],
                record["to_email"],
                record["subject"],
                record["snippet"],
                record["body"],
                record["received_at"],
                record["score"],
                record["verdict"],
                json.dumps(record["signals"]),
                json.dumps(record["links"]),
                record["scanned_at"],
            ),
        )


def email_exists(email_id: str) -> bool:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT 1 FROM emails WHERE id = ?", (email_id,)
        ).fetchone()
    return row is not None


def _summary(row: sqlite3.Row) -> dict[str, Any]:
    signals = json.loads(row["signals"] or "[]")
    links = json.loads(row["links"] or "[]")
    return {
        "id": row["id"],
        "source": row["source"],
        "from_name": row["from_name"],
        "from_email": row["from_email"],
        "subject": row["subject"],
        "snippet": row["snippet"],
        "received_at": row["received_at"],
        "score": row["score"],
        "verdict": row["verdict"],
        "signal_count": len(signals),
        "link_count": len(links),
        "flagged_links": sum(1 for link in links if link.get("flags")),
        "scanned_at": row["scanned_at"],
    }


def _detail(row: sqlite3.Row) -> dict[str, Any]:
    item = _summary(row)
    item.update(
        {
            "to_email": row["to_email"],
            "body": row["body"],
            "signals": json.loads(row["signals"] or "[]"),
            "links": json.loads(row["links"] or "[]"),
        }
    )
    return item


def list_emails(source: str) -> list[dict[str, Any]]:
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM emails WHERE source = ? ORDER BY received_at DESC",
            (source,),
        ).fetchall()
    return [_summary(row) for row in rows]


def get_email_detail(email_id: str) -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT * FROM emails WHERE id = ?", (email_id,)
        ).fetchone()
    return _detail(row) if row is not None else None


def count_emails(source: str) -> int:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT COUNT(*) AS count FROM emails WHERE source = ?", (source,)
        ).fetchone()
    return int(row["count"])


def last_scanned_at(source: str) -> str | None:
    with get_connection() as connection:
        row = connection.execute(
            "SELECT MAX(scanned_at) AS latest FROM emails WHERE source = ?",
            (source,),
        ).fetchone()
    return row["latest"] if row and row["latest"] else None


def delete_emails_by_source(source: str) -> None:
    with get_connection() as connection:
        connection.execute("DELETE FROM emails WHERE source = ?", (source,))


def get_account() -> dict[str, Any] | None:
    with get_connection() as connection:
        row = connection.execute("SELECT * FROM account WHERE id = 1").fetchone()
    return dict(row) if row is not None else None


def save_account(
    *,
    email: str,
    name: str,
    picture: str,
    access_token: str,
    refresh_token: str,
    token_expiry: float,
) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO account (
                id, email, name, picture, access_token, refresh_token,
                token_expiry, connected_at
            ) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                email = excluded.email,
                name = excluded.name,
                picture = excluded.picture,
                access_token = excluded.access_token,
                refresh_token = CASE
                    WHEN excluded.refresh_token != '' THEN excluded.refresh_token
                    ELSE account.refresh_token
                END,
                token_expiry = excluded.token_expiry,
                connected_at = excluded.connected_at
            """,
            (
                email,
                name,
                picture,
                access_token,
                refresh_token,
                token_expiry,
                utc_now(),
            ),
        )


def update_account_tokens(
    *, access_token: str, refresh_token: str, token_expiry: float
) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            UPDATE account
            SET access_token = ?, refresh_token = ?, token_expiry = ?
            WHERE id = 1
            """,
            (access_token, refresh_token, token_expiry),
        )


def delete_account() -> None:
    with get_connection() as connection:
        connection.execute("DELETE FROM account WHERE id = 1")
