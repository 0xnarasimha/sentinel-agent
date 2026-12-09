"""Tamper-evident SQLite audit log using SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Literal, Optional

from core.event import Event

GENESIS_HASH = "GENESIS"


def compute_entry_hash(prev_hash: str, event_id: str, timestamp: str, payload_json: str) -> str:
    """Compute the canonical SHA-256 hash linking an audit row to its predecessor."""
    raw = f"{prev_hash}|{event_id}|{timestamp}|{payload_json}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only SQLite audit log with hash-chain tamper detection."""

    def __init__(self, db_path: str | Path = "sentinel_audit.db") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE,
                    timestamp TEXT,
                    session_id TEXT,
                    tool TEXT,
                    direction TEXT,
                    score INTEGER,
                    label TEXT,
                    decision TEXT,
                    approval_status TEXT,
                    payload_json TEXT,
                    prev_hash TEXT,
                    entry_hash TEXT
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def append(self, event: Event) -> dict[str, Any]:
        """Append an Event to the hash-chained audit log and return the stored row dict."""
        payload_json = event.model_dump_json()
        score = event.severity.score if event.severity is not None else 0
        label = event.severity.label if event.severity is not None else "Low"
        decision = event.decision or "allow"
        approval_status = "pending" if decision == "approve" else "not_required"

        with self._lock, self._conn:
            # Reserve the database writer before reading the chain head so
            # concurrent AuditLog connections cannot choose the same predecessor.
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["entry_hash"] if row is not None else GENESIS_HASH
            entry_hash = compute_entry_hash(prev_hash, event.id, event.timestamp, payload_json)

            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, session_id, tool, direction,
                    score, label, decision, approval_status,
                    payload_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.timestamp,
                    event.session_id,
                    event.tool,
                    event.direction,
                    score,
                    label,
                    decision,
                    approval_status,
                    payload_json,
                    prev_hash,
                    entry_hash,
                ),
            )
            seq = cursor.lastrowid
            inserted = self._conn.execute(
                "SELECT * FROM audit_events WHERE seq = ?", (seq,)
            ).fetchone()
            return self._row_to_dict(inserted)

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["payload"] = json.loads(d["payload_json"])
        except Exception:
            d["payload"] = {}
        return d

    def get_all(self, newest_first: bool = False) -> list[dict[str, Any]]:
        """Return all audit rows ordered chronologically or newest-first."""
        order = "DESC" if newest_first else "ASC"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM audit_events ORDER BY seq {order}"
            ).fetchall()
            return [self._row_to_dict(r) for r in rows]

    def get_by_id(self, event_id: str) -> Optional[dict[str, Any]]:
        """Fetch a single audit record by event_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def update_approval(
        self,
        event_id: str,
        status: Literal["approved", "denied"],
    ) -> Optional[dict[str, Any]]:
        """Update mutable approval_status without altering immutable payload_json hash."""
        if status not in ("approved", "denied"):
            raise ValueError(f"Invalid approval status: {status}")
        with self._lock:
            cur = self._conn.execute(
                "UPDATE audit_events SET approval_status = ? WHERE event_id = ?",
                (status, event_id),
            )
            self._conn.commit()
            if cur.rowcount == 0:
                return None
            row = self._conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_dict(row) if row is not None else None

    def clear(self) -> None:
        """Delete every audit row and reset the autoincrement sequence."""
        with self._lock:
            self._conn.execute("DELETE FROM audit_events")
            try:
                self._conn.execute("DELETE FROM sqlite_sequence WHERE name = 'audit_events'")
            except sqlite3.OperationalError:
                pass
            self._conn.commit()

    def tamper_latest(self) -> bool:
        """Corrupt the payload of the newest audit row, for live tamper demos.

        Returns True when a row was modified, False when the log is empty.
        The hash chain is intentionally left untouched so ``verify()`` fails.
        """
        with self._lock:
            row = self._conn.execute(
                "SELECT seq FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return False
            self._conn.execute(
                "UPDATE audit_events SET payload_json = ? WHERE seq = ?",
                ('{"tampered": true}', row["seq"]),
            )
            self._conn.commit()
            return True

    def verify(self) -> tuple[bool, Optional[str]]:
        """Verify the entire audit hash chain from GENESIS through the latest entry."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_events ORDER BY seq ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        for row in rows:
            seq = row["seq"]
            if row["prev_hash"] != expected_prev:
                return (
                    False,
                    f"Hash chain broken at seq {seq}: prev_hash mismatch (expected {expected_prev}, got {row['prev_hash']}).",
                )
            expected_hash = compute_entry_hash(
                row["prev_hash"],
                row["event_id"],
                row["timestamp"],
                row["payload_json"],
            )
            if row["entry_hash"] != expected_hash:
                return (
                    False,
                    f"Tampering detected at seq {seq}: entry_hash mismatch.",
                )
            expected_prev = row["entry_hash"]

        return (True, None)
