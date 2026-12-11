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
        with self._lock, self._conn:
            # Reserve the writer before reading the head, including across connections.
            self._conn.execute("BEGIN IMMEDIATE")
            return self._append_locked(event)

    def _append_locked(self, event: Event) -> dict[str, Any]:
        payload_json = event.model_dump_json(
            exclude={"args", "content", "normalized_text", "decoded_artifacts"}
        )
        score = event.severity.score if event.severity is not None else 0
        label = event.severity.label if event.severity is not None else "Low"
        decision = event.decision or "allow"
        approval_status = "pending" if event.kind == "decision" and decision == "approve" else "not_required"

        head = self._conn.execute(
            "SELECT entry_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = head["entry_hash"] if head is not None else GENESIS_HASH
        entry_hash = compute_entry_hash(prev_hash, event.id, event.timestamp, payload_json)
        cursor = self._conn.execute(
            """
            INSERT INTO audit_events (
                event_id, timestamp, session_id, tool, direction,
                score, label, decision, approval_status,
                payload_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event.id, event.timestamp, event.session_id, event.tool, event.direction,
             score, label, decision, approval_status, payload_json, prev_hash, entry_hash),
        )
        inserted = self._conn.execute(
            "SELECT * FROM audit_events WHERE seq = ?", (cursor.lastrowid,)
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
        *,
        actor: str = "unspecified reviewer",
    ) -> Optional[dict[str, Any]]:
        """Record the first resolution and update its display status in the same transaction."""
        if status not in ("approved", "denied"):
            raise ValueError(f"Invalid approval status: {status}")
        with self._lock, self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            row = self._conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if row is None or row["decision"] != "approve":
                return None
            if row["approval_status"] != "pending":
                return self._row_to_dict(row)

            self._append_locked(Event(
                session_id=row["session_id"], tool=row["tool"], direction=row["direction"],
                source="system", trust="trusted", kind="approval", related_event_id=event_id,
                actor=actor, resolution=status,
            ))
            self._conn.execute(
                "UPDATE audit_events SET approval_status = ? WHERE event_id = ?", (status, event_id)
            )
            updated = self._conn.execute(
                "SELECT * FROM audit_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return self._row_to_dict(updated)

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
        approval_rows: dict[str, tuple[sqlite3.Row, bool]] = {}
        resolutions: dict[str, str] = {}
        outbound_decisions: dict[str, tuple[sqlite3.Row, bool | None]] = {}
        outcomes: set[str] = set()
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
            try:
                payload = json.loads(row["payload_json"])
            except (ValueError, TypeError):
                return False, f"Unparseable audit payload at seq {seq}."
            if not isinstance(payload, dict):
                return False, f"Invalid audit payload at seq {seq}."
            kind = payload.get("kind")
            if kind is not None:
                for column in ("session_id", "tool", "direction"):
                    if row[column] != payload.get(column):
                        return False, f"Audit metadata mismatch at seq {seq}: {column}."
                severity = payload.get("severity") or {}
                if not isinstance(severity, dict):
                    return False, f"Invalid severity data at seq {seq}."
                if (row["decision"], row["score"], row["label"]) != (
                    payload.get("decision") or "allow", severity.get("score", 0),
                    severity.get("label", "Low"),
                ):
                    return False, f"Audit decision mismatch at seq {seq}."
            if row["decision"] == "approve" and (kind is None or kind == "decision"):
                approval_rows[row["event_id"]] = (row, kind is None)
            if kind == "decision" and row["direction"] == "outbound":
                outbound_decisions[row["event_id"]] = (row, payload.get("enforced"))
            if kind == "approval":
                parent = payload.get("related_event_id")
                resolution = payload.get("resolution")
                if (not isinstance(parent, str) or parent not in approval_rows or parent in resolutions
                        or resolution not in ("approved", "denied")):
                    return False, f"Invalid approval record at seq {seq}."
                resolutions[parent] = resolution
            if kind in ("result", "execution_error"):
                parent_id = payload.get("related_event_id")
                if not isinstance(parent_id, str) or parent_id not in outbound_decisions or parent_id in outcomes:
                    return False, f"Invalid outcome link at seq {seq}."
                parent, enforced = outbound_decisions[parent_id]
                if (row["session_id"], row["tool"], payload.get("enforced")) != (
                    parent["session_id"], parent["tool"], enforced
                ):
                    return False, f"Outcome does not match its decision at seq {seq}."
                if enforced and (
                    parent["decision"] == "block"
                    or (parent["decision"] == "approve" and resolutions.get(parent_id) != "approved")
                ):
                    return False, f"Outcome has no permitted dispatch at seq {seq}."
                outcomes.add(parent_id)

        for event_id, (row, legacy) in approval_rows.items():
            if legacy and event_id not in resolutions:
                continue  # Older logs stored only the approval status.
            if row["approval_status"] != resolutions.get(event_id, "pending"):
                return False, f"Approval status mismatch at seq {row['seq']}."

        return (True, None)
