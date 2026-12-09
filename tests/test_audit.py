"""Tests for Phase 4 tamper-evident SQLite audit log."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

from audit.log import AuditLog
from core.event import Event, SeverityResult


def _make_event(idx: int, decision: str = "allow") -> Event:
    return Event(
        session_id="sess-audit",
        direction="outbound",
        tool="read_note",
        args={"idx": idx},
        source="user",
        trust="trusted",
        severity=SeverityResult(score=10 if decision == "allow" else 65, label="Low" if decision == "allow" else "High", reasons=["test"]),
        decision=decision,  # type: ignore[arg-type]
    )


def test_audit_append_five_events_and_verify(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    log = AuditLog(db_file)
    for i in range(5):
        log.append(_make_event(i))

    assert len(log.get_all()) == 5
    valid, err = log.verify()
    assert valid is True
    assert err is None
    log.close()


def test_audit_concurrent_connections_preserve_hash_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "audit.db"
    logs = [AuditLog(db_file) for _ in range(6)]
    start = Barrier(len(logs), timeout=5)

    def append_batch(log: AuditLog) -> None:
        start.wait()
        for i in range(15):
            log.append(_make_event(i))

    try:
        with ThreadPoolExecutor(max_workers=len(logs)) as executor:
            list(executor.map(append_batch, logs))

        assert len(logs[0].get_all()) == 90
        assert logs[0].verify() == (True, None)
    finally:
        for log in logs:
            log.close()


def test_audit_detects_sql_payload_tampering(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_tamper.db"
    log = AuditLog(db_file)
    for i in range(5):
        log.append(_make_event(i))
    log.close()

    conn = sqlite3.connect(db_file)
    conn.execute("UPDATE audit_events SET payload_json = '{\"tampered\": true}' WHERE seq = 3")
    conn.commit()
    conn.close()

    log2 = AuditLog(db_file)
    valid, err = log2.verify()
    assert valid is False
    assert err is not None
    assert "3" in err
    log2.close()


def test_audit_detects_deleted_row(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_delete.db"
    log = AuditLog(db_file)
    for i in range(5):
        log.append(_make_event(i))
    log.close()

    conn = sqlite3.connect(db_file)
    conn.execute("DELETE FROM audit_events WHERE seq = 2")
    conn.commit()
    conn.close()

    log2 = AuditLog(db_file)
    valid, err = log2.verify()
    assert valid is False
    assert err is not None
    log2.close()


def test_audit_update_approval_preserves_chain_validity(tmp_path: Path) -> None:
    db_file = tmp_path / "audit_approval.db"
    log = AuditLog(db_file)
    ev = _make_event(1, decision="approve")
    log.append(ev)
    updated = log.update_approval(ev.id, "approved")
    assert updated is not None
    assert updated["approval_status"] == "approved"

    valid, err = log.verify()
    assert valid is True
    assert err is None
    log.close()
