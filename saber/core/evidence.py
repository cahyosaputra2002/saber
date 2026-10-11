"""Evidence store: append-only audit log + finding records in SQLite.

The audit log is Saber's chain of custody. It is enabled by default and can be
disabled by the operator — but every run prints a warning when it is off, so the
choice is never silent.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    module TEXT NOT NULL,
    target TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    evidence TEXT NOT NULL,          -- JSON blob
    hash TEXT NOT NULL               -- sha256 of evidence blob
);

CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);
"""


@dataclass
class Finding:
    module: str
    target: str
    severity: str
    title: str
    evidence: dict[str, Any]

    def to_row(self) -> tuple[float, str, str, str, str, str, str]:
        blob = json.dumps(self.evidence, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(blob.encode("utf-8")).hexdigest()
        return (time.time(), self.module, self.target, self.severity, self.title, blob, digest)


class EvidenceStore:
    def __init__(self, path: str | Path, enabled: bool = True, hash_artifacts: bool = True) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self.hash_artifacts = hash_artifacts
        if self.enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path))
            self._conn.executescript(SCHEMA)
            self._conn.commit()
        else:
            self._conn = None  # type: ignore[assignment]

    # ---------- audit ----------

    def audit(self, actor: str, action: str, target: str, detail: Any = "") -> None:
        if not self.enabled:
            return
        assert self._conn is not None
        self._conn.execute(
            "INSERT INTO audit_log (ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
            (time.time(), actor, action, target, json.dumps(detail, default=str)),
        )
        self._conn.commit()

    # ---------- findings ----------

    def record_finding(self, finding: Finding) -> int | None:
        if not self.enabled:
            return None
        assert self._conn is not None
        cur = self._conn.execute(
            "INSERT INTO findings (ts, module, target, severity, title, evidence, hash)"
            " VALUES (?,?,?,?,?,?,?)",
            finding.to_row(),
        )
        self._conn.commit()
        return cur.lastrowid

    def findings_for(self, target: str) -> list[dict[str, Any]]:
        if not self.enabled:
            return []
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT id, ts, module, target, severity, title, evidence FROM findings WHERE target = ?"
            " ORDER BY ts",
            (target,),
        ).fetchall()
        return [
            {"id": r[0], "ts": r[1], "module": r[2], "target": r[3], "severity": r[4],
             "title": r[5], "evidence": json.loads(r[6])}
            for r in rows
        ]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]
