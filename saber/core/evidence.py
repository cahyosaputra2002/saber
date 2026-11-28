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

from .securefile import harden_file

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

CREATE TABLE IF NOT EXISTS triage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    finding_id INTEGER NOT NULL,
    target TEXT NOT NULL,
    rank INTEGER NOT NULL,            -- 1 = highest priority
    priority TEXT NOT NULL,           -- critical | high | medium | low | info | candidate (policy-class gate downgrade, see triage plugin)
    rationale TEXT NOT NULL,
    evidence_hash TEXT NOT NULL       -- sha256 of the triaged finding blob
);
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
        return (
            time.time(),
            self.module,
            self.target,
            self.severity,
            self.title,
            blob,
            digest,
        )


class EvidenceStore:
    def __init__(
        self, path: str | Path, enabled: bool = True, hash_artifacts: bool = True
    ) -> None:
        self.path = Path(path)
        self.enabled = enabled
        self.hash_artifacts = hash_artifacts
        if self.enabled:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path))
            self._conn.executescript(SCHEMA)
            self._conn.commit()
            # The evidence DB holds every finding and target string for the
            # engagement; keep it owner-only (no-op on Windows, where the
            # default ACL is already per-user).
            for suffix in ("", "-journal", "-wal"):
                harden_file(f"{self.path}{suffix}")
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

    def modules_run(self) -> list[str]:
        """Distinct non-CLI actors in the audit log — the modules that ran.

        Every plugin audits with ``actor=self.name`` (triage audits as
        ``triage``), so this is the as-run module list, independent of what
        produced findings. Used by the FlowAudit report's "yang sudah benar"
        section: modules that ran clean.
        """
        if not self.enabled:
            return []
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT DISTINCT actor FROM audit_log WHERE actor != 'cli' ORDER BY actor"
        ).fetchall()
        return [r[0] for r in rows]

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
            "SELECT id, ts, module, target, severity, title, evidence, hash FROM findings WHERE target = ?"
            " ORDER BY ts",
            (target,),
        ).fetchall()
        return [
            {
                "id": r[0],
                "ts": r[1],
                "module": r[2],
                "target": r[3],
                "severity": r[4],
                "title": r[5],
                "evidence": json.loads(r[6]),
                "hash": r[7],
            }
            for r in rows
        ]

    def all_findings(self) -> list[dict[str, Any]]:
        """Every finding across all targets, oldest first."""
        if not self.enabled:
            return []
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT id, ts, module, target, severity, title, evidence, hash"
            " FROM findings ORDER BY ts",
        ).fetchall()
        return [
            {
                "id": r[0],
                "ts": r[1],
                "module": r[2],
                "target": r[3],
                "severity": r[4],
                "title": r[5],
                "evidence": json.loads(r[6]),
                "hash": r[7],
            }
            for r in rows
        ]

    # ---------- triage ----------

    def record_triage(
        self,
        finding_id: int,
        target: str,
        rank: int,
        priority: str,
        rationale: str,
        evidence_hash: str,
    ) -> int | None:
        if not self.enabled:
            return None
        assert self._conn is not None
        cur = self._conn.execute(
            "INSERT INTO triage (ts, finding_id, target, rank, priority, rationale,"
            " evidence_hash) VALUES (?,?,?,?,?,?,?)",
            (time.time(), finding_id, target, rank, priority, rationale, evidence_hash),
        )
        self._conn.commit()
        return cur.lastrowid

    def triage_for(self, target: str) -> list[dict[str, Any]]:
        """Triage rows for a target, highest priority (rank 1) first."""
        if not self.enabled:
            return []
        assert self._conn is not None
        rows = self._conn.execute(
            "SELECT id, ts, finding_id, target, rank, priority, rationale, evidence_hash"
            " FROM triage WHERE target = ? ORDER BY rank",
            (target,),
        ).fetchall()
        return [
            {
                "id": r[0],
                "ts": r[1],
                "finding_id": r[2],
                "target": r[3],
                "rank": r[4],
                "priority": r[5],
                "rationale": r[6],
                "evidence_hash": r[7],
            }
            for r in rows
        ]

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]
