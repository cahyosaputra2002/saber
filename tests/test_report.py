"""Report builder tests — hermetic: a temporary evidence store, no file leaks.

build_report / render_markdown / render_json / write_report are pure functions
over the store, so the assertions here are the report contract: findings and
triage line up, hashes propagate, and an empty engagement still renders.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from saber.core import EvidenceStore, Finding, Scope
from saber.core.report import (build_report, render_json, render_markdown,
                               write_report)


@pytest.fixture
def store(tmp_path: pytest.Path) -> EvidenceStore:
    return EvidenceStore(tmp_path / "t.db")


def _seed(store: EvidenceStore) -> None:
    store.record_finding(Finding("vulnscan", "victim.test", "critical",
                                 "Log4Shell [cve-2021-44228]", {"matched_at": "https://v/"}))
    store.record_finding(Finding("recon", "victim.test", "low",
                                 "open ports [22,80]", {}))
    store.record_finding(Finding("vulnscan", "other.test", "high",
                                 "SQLi [sqli]", {}))


def test_build_report_counts_by_severity(store: EvidenceStore) -> None:
    _seed(store)

    rep = build_report(store)

    assert rep["summary"] == {"targets": 2, "findings": 3,
                              "by_severity": {"critical": 1, "high": 1,
                                              "medium": 0, "low": 1, "info": 0}}


def test_build_report_groups_findings_by_target(store: EvidenceStore) -> None:
    _seed(store)

    rep = build_report(store)

    assert sorted(rep["targets"]) == ["other.test", "victim.test"]
    assert len(rep["targets"]["victim.test"]["findings"]) == 2


def test_build_report_includes_scope(store: EvidenceStore) -> None:
    _seed(store)

    rep = build_report(store, scope=Scope(allow=["10.10.14.0/24"], deny=["10.10.14.5"]))

    assert rep["scope"] == {"allow": ["10.10.14.0/24"], "deny": ["10.10.14.5"]}


def test_build_report_carries_evidence_hashes(store: EvidenceStore) -> None:
    """Chain of custody: the report must carry the sha256 of each finding blob."""
    _seed(store)

    rep = build_report(store)
    expected = {f["hash"] for f in store.all_findings()}

    got = {f["hash"] for t in rep["targets"].values() for f in t["findings"]}
    assert got == expected
    assert all(len(h) == 64 for h in got)


def test_build_report_empty_engagement(store: EvidenceStore) -> None:
    rep = build_report(store)

    assert rep["summary"]["findings"] == 0
    assert rep["targets"] == {}
    # empty engagement still renders without error
    assert "# Saber Engagement Report" in render_markdown(rep)


def test_build_report_attaches_triage(store: EvidenceStore) -> None:
    fid = store.record_finding(Finding("vulnscan", "victim.test", "high", "SQLi", {}))
    assert fid is not None
    store.record_triage(fid, "victim.test", 1, "critical", "chained with SSRF", "hash-1")

    rep = build_report(store)

    triage = rep["targets"]["victim.test"]["triage"]
    assert triage[0]["rank"] == 1
    assert triage[0]["priority"] == "critical"


def test_render_json_roundtrips(store: EvidenceStore) -> None:
    _seed(store)

    rep = build_report(store)
    back = json.loads(render_json(rep))

    assert back["summary"] == rep["summary"]


def test_render_markdown_orders_triage_before_findings(store: EvidenceStore) -> None:
    """An operator reads top-down; the model's ranking must come first."""
    fid = store.record_finding(Finding("vulnscan", "victim.test", "high", "SQLi", {}))
    assert fid is not None
    store.record_triage(fid, "victim.test", 1, "critical", "ranked first", "h")

    md = render_markdown(build_report(store))

    assert md.index("### Triage ranking") < md.index("### Findings")
    assert "ranked first" in md


def test_render_markdown_shows_truncated_evidence_hash(store: EvidenceStore) -> None:
    _seed(store)

    md = render_markdown(build_report(store))

    assert "…`" in md  # hash is shown truncated, not 64 chars of noise


def test_write_report_emits_both_formats(store: EvidenceStore, tmp_path: Path) -> None:
    _seed(store)

    out = write_report(build_report(store), tmp_path / "reports")

    md = Path(out["markdown"])
    js = Path(out["json"])
    assert md.exists() and js.exists()
    assert md.suffix == ".md" and js.suffix == ".json"
    assert "# Saber Engagement Report" in md.read_text(encoding="utf-8")
    assert json.loads(js.read_text(encoding="utf-8"))["summary"]["findings"] == 3


def test_write_report_creates_outdir(store: EvidenceStore, tmp_path: Path) -> None:
    out = write_report(build_report(store), tmp_path / "deep" / "nested")

    assert Path(out["markdown"]).exists()
