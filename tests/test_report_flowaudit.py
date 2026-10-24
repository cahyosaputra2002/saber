"""FlowAudit report tests — hermetic: a temporary evidence store, no files.

FlowAudit is the client-facing format (ported from
pentest-audit/templates/audit-report.md). The assertions here are the
format contract: verdict reflects severity, backlog maps critical->P0 etc,
the top fix is severity-first, the rerun diff identifies findings by
(module, target, title), and modules that ran clean are celebrated.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from saber.cli.app import app
from saber.core import EvidenceStore, Finding, Scope
from saber.core.report import (build_report, flow_health_score,
                               flow_remediation, render_flowaudit)

runner = CliRunner()


@pytest.fixture
def store(tmp_path: pytest.Path) -> EvidenceStore:
    return EvidenceStore(tmp_path / "t.db")


def _seed_full(store: EvidenceStore) -> None:
    store.record_finding(Finding("php2shell", "victim.test", "critical",
                                 "Web shell terbukti", {"url": "https://v/s.php"}))
    store.record_finding(Finding("vulnscan", "victim.test", "high",
                                 "SQLi", {"matched_at": "https://v/"}))
    store.record_finding(Finding("recon", "victim.test", "medium",
                                 "Banner version leak", {}))
    store.record_finding(Finding("recon", "victim.test", "low",
                                 "open ports", {}))
    store.record_finding(Finding("recon", "other.test", "info",
                                 "host info", {}))


def test_flowaudit_empty_report_renders(store: EvidenceStore) -> None:
    md = render_flowaudit(build_report(store))

    assert "Bersih pada lingkup ini" in md
    assert "**Skor:** 100 / 100" in md
    assert "tidak ada distribusi" in md  # no findings -> no mermaid pie
    assert "tidak ada fix utama" in md


def test_flowaudit_verdict_critical_blocks_release(store: EvidenceStore) -> None:
    _seed_full(store)

    md = render_flowaudit(build_report(store))

    assert "Belum layak rilis" in md


def test_flowaudit_verdict_high_only_delays_release(store: EvidenceStore) -> None:
    store.record_finding(Finding("vulnscan", "v.test", "high", "SQLi", {}))

    md = render_flowaudit(build_report(store))

    assert "Rilis tertahan" in md


def test_flowaudit_priority_mapping_and_order(store: EvidenceStore) -> None:
    """critical->P0, high->P1, medium/low/info->P2; rows in that order."""
    _seed_full(store)

    md = render_flowaudit(build_report(store))
    backlog = md.split("## 5. Backlog")[1].split("## 6.")[0]

    assert "| P0 |" in backlog
    assert "| P1 |" in backlog
    assert "| P2 |" in backlog
    assert backlog.index("| P0 |") < backlog.index("| P1 |") < backlog.index("| P2 |")


def test_flowaudit_top_fix_is_severity_first(store: EvidenceStore) -> None:
    _seed_full(store)

    md = render_flowaudit(build_report(store))
    showcase = md.split("## 4. SATU fix utama")[1].split("## 5.")[0]

    assert "php2shell" in showcase
    assert "Web shell terbukti" in showcase


def test_flowaudit_top_fix_uses_triage_rank_to_break_ties(
        store: EvidenceStore) -> None:
    """Same severity: the triage-ranked finding wins the showcase."""
    a = store.record_finding(Finding("vulnscan", "v.test", "high", "AAA", {}))
    b = store.record_finding(Finding("recon", "v.test", "high", "BBB", {}))
    assert a is not None and b is not None
    store.record_triage(b, "v.test", 1, "high", "exploitable now", "h")
    store.record_triage(a, "v.test", 2, "high", "needs creds", "h")

    md = render_flowaudit(build_report(store))
    showcase = md.split("## 4. SATU fix utama")[1].split("## 5.")[0]

    assert "BBB" in showcase


def test_flowaudit_health_score_weighting() -> None:
    assert flow_health_score({}) == 100
    assert flow_health_score({"critical": 1}) == 75
    assert flow_health_score({"high": 2, "medium": 1}) == 76
    assert flow_health_score({"critical": 5}) == 0  # floored, not negative
    assert flow_health_score({"info": 9}) == 100  # info costs nothing


def test_flowaudit_remediation_known_module_and_fallback() -> None:
    php = flow_remediation("php2shell", "critical")
    assert "Anggap kompromi" in php
    sql = flow_remediation("sqlmap", "high")
    assert "prepared statements" in sql
    # unknown module -> priority generic
    gen = flow_remediation("something-new", "medium")
    assert "Masukkan backlog" in gen
    gen0 = flow_remediation("something-new", "critical")
    assert "Anggap kompromi" in gen0


def test_flowaudit_modules_ran_clean_listed(store: EvidenceStore) -> None:
    """recon audits (runs) but only vulnscan finds -> recon runs clean."""
    store.audit(actor="recon", action="recon.start", target="victim.test")
    store.record_finding(Finding("vulnscan", "victim.test", "high", "SQLi", {}))

    md = render_flowaudit(build_report(store))
    section = md.split("## 7. Yang sudah benar")[1].split("## 8.")[0]

    assert "`recon` berjalan, 0 finding" in section
    assert "vulnscan" not in section
    # CLI actor is a system actor, not a module — never listed
    store.audit(actor="cli", action="scan.start", target="victim.test")
    md = render_flowaudit(build_report(store))
    assert "`cli`" not in md.split("## 7. Yang sudah benar")[1].split("## 8.")[0]


def test_flowaudit_build_report_has_modules_run(store: EvidenceStore) -> None:
    store.audit(actor="recon", action="recon.start", target="victim.test")

    rep = build_report(store)

    assert rep["modules_run"] == ["recon"]


def test_flowaudit_rerun_diff_identifies_by_module_target_title(
        tmp_path: Path) -> None:
    prev_store = EvidenceStore(tmp_path / "prev.db")
    prev_store.record_finding(Finding("vulnscan", "v.test", "critical",
                                      "Old critical", {}))
    prev_store.record_finding(Finding("recon", "v.test", "low", "Old low", {}))
    prev_rep = build_report(prev_store)
    prev_store.close()

    now_store = EvidenceStore(tmp_path / "now.db")
    now_store.record_finding(Finding("vulnscan", "v.test", "critical",
                                     "Old critical", {}))
    now_store.record_finding(Finding("vulnscan", "v.test", "high",
                                     "New high", {}))
    now_rep = build_report(now_store)
    now_store.close()

    md = render_flowaudit(now_rep, prev=prev_rep)
    diff = md.split("## 8. Rerun & diff")[1].split("## 9.")[0]

    # the low finding was fixed by the client -> closed
    assert "Closed (sebelumnya ada, sekarang hilang): **1**" in diff
    assert "- [x] `recon` Old low" in diff
    assert "New (sekarang ada, sebelumnya tidak): **1**" in diff
    assert "- [+] `vulnscan` New high" in diff
    assert "Still open: **1**" in diff
    trend = md.split("## 9.")[1].split("## 10.")[0]
    # prev: 100-25(critical)-1(low)=74; now: 100-25(critical)-10(new high)=65
    assert "74 -> 65 / 100" in trend


def test_flowaudit_rerun_without_prev_gives_instructions(
        store: EvidenceStore) -> None:
    _seed_full(store)

    md = render_flowaudit(build_report(store), prev=None)

    assert "run pertama" in md
    assert "--prev" in md


def test_flowaudit_mermaid_pie_present_with_findings(store: EvidenceStore) -> None:
    _seed_full(store)

    md = render_flowaudit(build_report(store))

    assert "```mermaid" in md
    assert '"Critical" : 1' in md
    assert '"Info" : 1' in md


def test_flowaudit_scope_metadata(store: EvidenceStore) -> None:
    store.audit(actor="recon", action="recon.start", target="victim.test")
    rep = build_report(store, scope=Scope(allow=["10.10.14.0/24"],
                                          deny=["10.10.14.5"]))

    md = render_flowaudit(rep)

    assert "`10.10.14.0/24`" in md
    assert "`10.10.14.5`" in md


def test_cli_report_flowaudit_writes_markdown_and_json(
        tmp_path: Path) -> None:
    db = tmp_path / "saber.db"
    store = EvidenceStore(db)
    _seed_full(store)
    store.audit(actor="recon", action="recon.start", target="victim.test")
    store.close()
    outdir = tmp_path / "reports"

    result = runner.invoke(app, [
        "report", "--db", str(db), "--outdir", str(outdir),
        "--style", "flowaudit",
    ])

    assert result.exit_code == 0, result.stdout
    md = (outdir / "report_flowaudit.md").read_text(encoding="utf-8")
    assert "Belum layak rilis" in md
    assert (outdir / "report.json").exists()


def test_cli_report_flowaudit_rejects_unknown_style(
        tmp_path: Path) -> None:
    db = tmp_path / "saber.db"
    EvidenceStore(db).close()

    result = runner.invoke(app, [
        "report", "--db", str(db), "--outdir", str(tmp_path / "o"),
        "--style", "bogus",
    ])

    assert result.exit_code == 2
    assert "unknown style" in result.stdout


def test_cli_report_flowaudit_prev_missing_exits(
        tmp_path: Path) -> None:
    db = tmp_path / "saber.db"
    EvidenceStore(db).close()

    result = runner.invoke(app, [
        "report", "--db", str(db), "--outdir", str(tmp_path / "o"),
        "--style", "flowaudit", "--prev", str(tmp_path / "nope.json"),
    ])

    assert result.exit_code == 2
    assert "previous report not found" in result.stdout


def test_cli_report_flowaudit_prev_roundtrip(
        tmp_path: Path) -> None:
    """prev JSON from an earlier run produces the diff section."""
    prev_db = tmp_path / "prev.db"
    store = EvidenceStore(prev_db)
    store.record_finding(Finding("recon", "v.test", "low", "Old low", {}))
    store.close()
    prev_out = tmp_path / "prev_reports"
    r1 = runner.invoke(app, ["report", "--db", str(prev_db),
                             "--outdir", str(prev_out), "--style", "flowaudit"])
    assert r1.exit_code == 0, r1.stdout

    now_db = tmp_path / "now.db"
    store2 = EvidenceStore(now_db)
    store2.record_finding(Finding("vulnscan", "v.test", "critical", "New", {}))
    store2.close()

    r2 = runner.invoke(app, [
        "report", "--db", str(now_db), "--outdir", str(tmp_path / "now_reports"),
        "--style", "flowaudit", "--prev", str(prev_out / "report.json"),
    ])

    assert r2.exit_code == 0, r2.stdout
    md = (tmp_path / "now_reports" / "report_flowaudit.md").read_text(
        encoding="utf-8")
    assert "Closed (sebelumnya ada" in md
    assert "- [x] `recon` Old low" in md
