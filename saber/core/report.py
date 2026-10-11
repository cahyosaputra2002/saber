"""Engagement report builder — Markdown + JSON from the evidence store.

The report is a derived artifact: every line is traceable to a row in saber.db.
Findings carry their sha256 evidence hash so a reader can verify a printed
finding matches the recorded one (chain of custody).

Two pure functions over a data structure:
  - build_report(): assemble the engagement summary from the evidence store
  - render_markdown() / render_json(): serialize it

No I/O of its own; the CLI decides where files land.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .evidence import EvidenceStore
from .scope import Scope

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_report(store: EvidenceStore, scope: Scope | None = None,
                 meta: dict[str, Any] | None = None) -> dict[str, Any]:
    """Assemble the full engagement report from recorded evidence.

    Reads findings and triage for every target that has either. Targets that
    were scanned but produced nothing still appear (with empty sections) so the
    report reflects the engagement as-run, not just the noisy hosts.
    """
    findings = store.all_findings()
    targets: dict[str, Any] = {}

    for f in findings:
        t = targets.setdefault(f["target"], {"findings": []})
        t["findings"].append(f)

    # triage rows attach to targets that have findings
    for target in list(targets):
        rows = store.triage_for(target)
        if rows:
            targets[target]["triage"] = rows

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    return {
        "title": "Saber Engagement Report",
        "generated_at": _iso(time.time()),
        "meta": meta or {},
        "scope": {"allow": list(scope.allow) if scope else [], "deny": list(scope.deny) if scope else []},
        "summary": {
            "targets": len(targets),
            "findings": len(findings),
            "by_severity": counts,
        },
        "targets": targets,
    }


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=False, default=str)


def render_markdown(report: dict[str, Any]) -> str:
    """Human-readable engagement report.

    Ordering is deliberate: executive summary first (counts), then per-target
    detail with triage rank ahead of raw findings — an operator reading top-down
    hits the model's prioritization before the scanner's raw severity list.
    """
    s = report["summary"]
    out: list[str] = [
        f"# {report['title']}",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        "## Summary",
        "",
        f"- Targets with results: **{s['targets']}**",
        f"- Total findings: **{s['findings']}**",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    for sev in SEVERITY_ORDER:
        n = s["by_severity"].get(sev, 0)
        if n:
            out.append(f"| {sev.upper()} | {n} |")
    if s["findings"] == 0:
        out.append("| — | 0 |")

    scope = report.get("scope") or {}
    if scope.get("allow") or scope.get("deny"):
        out += ["", "## Engagement scope", ""]
        if scope.get("allow"):
            out.append("**Allowed:** " + ", ".join(f"`{a}`" for a in scope["allow"]))
        if scope.get("deny"):
            out.append("**Denied:** " + ", ".join(f"`{d}`" for d in scope["deny"]))
        out.append("")

    for target, body in sorted((report.get("targets") or {}).items()):
        findings = body.get("findings") or []
        triage = body.get("triage") or []
        out += ["", f"## Target: `{target}`", "", f"**{len(findings)} finding(s)**", ""]

        if triage:
            out += ["### Triage ranking", "",
                    "| Rank | Severity | Title | Priority | Rationale |",
                    "|---|---|---|---|---|"]
            by_fid = {f["id"]: f for f in findings}
            for row in triage:
                f = by_fid.get(row["finding_id"], {})
                out.append(
                    f"| {row['rank']} | {str(f.get('severity', '')).upper()} "
                    f"| {f.get('title', '(missing finding)')} "
                    f"| **{row['priority'].upper()}** | {row['rationale']} |"
                )
            out.append("")

        if findings:
            out += ["### Findings", "",
                    "| Severity | Module | Title | Evidence hash |",
                    "|---|---|---|---|"]
            for f in findings:
                out.append(
                    f"| {f['severity'].upper()} | `{f['module']}` | {f['title']} "
                    f"| `{str(f.get('hash', ''))[:16]}…` |"
                )
            out += [""]

    out += ["", "## Evidence integrity", "",
            "Every finding above is recorded in `saber.db` with a sha256 hash of its",
            "evidence blob. Verify a printed finding against the store before acting",
            "on it; a mismatch means this report was edited after generation.",
            ""]
    return "\n".join(out)


def write_report(report: dict[str, Any], outdir: str | Path,
                 name: str = "report") -> dict[str, str]:
    """Render both formats into `outdir`. Returns the paths written."""
    d = Path(outdir)
    d.mkdir(parents=True, exist_ok=True)
    md = d / f"{name}.md"
    js = d / f"{name}.json"
    md.write_text(render_markdown(report), encoding="utf-8")
    js.write_text(render_json(report), encoding="utf-8")
    return {"markdown": str(md), "json": str(js)}


__all__ = ["build_report", "render_markdown", "render_json", "write_report"]
