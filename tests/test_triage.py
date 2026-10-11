"""Triage plugin tests — hermetic: no model endpoint is ever contacted.

A stub LlmProvider answers deterministically, so prompt construction, hostile
model output, fallback ranking, and evidence recording are all asserted without
network. This is the contract that makes triage safe to ship: a broken or
hallucinating model degrades to a usable ranking instead of crashing the run.
"""

from __future__ import annotations

import json

import pytest

from saber.core import EvidenceStore, Finding, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.llm import LlmError
from saber.plugins.triage import TriagePlugin


def _finding(store: EvidenceStore, target: str, severity: str, title: str) -> int:
    fid = store.record_finding(Finding("vulnscan", target, severity, title, {}))
    assert fid is not None
    return fid


class StubModel:
    def __init__(self, payload: str) -> None:
        self.payload = payload
        self.prompts: list[str] = []

    def complete(self, prompt: str, system: str = "") -> str:
        self.prompts.append(prompt)
        return self.payload


@pytest.fixture
def ctx(tmp_path: pytest.Path) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=ScopeGate(Scope(allow=["victim.test"])),
                         evidence=store, config=GuardrailConfig())


def test_triage_ranks_via_model(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "info", "tech detect")
    b = _finding(ctx.evidence, "victim.test", "critical", "Log4Shell")
    model = StubModel(json.dumps({"ranked": [
        {"id": b, "priority": "critical", "rationale": "unauth RCE, exposed"},
        {"id": a, "priority": "low", "rationale": "info only"},
    ]}))

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["source"] == "model:local"
    assert [r["finding_id"] for r in res["ranked"]] == [b, a]
    assert res["ranked"][0]["rank"] == 1


def test_triage_sends_summarized_findings_not_raw_evidence(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "high", "rationale": "x"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    # prompt is "Findings to triage:\n[...]" — payload starts at the array
    payload = json.loads(model.prompts[0].split("\n", 1)[1])
    assert payload[0]["title"] == "SQLi"
    assert payload[0]["severity"] == "high"


def test_triage_persists_ranking_and_hashes(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "low", "open ports")
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "medium", "rationale": "widens surface"}]}))
    TriagePlugin(client=model).run(["victim.test"], ctx)
    rows = ctx.evidence.triage_for("victim.test")
    assert len(rows) == 1
    assert rows[0]["rank"] == 1
    assert rows[0]["priority"] == "medium"
    assert rows[0]["rationale"] == "widens surface"
    # evidence hash ties the triage row to the recorded finding blob
    stored = {f["id"]: f for f in ctx.evidence.findings_for("victim.test")}
    assert rows[0]["evidence_hash"] == stored[a]["hash"]


def test_triage_falls_back_on_unreachable_model(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "low", "open ports")
    _finding(ctx.evidence, "victim.test", "critical", "Log4Shell")

    class Dead:
        def complete(self, prompt: str, system: str = "") -> str:
            raise LlmError("cannot reach LLM endpoint")

    out = TriagePlugin(client=Dead()).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["source"].startswith("fallback")
    assert [r["priority"] for r in res["ranked"]] == ["critical", "low"]


def test_triage_falls_back_on_malformed_response(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel("I think the SQLi is bad. I forgot to emit JSON.")

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert out["results"][0]["source"].startswith("fallback")


def test_triage_falls_back_on_partial_response(ctx: ModuleContext) -> None:
    """A model that drops a finding id is untrustworthy — severity ranking wins."""
    a = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    _finding(ctx.evidence, "victim.test", "low", "open ports")
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "high", "rationale": "only ranked one"}]}))

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert out["results"][0]["source"].startswith("fallback")


def test_triage_falls_back_on_unknown_priority(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "ULTRA", "rationale": "invented severity"}]}))

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    # invented priority is coerced to the finding's recorded severity
    assert out["results"][0]["ranked"][0]["priority"] == "high"


def test_triage_accepts_fenced_json(ctx: ModuleContext) -> None:
    """Models wrap output in ```json fences despite instructions. Tolerate it."""
    a = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel('```json\n' + json.dumps({"ranked": [
        {"id": a, "priority": "high", "rationale": "fenced"}]}) + '\n```')

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert out["results"][0]["source"] == "model:local"


def test_triage_no_findings_reports_cleanly(ctx: ModuleContext) -> None:
    out = TriagePlugin(client=StubModel("{}")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["ranked"] == []
    assert res["note"] == "no findings recorded"


def test_triage_dry_run_uses_fallback_and_prompts_nothing(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "high", "rationale": "should not be used"}]}))

    ctx.dry_run = True
    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert model.prompts == []  # dry run never calls the model
    assert out["results"][0]["source"] == "dry-run (severity fallback)"


def test_triage_records_audit_trail(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "high", "rationale": "x"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    actions = [a[0] for a in ctx.evidence._conn.execute(
        "SELECT action FROM audit_log ORDER BY ts").fetchall()]
    assert "triage.start" in actions
    assert "triage.done" in actions
