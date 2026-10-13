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


def _ev_finding(store: EvidenceStore, module: str, target: str, severity: str,
                title: str, evidence: dict) -> int:
    fid = store.record_finding(Finding(module, target, severity, title, evidence))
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
    assert out["results"][0]["source"] == "dry-run (deterministic fallback)"


def test_triage_records_audit_trail(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "high", "rationale": "x"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    actions = [a[0] for a in ctx.evidence._conn.execute(
        "SELECT action FROM audit_log ORDER BY ts").fetchall()]
    assert "triage.start" in actions
    assert "triage.done" in actions


# --- exploitability scoring -------------------------------------------------

def test_score_proof_signal_outweighs_raw_severity(ctx: ModuleContext) -> None:
    """A proven low finding beats an unproven critical one: exploitability, not
    the scanner's label, sets the order when the model is unavailable."""
    proven = _ev_finding(ctx.evidence, "sqlmap", "victim.test", "low", "sqli in id",
                         {"param": "id", "type": "boolean-based blind",
                          "payload": "id=1 AND 1=1", "dbms": "MySQL", "url": "http://x/"})
    unproven = _finding(ctx.evidence, "victim.test", "critical", "CVE-2021-44228")

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    ranked = out["results"][0]["ranked"]
    assert [r["finding_id"] for r in ranked] == [proven, unproven]
    assert [r["priority"] for r in ranked] == ["low", "critical"]
    assert ranked[0]["exploitability"]["score"] > ranked[1]["exploitability"]["score"]
    assert any("working payload" in r for r in ranked[0]["exploitability"]["reasons"])


def test_score_known_exploited_cve_id_is_detected(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "Apache Log4Shell CVE-2021-44228")

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    reasons = out["results"][0]["ranked"][0]["exploitability"]["reasons"]
    assert any("CVE-2021-44228" in r and "known-exploited" in r for r in reasons)


def test_score_service_version_match_is_detected(ctx: ModuleContext) -> None:
    """A product token in prose never triggers the known-exploited signal; a
    token in an observed service banner does — even for a finding that never
    names the product (service context is target-wide by design)."""
    # prose alone: "log4j" appears only in a description, no service observed
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "medium",
                "deserialization in /api", {"description": "log4j gadget chain"})
    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)
    assert out["results"][0]["ranked"][0]["exploitability"]["score"] == 0.0

    # an observed service banner carries the signal to an unrelated finding
    _ev_finding(ctx.evidence, "nmap", "victim2.test", "info", "nmap: 1 open port",
                {"address": "10.0.0.5", "open_ports": [
                    {"port": 443, "state": "open", "service": "https",
                     "product": "Apache Log4j", "version": "2.14.1"}]})
    _ev_finding(ctx.evidence, "vulnscan", "victim2.test", "high",
                "deserialization in /api", {"description": "unspecified gadget"})

    out2 = TriagePlugin(client=StubModel("not json")).run(["victim2.test"], ctx)
    fmap = {f["id"]: f for f in ctx.evidence.findings_for("victim2.test")}
    by_module = {fmap[r["finding_id"]]["module"]: r
                 for r in out2["results"][0]["ranked"]}
    assert by_module["nmap"]["exploitability"]["score"] == 0.3
    assert by_module["vulnscan"]["exploitability"]["score"] == 0.3
    assert any("CVE-2021-44228" in r
               for r in by_module["vulnscan"]["exploitability"]["reasons"])


def test_score_exposure_requires_a_public_address(ctx: ModuleContext) -> None:
    ports = [{"port": 443, "state": "open", "service": "https"}]
    _ev_finding(ctx.evidence, "nmap", "victim.test", "info", "nmap: open ports",
                {"address": "10.0.0.5", "open_ports": ports})
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "high", "panel exposed",
                {"matched_at": "https://victim.test/admin"})

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    by_id = {r["finding_id"]: r for r in out["results"][0]["ranked"]}
    # the nmap host is internal, so only the web finding carries exposure
    assert any("reachable at https://victim.test/admin" in r
               for r in by_id[2]["exploitability"]["reasons"])
    assert not any("open port" in r for r in by_id[1]["exploitability"]["reasons"])


def test_score_exposure_on_public_host(ctx: ModuleContext) -> None:
    _ev_finding(ctx.evidence, "nmap", "victim.test", "info", "nmap: open ports",
                {"address": "8.8.8.8", "open_ports": [
                    {"port": 22, "state": "open", "service": "ssh"}]})
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "high", "ssh vuln", {})

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    scored = out["results"][0]["ranked"][0]["exploitability"]
    assert any("public address" in r for r in scored["reasons"])


def test_score_unproven_findings_are_capped(ctx: ModuleContext) -> None:
    """No proof → a finding can never outrank a proven one on score alone."""
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "critical",
                "CVE-2021-44228 RCE",
                {"matched_at": "https://victim.test/",
                 "poc": "public PoC recorded, never executed"})

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    # a recorded-but-unexecuted PoC is a signal, not proof the weakness fired
    expl = out["results"][0]["ranked"][0]["exploitability"]
    assert expl["score"] <= 0.6
    assert any("inferred, not proven" in r for r in expl["reasons"])


def test_score_known_cves_extended_via_constructor(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "internal CVE-2099-1234")

    out = TriagePlugin(client=StubModel("not json"),
                       known_cves=["CVE-2099-1234"]).run(["victim.test"], ctx)

    reasons = out["results"][0]["ranked"][0]["exploitability"]["reasons"]
    assert any("CVE-2099-1234" in r for r in reasons)


def test_scores_are_audited(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "CVE-2021-44228")
    TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT action, detail FROM audit_log WHERE action = 'triage.scored'"
    ).fetchall()
    assert rows
    scored = json.loads(rows[0][1])
    assert set(scored) == {"1"}


def test_prompt_carries_exploitability_signals(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "critical", "CVE-2021-44228")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "critical", "rationale": "r"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    payload = json.loads(model.prompts[0].split("\n", 1)[1])
    assert payload[0]["exploitability"]["score"] > 0.0
    assert payload[0]["exploitability"]["reasons"]


# --- attack-path narrative --------------------------------------------------

def test_attack_path_appended_to_high_priority_rationale(ctx: ModuleContext) -> None:
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "high",
                "CVE-2021-44228 RCE",
                {"matched_at": "https://victim.test/login", "name": "log4shell"})
    _finding(ctx.evidence, "victim.test", "critical", "domain admin creds")
    model = StubModel(json.dumps({"ranked": [
        {"id": 1, "priority": "high", "rationale": "exposed and weaponized"},
        {"id": 2, "priority": "critical", "rationale": "r"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    r0 = next(r for r in stored if r["finding_id"] == 1)
    assert "ATTACK PATH:" in r0["rationale"]
    assert "attacker reaches https://victim.test/login" in r0["rationale"]
    assert "reaches 'domain admin creds' (critical)" in r0["rationale"]
    # the model's own rationale is kept, the path is appended — not replaced
    assert r0["rationale"].startswith("exposed and weaponized")


def test_attack_path_skipped_for_low_priority(ctx: ModuleContext) -> None:
    a = _ev_finding(ctx.evidence, "vulnscan", "victim.test", "low", "tech detect",
                    {"matched_at": "https://victim.test/"})
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "low", "rationale": "just info"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert stored[0]["rationale"] == "just info"


def test_attack_path_not_duplicated_when_model_writes_one(ctx: ModuleContext) -> None:
    a = _ev_finding(ctx.evidence, "vulnscan", "victim.test", "high", "CVE-2021-44228",
                    {"matched_at": "https://victim.test/", "name": "log4shell"})
    own = ("unauth RCE — ATTACK PATH: attacker reaches https://victim.test/"
           " -> gets RCE")
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "high", "rationale": own}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert stored[0]["rationale"] == own


def test_attack_path_omitted_without_recorded_context(ctx: ModuleContext) -> None:
    """No observed entry point and no other finding → no invented chain."""
    a = _finding(ctx.evidence, "victim.test", "high", "CVE-2021-44228")
    model = StubModel(json.dumps({"ranked": [
        {"id": a, "priority": "high", "rationale": "r"}]}))

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert "ATTACK PATH" not in stored[0]["rationale"]
