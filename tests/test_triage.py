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
from saber.core.http import HttpResponse
from saber.core.llm import LlmError
from saber.plugins.triage import (
    KEV_URL,
    TriagePlugin,
    _known_exploited_hit,
    load_kev_cves,
    refresh_kev_cache,
)


def _finding(store: EvidenceStore, target: str, severity: str, title: str) -> int:
    fid = store.record_finding(Finding("vulnscan", target, severity, title, {}))
    assert fid is not None
    return fid


def _ev_finding(
    store: EvidenceStore,
    module: str,
    target: str,
    severity: str,
    title: str,
    evidence: dict,
) -> int:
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
    return ModuleContext(
        scope=ScopeGate(Scope(allow=["victim.test"])),
        evidence=store,
        config=GuardrailConfig(),
    )


def test_triage_ranks_via_model(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "info", "tech detect")
    b = _finding(ctx.evidence, "victim.test", "critical", "Log4Shell")
    model = StubModel(
        json.dumps(
            {
                "ranked": [
                    {
                        "id": b,
                        "priority": "critical",
                        "rationale": "unauth RCE, exposed",
                    },
                    {"id": a, "priority": "low", "rationale": "info only"},
                ]
            }
        )
    )

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["source"] == "model:hermes-agent"
    assert [r["finding_id"] for r in res["ranked"]] == [b, a]
    assert res["ranked"][0]["rank"] == 1


def test_triage_sends_summarized_findings_not_raw_evidence(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        json.dumps({"ranked": [{"id": 1, "priority": "high", "rationale": "x"}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    # prompt is "Findings to triage:\n[...]" — payload starts at the array
    payload = json.loads(model.prompts[0].split("\n", 1)[1])
    assert payload[0]["title"] == "SQLi"
    assert payload[0]["severity"] == "high"


def test_triage_persists_ranking_and_hashes(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "low", "open ports")
    model = StubModel(
        json.dumps(
            {"ranked": [{"id": a, "priority": "medium", "rationale": "widens surface"}]}
        )
    )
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
    model = StubModel(
        json.dumps(
            {"ranked": [{"id": a, "priority": "high", "rationale": "only ranked one"}]}
        )
    )

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert out["results"][0]["source"].startswith("fallback")


def test_triage_falls_back_on_unknown_priority(ctx: ModuleContext) -> None:
    a = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        json.dumps(
            {
                "ranked": [
                    {"id": a, "priority": "ULTRA", "rationale": "invented severity"}
                ]
            }
        )
    )

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    # invented priority is coerced to the finding's recorded severity
    assert out["results"][0]["ranked"][0]["priority"] == "high"


def test_triage_accepts_fenced_json(ctx: ModuleContext) -> None:
    """Models wrap output in ```json fences despite instructions. Tolerate it."""
    a = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        "```json\n"
        + json.dumps({"ranked": [{"id": a, "priority": "high", "rationale": "fenced"}]})
        + "\n```"
    )

    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert out["results"][0]["source"] == "model:hermes-agent"


def test_triage_no_findings_reports_cleanly(ctx: ModuleContext) -> None:
    out = TriagePlugin(client=StubModel("{}")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["ranked"] == []
    assert res["note"] == "no findings recorded"


def test_triage_dry_run_uses_fallback_and_prompts_nothing(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        json.dumps(
            {
                "ranked": [
                    {"id": 1, "priority": "high", "rationale": "should not be used"}
                ]
            }
        )
    )

    ctx.dry_run = True
    out = TriagePlugin(client=model).run(["victim.test"], ctx)

    assert model.prompts == []  # dry run never calls the model
    assert out["results"][0]["source"] == "dry-run (deterministic fallback)"


def test_triage_records_audit_trail(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        json.dumps({"ranked": [{"id": 1, "priority": "high", "rationale": "x"}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    actions = [
        a[0]
        for a in ctx.evidence._conn.execute(
            "SELECT action FROM audit_log ORDER BY ts"
        ).fetchall()
    ]
    assert "triage.start" in actions
    assert "triage.done" in actions


# --- exploitability scoring -------------------------------------------------


def test_score_proof_signal_outweighs_raw_severity(ctx: ModuleContext) -> None:
    """A proven low finding beats an unproven critical one: exploitability, not
    the scanner's label, sets the order when the model is unavailable."""
    proven = _ev_finding(
        ctx.evidence,
        "sqlmap",
        "victim.test",
        "low",
        "sqli in id",
        {
            "param": "id",
            "type": "boolean-based blind",
            "payload": "id=1 AND 1=1",
            "dbms": "MySQL",
            "url": "http://x/",
        },
    )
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
    _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "medium",
        "deserialization in /api",
        {"description": "log4j gadget chain"},
    )
    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)
    assert out["results"][0]["ranked"][0]["exploitability"]["score"] == 0.0

    # an observed service banner carries the signal to an unrelated finding
    _ev_finding(
        ctx.evidence,
        "nmap",
        "victim2.test",
        "info",
        "nmap: 1 open port",
        {
            "address": "10.0.0.5",
            "open_ports": [
                {
                    "port": 443,
                    "state": "open",
                    "service": "https",
                    "product": "Apache Log4j",
                    "version": "2.14.1",
                }
            ],
        },
    )
    _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim2.test",
        "high",
        "deserialization in /api",
        {"description": "unspecified gadget"},
    )

    out2 = TriagePlugin(client=StubModel("not json")).run(["victim2.test"], ctx)
    fmap = {f["id"]: f for f in ctx.evidence.findings_for("victim2.test")}
    by_module = {
        fmap[r["finding_id"]]["module"]: r for r in out2["results"][0]["ranked"]
    }
    assert by_module["nmap"]["exploitability"]["score"] == 0.3
    assert by_module["vulnscan"]["exploitability"]["score"] == 0.3
    assert any(
        "CVE-2021-44228" in r
        for r in by_module["vulnscan"]["exploitability"]["reasons"]
    )


def test_score_exposure_requires_a_public_address(ctx: ModuleContext) -> None:
    ports = [{"port": 443, "state": "open", "service": "https"}]
    _ev_finding(
        ctx.evidence,
        "nmap",
        "victim.test",
        "info",
        "nmap: open ports",
        {"address": "10.0.0.5", "open_ports": ports},
    )
    _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "high",
        "panel exposed",
        {"matched_at": "https://victim.test/admin"},
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    by_id = {r["finding_id"]: r for r in out["results"][0]["ranked"]}
    # the nmap host is internal, so only the web finding carries exposure
    assert any(
        "reachable at https://victim.test/admin" in r
        for r in by_id[2]["exploitability"]["reasons"]
    )
    assert not any("open port" in r for r in by_id[1]["exploitability"]["reasons"])


def test_score_exposure_on_public_host(ctx: ModuleContext) -> None:
    _ev_finding(
        ctx.evidence,
        "nmap",
        "victim.test",
        "info",
        "nmap: open ports",
        {
            "address": "8.8.8.8",
            "open_ports": [{"port": 22, "state": "open", "service": "ssh"}],
        },
    )
    _ev_finding(ctx.evidence, "vulnscan", "victim.test", "high", "ssh vuln", {})

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    scored = out["results"][0]["ranked"][0]["exploitability"]
    assert any("public address" in r for r in scored["reasons"])


def test_score_unproven_findings_are_capped(ctx: ModuleContext) -> None:
    """No proof → a finding can never outrank a proven one on score alone."""
    _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "critical",
        "CVE-2021-44228 RCE",
        {
            "matched_at": "https://victim.test/",
            "poc": "public PoC recorded, never executed",
        },
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    # a recorded-but-unexecuted PoC is a signal, not proof the weakness fired
    expl = out["results"][0]["ranked"][0]["exploitability"]
    assert expl["score"] <= 0.6
    assert any("inferred, not proven" in r for r in expl["reasons"])


def test_score_known_cves_extended_via_constructor(ctx: ModuleContext) -> None:
    _finding(ctx.evidence, "victim.test", "high", "internal CVE-2099-1234")

    out = TriagePlugin(client=StubModel("not json"), known_cves=["CVE-2099-1234"]).run(
        ["victim.test"], ctx
    )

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
    model = StubModel(
        json.dumps({"ranked": [{"id": 1, "priority": "critical", "rationale": "r"}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    payload = json.loads(model.prompts[0].split("\n", 1)[1])
    assert payload[0]["exploitability"]["score"] > 0.0
    assert payload[0]["exploitability"]["reasons"]


# --- attack-path narrative --------------------------------------------------


def test_attack_path_appended_to_high_priority_rationale(ctx: ModuleContext) -> None:
    _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "high",
        "CVE-2021-44228 RCE",
        {"matched_at": "https://victim.test/login", "name": "log4shell"},
    )
    _finding(ctx.evidence, "victim.test", "critical", "domain admin creds")
    model = StubModel(
        json.dumps(
            {
                "ranked": [
                    {
                        "id": 1,
                        "priority": "high",
                        "rationale": "exposed and weaponized",
                    },
                    {"id": 2, "priority": "critical", "rationale": "r"},
                ]
            }
        )
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    r0 = next(r for r in stored if r["finding_id"] == 1)
    assert "ATTACK PATH:" in r0["rationale"]
    assert "attacker reaches https://victim.test/login" in r0["rationale"]
    assert "reaches 'domain admin creds' (critical)" in r0["rationale"]
    # the model's own rationale is kept, the path is appended — not replaced
    assert r0["rationale"].startswith("exposed and weaponized")


def test_attack_path_skipped_for_low_priority(ctx: ModuleContext) -> None:
    a = _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "low",
        "tech detect",
        {"matched_at": "https://victim.test/"},
    )
    model = StubModel(
        json.dumps({"ranked": [{"id": a, "priority": "low", "rationale": "just info"}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert stored[0]["rationale"] == "just info"


def test_attack_path_not_duplicated_when_model_writes_one(ctx: ModuleContext) -> None:
    a = _ev_finding(
        ctx.evidence,
        "vulnscan",
        "victim.test",
        "high",
        "CVE-2021-44228",
        {"matched_at": "https://victim.test/", "name": "log4shell"},
    )
    own = "unauth RCE — ATTACK PATH: attacker reaches https://victim.test/ -> gets RCE"
    model = StubModel(
        json.dumps({"ranked": [{"id": a, "priority": "high", "rationale": own}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert stored[0]["rationale"] == own


def test_attack_path_omitted_without_recorded_context(ctx: ModuleContext) -> None:
    """No observed entry point and no other finding → no invented chain."""
    a = _finding(ctx.evidence, "victim.test", "high", "CVE-2021-44228")
    model = StubModel(
        json.dumps({"ranked": [{"id": a, "priority": "high", "rationale": "r"}]})
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    stored = ctx.evidence.triage_for("victim.test")
    assert "ATTACK PATH" not in stored[0]["rationale"]


# --- CISA KEV cache (hermetic: cisa.gov is never contacted) ----------------

KEV_FEED = {
    "title": "CISA Known Exploited Vulnerabilities Catalog",
    "catalogVersion": "1.0",
    "count": 2,
    "released": "2026-10-01T00:00:00.000Z",
    "vulnerabilities": [
        {
            "cveID": "CVE-2022-1388",
            "vendorProject": "F5",
            "product": "BIG-IP",
            "vulnerabilityName": "F5 BIG-IP iControl REST RCE",
            "dateAdded": "2022-06-28",
            "shortDescription": "F5 BIG-IP iControl REST allows authenticated RCE.",
            "requiredAction": "Apply updates.",
            "dueDate": "2022-07-19",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-22"],
        },
        {
            "cveID": "CVE-2021-40539",
            "vendorProject": "Zoho",
            "product": "ManageEngine",
            "vulnerabilityName": "Zoho ManageEngine AD SelfService Plus RCE",
            "dateAdded": "2021-09-30",
            "shortDescription": "Zoho ManageEngine ADSelfService Plus allows RCE.",
            "requiredAction": "Apply updates.",
            "dueDate": "2021-10-18",
            "knownRansomwareCampaignUse": "Known",
            "notes": "",
            "cwes": ["CWE-287"],
        },
    ],
}


class FakeHttp:
    """Records GETs and returns a canned response — the wire is never touched."""

    def __init__(
        self,
        body: str = "",
        status: int = 200,
        error: str = "",
        raises: BaseException | None = None,
    ) -> None:
        self.body = body
        self.status = status
        self.error = error
        self.raises = raises
        self.calls: list[dict] = []

    def get(
        self, url: str, headers: dict | None = None, timeout: float = 15.0
    ) -> HttpResponse:
        self.calls.append({"url": url, "headers": headers, "timeout": timeout})
        if self.raises is not None:
            raise self.raises
        return HttpResponse(
            status=self.status, url=url, body=self.body, error=self.error
        )


def _write_cache(path: Path, cves: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps({"url": KEV_URL, "count": len(cves), "cves": cves}), encoding="utf-8"
    )
    return path


def _kev_ctx(tmp_path: Path, **kev: object) -> ModuleContext:
    """A context whose config carries kev_* settings. The fields are registered
    on GuardrailConfig separately; set them directly so these tests do not
    depend on that registration."""
    cfg = GuardrailConfig()
    for key, value in kev.items():
        setattr(cfg, key, value)
    store = EvidenceStore(tmp_path / "kev.db")
    return ModuleContext(
        scope=ScopeGate(Scope(allow=["victim.test"])), evidence=store, config=cfg
    )


def _audit_detail(ctx: ModuleContext, action: str) -> dict:
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action = ?", (action,)
    ).fetchall()
    assert rows, f"no audit row for action {action!r}"
    return json.loads(rows[0][0])


def _audit_actions(ctx: ModuleContext) -> list[str]:
    return [r[0] for r in ctx.evidence._conn.execute("SELECT action FROM audit_log")]


def _reasons(out: dict) -> list[str]:
    return out["results"][0]["ranked"][0]["exploitability"]["reasons"]


# ---------- cache loader ----------


def test_load_kev_cache_returns_sorted_uppercase_ids(tmp_path: Path) -> None:
    cache = _write_cache(
        tmp_path / "kev_cves.json", ["cve-2022-1388", "CVE-2021-44228"]
    )
    assert load_kev_cves(cache) == ("CVE-2021-44228", "CVE-2022-1388")


def test_load_kev_cache_missing_file_warns_and_returns_empty(
    tmp_path: Path, capsys
) -> None:
    assert load_kev_cves(tmp_path / "gone.json") == ()
    assert "seed list" in capsys.readouterr().err
    # No path configured at all is the same as no cache.
    assert load_kev_cves(None) == ()


def test_load_kev_cache_corrupt_json_warns_and_returns_empty(
    tmp_path: Path, capsys
) -> None:
    p = tmp_path / "kev_cves.json"
    p.write_text("{oops: not json", encoding="utf-8")
    assert load_kev_cves(p) == ()
    assert "unreadable" in capsys.readouterr().err


def test_load_kev_cache_accepts_a_verbatim_feed_copy(tmp_path: Path) -> None:
    p = tmp_path / "feed.json"
    p.write_text(json.dumps(KEV_FEED), encoding="utf-8")
    assert load_kev_cves(p) == ("CVE-2021-40539", "CVE-2022-1388")


# ---------- refresh ----------


def test_refresh_kev_cache_fetches_and_writes_atomically(tmp_path: Path) -> None:
    cache = tmp_path / "nested" / "dir" / "kev_cves.json"
    http = FakeHttp(json.dumps(KEV_FEED))

    count = refresh_kev_cache(http, KEV_URL, cache)

    assert count == 2
    assert http.calls[0]["url"] == KEV_URL
    assert cache.is_file()
    assert list(cache.parent.glob("*.tmp")) == []  # os.replace cleaned up
    stored = json.loads(cache.read_text(encoding="utf-8"))
    assert stored == {
        "url": KEV_URL,
        "count": 2,
        "cves": ["CVE-2021-40539", "CVE-2022-1388"],
    }
    assert load_kev_cves(cache) == ("CVE-2021-40539", "CVE-2022-1388")


def test_refresh_kev_cache_rejects_bad_schema_and_keeps_the_old_cache(
    tmp_path: Path, capsys
) -> None:
    cache = _write_cache(tmp_path / "kev_cves.json", ["CVE-2021-44228"])
    http = FakeHttp(json.dumps({"title": "not the KEV feed", "count": 1}))

    assert refresh_kev_cache(http, KEV_URL, cache) == 0
    assert "schema" in capsys.readouterr().err
    assert load_kev_cves(cache) == ("CVE-2021-44228",)  # untouched


def test_refresh_kev_cache_reports_network_failure(tmp_path: Path, capsys) -> None:
    http = FakeHttp(status=0, error="Name or service not known")
    assert refresh_kev_cache(http, KEV_URL, tmp_path / "kev_cves.json") == 0
    assert "KEV refresh failed" in capsys.readouterr().err


def test_refresh_kev_cache_survives_a_raising_provider(tmp_path: Path) -> None:
    http = FakeHttp(raises=RuntimeError("connection reset"))
    assert refresh_kev_cache(http, KEV_URL, tmp_path / "kev_cves.json") == 0


# ---------- merge into scoring ----------


def test_known_exploited_hit_merges_seed_kev_and_engagement_cves() -> None:
    """Three sources become one sorted id list; the winner is deterministic
    regardless of which source contributed it."""
    finding = {
        "id": 1,
        "title": "two CVEs: CVE-2022-1388 and CVE-2099-1111",
        "module": "vulnscan",
        "evidence": {},
    }
    assert (
        _known_exploited_hit(finding, [finding], ("CVE-2099-1111",), ("CVE-2022-1388",))
        == "CVE-2022-1388 is on the known-exploited list"
    )  # sorted first

    kev_only = {
        "id": 2,
        "title": "Zoho ManageEngine CVE-2021-40539",
        "module": "vulnscan",
        "evidence": {},
    }
    assert (
        _known_exploited_hit(kev_only, [kev_only], (), ("CVE-2021-40539",))
        == "CVE-2021-40539 is on the known-exploited list"
    )

    seed = {
        "id": 3,
        "title": "Apache Log4Shell CVE-2021-44228",
        "module": "vulnscan",
        "evidence": {},
    }
    assert (
        _known_exploited_hit(seed, [seed], (), ())
        == "CVE-2021-44228 is on the known-exploited list"
    )


def test_kev_ids_are_never_matched_against_banners() -> None:
    """A KEV id contributes an id to match, never a banner token — feed product
    strings are too loose for the 'does this service+version match' question."""
    findings = [
        {
            "id": 1,
            "title": "weak TLS configuration",
            "module": "nikto",
            "evidence": {"banner": "OpenSSL 1.0.1f"},
        }
    ]
    hit = _known_exploited_hit(findings[0], findings, (), ("CVE-2099-7777",))
    assert hit == "observed service+version matches known-exploited CVE-2014-0160"
    assert "CVE-2099-7777" not in hit


def test_kev_cache_makes_a_finding_known_exploited(tmp_path: Path) -> None:
    """The same finding scores known-exploited with a cache, plain without one —
    which is exactly the offline-by-default guarantee."""
    cache = _write_cache(tmp_path / "kev_cves.json", ["CVE-2022-1388"])
    ctx = _kev_ctx(tmp_path, kev_cache_path=str(cache))
    _finding(
        ctx.evidence, "victim.test", "high", "F5 BIG-IP iControl REST CVE-2022-1388"
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)
    assert any("CVE-2022-1388" in r and "known-exploited" in r for r in _reasons(out))

    ctx2 = _kev_ctx(tmp_path / "no-cache")
    _finding(
        ctx2.evidence, "victim.test", "high", "F5 BIG-IP iControl REST CVE-2022-1388"
    )
    out2 = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx2)
    assert not any("known-exploited" in r for r in _reasons(out2))


# ---------- plugin wiring ----------


def test_plugin_audits_kev_loaded_and_skips_refresh_when_cache_exists(
    tmp_path: Path,
) -> None:
    cache = _write_cache(tmp_path / "kev_cves.json", ["CVE-2022-1388"])
    http = FakeHttp()
    ctx = _kev_ctx(tmp_path, kev_cache_path=str(cache), kev_refresh_enabled=True)
    _finding(ctx.evidence, "victim.test", "low", "CVE-2021-44228")

    TriagePlugin(client=StubModel("not json"), http=http).run(["victim.test"], ctx)

    assert http.calls == []  # cache exists, no fetch
    assert _audit_detail(ctx, "kev.loaded")["count"] == 1
    assert "kev.refresh" not in _audit_actions(ctx)


def test_plugin_skips_kev_and_never_fetches_by_default(tmp_path: Path) -> None:
    """kev_refresh_enabled defaults to off: scoring stays offline, the skip is
    audited so the operator can see the seed list was used."""
    http = FakeHttp()
    ctx = _kev_ctx(tmp_path, kev_cache_path=str(tmp_path / "absent.json"))
    _finding(ctx.evidence, "victim.test", "low", "CVE-2021-44228")

    TriagePlugin(client=StubModel("not json"), http=http).run(["victim.test"], ctx)

    assert http.calls == []
    assert "seed list" in _audit_detail(ctx, "kev.skipped")["reason"]


def test_plugin_refreshes_kev_cache_when_enabled(tmp_path: Path) -> None:
    cache = tmp_path / "kev_cves.json"
    http = FakeHttp(json.dumps(KEV_FEED))
    ctx = _kev_ctx(tmp_path, kev_cache_path=str(cache), kev_refresh_enabled=True)
    _finding(ctx.evidence, "victim.test", "high", "Zoho ManageEngine CVE-2021-40539")

    out = TriagePlugin(client=StubModel("not json"), http=http).run(
        ["victim.test"], ctx
    )

    assert [c["url"] for c in http.calls] == [KEV_URL]
    assert _audit_detail(ctx, "kev.refresh")["count"] == 2
    assert load_kev_cves(cache) == ("CVE-2021-40539", "CVE-2022-1388")
    assert any("CVE-2021-40539" in r and "known-exploited" in r for r in _reasons(out))


def test_kev_refresh_failure_degrades_to_the_seed_list(tmp_path: Path, capsys) -> None:
    """A dead feed is a warning, not a crash: the run still scores, and the
    curated seed keeps working."""
    http = FakeHttp(status=503, error="HTTP 503")
    ctx = _kev_ctx(
        tmp_path,
        kev_cache_path=str(tmp_path / "kev_cves.json"),
        kev_refresh_enabled=True,
    )
    _finding(ctx.evidence, "victim.test", "high", "Apache Log4Shell CVE-2021-44228")

    out = TriagePlugin(client=StubModel("not json"), http=http).run(
        ["victim.test"], ctx
    )

    assert _audit_detail(ctx, "kev.refresh")["count"] == 0
    assert "KEV refresh failed" in capsys.readouterr().err
    assert any("CVE-2021-44228" in r and "known-exploited" in r for r in _reasons(out))


def test_dry_run_never_refreshes_the_kev_cache(tmp_path: Path) -> None:
    """dry_run sends nothing — not even to cisa.gov."""
    http = FakeHttp(json.dumps(KEV_FEED))
    ctx = _kev_ctx(
        tmp_path,
        kev_cache_path=str(tmp_path / "kev_cves.json"),
        kev_refresh_enabled=True,
    )
    ctx.dry_run = True
    _finding(ctx.evidence, "victim.test", "low", "CVE-2021-44228")

    TriagePlugin(client=StubModel("not json"), http=http).run(["victim.test"], ctx)

    assert http.calls == []
    assert _audit_detail(ctx, "kev.refresh")["skipped"] == "dry-run"


@pytest.mark.parametrize(
    "module,evidence",
    [
        ("xray", {"payload": "admin' OR 1=1--", "url": "http://victim.test/"}),
        (
            "burp",
            {
                "name": "SQL injection",
                "url": "http://victim.test/",
                "confidence": "Firm",
            },
        ),
        (
            "nikto",
            {
                "msg": "Server: Apache 2.4.49",
                "url": "http://victim.test/",
                "banner": "Apache/2.4.49",
            },
        ),
        ("sqlmap", {"payload": "1 UNION SELECT"}),
    ],
)
def test_active_scanner_payload_counts_as_proof(module: str, evidence: dict) -> None:
    """An active scanner that fired a payload and recorded the working one has
    watched the weakness fire. xray/burp/nikto must score like sqlmap, not like
    a heuristic guess — this is the largest single weight in the score."""
    from saber.plugins.triage import _proof_signal

    ok, _ = _proof_signal({"module": module, "evidence": evidence})
    assert ok, f"{module} records a confirmed result but is scored as inferred"


@pytest.mark.parametrize(
    "module,evidence",
    [
        ("gobuster", {"path": "/admin", "status": 200}),
        ("webexplore", {"action": "/login", "method": "post", "params": ["q"]}),
        ("ghrecon", {"repo": "secret-keys", "html_url": "https://github.com/o/r"}),
    ],
)
def test_passive_finder_is_not_promoted_to_proof(module: str, evidence: dict) -> None:
    """Directory listing, crawl maps and OSINT are heuristics — they stay
    inferred so a proven finding of equal severity always outranks them."""
    from saber.plugins.triage import _proof_signal

    ok, _ = _proof_signal({"module": module, "evidence": evidence})
    assert not ok


def test_xray_confirmed_injection_scores_like_sqlmap(ctx: ModuleContext) -> None:
    """Regression: xray recorded a working payload but _proof_signal only knew
    the sqlmap shape, so the same confirmed injection scored 0.40 against
    sqlmap's 0.80."""
    from saber.core.evidence import Finding
    from saber.plugins.triage import TriagePlugin

    for module, ev in [
        ("xray", {"payload": "a", "matched_at": "https://victim.test/"}),
        ("sqlmap", {"payload": "a", "matched_at": "https://victim.test/"}),
    ]:
        ctx.evidence.record_finding(
            Finding(module, "victim.test", "high", f"{module} injection", ev)
        )
    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)
    by_module = {
        f["module"]: r["exploitability"]["score"]
        for f, r in zip(
            ctx.evidence.findings_for("victim.test"), out["results"][0]["ranked"]
        )
    }
    assert by_module["xray"] == by_module["sqlmap"]


# --- Gate 1: policy-class register (Doktrin 3-Gate; docs/DOKTRIN-HUNTING.md) --
#
# A finding whose CLASS the vendor already receives as intended can never be
# reported, however exploitable it looks: the report is a guaranteed false
# positive (two Google VRP verdicts, Pelajaran #165/#166/#171). Triage
# downgrades such findings to *candidates* — research material kept out of
# the reportable list and out of the model's prompt.


def _frame_finding(
    store: EvidenceStore,
    family: str = "framing.absent",
    security_action: dict | None = None,
) -> int:
    ev: dict = {"family": family, "xfo": "absent", "frame_ancestors": "absent"}
    if security_action is not None:
        ev["security_action"] = security_action
    return _ev_finding(
        store,
        "frameaudit",
        "victim.test",
        "medium",
        "framing protection absent: page is frameable (clickjacking candidate)",
        ev,
    )


_CHAIN_CLASS = {
    "origin_reflected": True,
    "credentials_allowed": True,
    "cookie_only_auth": False,
    "preflight_approved": False,
    "misconfig_chain": True,
    "csrf_executable": False,
}


def _rpc_finding(
    store: EvidenceStore,
    title: str,
    classification: dict,
    mode: str = "origin",
    status: int = 200,
) -> int:
    return _ev_finding(
        store,
        "sessionrpc",
        "victim.test",
        "medium",
        title,
        {
            "url": "https://victim.test/rpc",
            "mode": mode,
            "status": status,
            "cors": {
                "access-control-allow-origin": "https://evil.example",
                "access-control-allow-credentials": "true",
            },
            "classification": classification,
            "token_patterns": [],
            "requests_sent": 1,
        },
    )


def test_policy_class_is_pure_and_offline() -> None:
    """The register answers from a bare finding dict: no store, no network,
    no model. Everything the gate needs is evidence already recorded."""
    from saber.plugins.triage import policy_class

    f = {
        "id": 1,
        "module": "frameaudit",
        "target": "victim.test",
        "severity": "medium",
        "title": "frameable",
        "evidence": {"family": "framing.absent"},
    }
    klass, _ = policy_class(f, [f])
    assert klass == "framing.absent-without-action"


def _chain_finding(
    store: EvidenceStore,
    family: str = "chain.clickjacking-pii",
    reproduced: bool = False,
) -> int:
    return _ev_finding(
        store,
        "deepdiver",
        "victim.test",
        "info",
        "clickjacking chain candidate",
        {
            "family": family,
            "primitives": ["framing.absent", "route.public:/check"],
            "routes": ["/check"],
            "reproduced": reproduced,
        },
    )


def test_policy_class_marks_unreproduced_chains() -> None:
    """A deepdiver chain is a candidate by construction until the reproducer
    demonstrates it (Doktrin 3-Gate G2: no inferential claims)."""
    from saber.plugins.triage import policy_class

    f = {
        "id": 2,
        "module": "deepdiver",
        "target": "victim.test",
        "severity": "info",
        "title": "chain candidate",
        "evidence": {"family": "chain.clickjacking-pii", "reproduced": False},
    }
    klass, _ = policy_class(f, [f])
    assert klass == "chain.composed-unreproduced"


def test_chains_without_reproduction_become_candidates(ctx: ModuleContext) -> None:
    """The composed chain never reaches the reportable list or the model."""
    _chain_finding(ctx.evidence)

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["ranked"] == []
    assert [c["policy_class"] for c in res["candidates"]] == [
        "chain.composed-unreproduced"
    ]


def test_reproduced_chain_stays_ranked(ctx: ModuleContext) -> None:
    """The reproducer's proof is what flips the class: a reproduced chain
    is reportable evidence, not research material."""
    _chain_finding(ctx.evidence, reproduced=True)

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["candidates"] == []
    assert res["ranked"]


def test_frameable_without_security_action_becomes_candidate(
    ctx: ModuleContext,
) -> None:
    """A frameable page with no proven security-relevant 1-click action is
    the class Google closed as 'attack scenario unrealistic' (Pelajaran #166):
    research material, never a reportable finding."""
    _frame_finding(
        ctx.evidence, "framing.absent", {"present": False, "checked_via": "cdp"}
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["ranked"] == []
    assert [c["policy_class"] for c in res["candidates"]] == [
        "framing.absent-without-action"
    ]


def test_frameable_with_proven_action_stays_ranked(ctx: ModuleContext) -> None:
    """frameaudit's CDP action check records a proven 1-click security
    relevant action on the framed page: the class is valid and the finding
    keeps its place in the ranked list."""
    _frame_finding(
        ctx.evidence,
        "framing.absent",
        {
            "present": True,
            "kinds": ["form.post.pii"],
            "field_types": ["email"],
            "form_count": 1,
            "checked_via": "cdp",
        },
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["candidates"] == []
    assert res["ranked"][0]["finding_id"] == 1


def test_framing_degraded_joins_the_absent_class(ctx: ModuleContext) -> None:
    """ALLOW-FROM / scheme frame-ancestors are honored by no modern browser —
    a degraded page is as frameable as an unprotected one, so the invalid
    class covers both families."""
    _frame_finding(
        ctx.evidence, "framing.degraded", {"present": False, "checked_via": "cdp"}
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    assert [c["policy_class"] for c in out["results"][0]["candidates"]] == [
        "framing.absent-without-action"
    ]


def test_frameable_action_unassessed_is_unproven(ctx: ModuleContext) -> None:
    """No action check recorded (key absent) = the security-relevant action
    is not proven, so the finding stays a candidate. Unproven is never
    reportable under the doktrin's impact gate."""
    _frame_finding(ctx.evidence, "framing.absent")  # no security_action key

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    assert out["results"][0]["ranked"] == []
    assert len(out["results"][0]["candidates"]) == 1


def test_cors_chain_with_auth_enforced_becomes_candidate(
    ctx: ModuleContext,
) -> None:
    """misconfig_chain (ACAO reflection + Allow-Credentials) where no replay
    of the same URL shows the endpoint answering without the origin-bound
    Authorization header = CORS dekoratif (Pelajaran #171): no credentialed
    cross-origin read exists, so the chain is a candidate.

    A strict endpoint records no cookie_only_auth finding for the replay
    (nothing to signal), so the gate sees an absence of proof — which is
    exactly the doktrin's rule for the unproven."""
    _rpc_finding(
        ctx.evidence,
        "CORS misconfig: Origin reflection with Allow-Credentials",
        _CHAIN_CLASS,
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["ranked"] == []
    assert [c["policy_class"] for c in res["candidates"]] == [
        "cors.decorative-when-auth-enforced"
    ]


def test_cors_chain_with_cookie_only_auth_stays_ranked(
    ctx: ModuleContext,
) -> None:
    """The same chain where the authstrip replay returned 2xx is a genuine
    credentialed cross-origin read primitive — valid, ranked, not
    downgraded."""
    _rpc_finding(
        ctx.evidence,
        "CORS misconfig: Origin reflection with Allow-Credentials",
        _CHAIN_CLASS,
    )
    _rpc_finding(
        ctx.evidence,
        "authstrip replay accepted",
        dict(
            _CHAIN_CLASS,
            misconfig_chain=False,
            origin_reflected=False,
            credentials_allowed=False,
            cookie_only_auth=True,
        ),
        mode="authstrip",
        status=200,
    )

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["candidates"] == []
    assert len(res["ranked"]) == 2


def test_candidates_persisted_after_ranked_and_separable(
    ctx: ModuleContext,
) -> None:
    """Candidate rows land in the triage table with priority 'candidate' and
    ranks after every reportable finding: triage_for keeps reportable output
    first, and one filter separates the classes."""
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    _frame_finding(
        ctx.evidence, "framing.absent", {"present": False, "checked_via": "cdp"}
    )

    TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    rows = ctx.evidence.triage_for("victim.test")
    assert [r["priority"] for r in rows] == ["high", "candidate"]
    assert rows[1]["rank"] == 2
    assert "framing.absent-without-action" in rows[1]["rationale"]


def test_policy_class_is_audited(ctx: ModuleContext) -> None:
    """Every downgrade is written to the audit log with its class and reason
    — the operator can always see why a finding disappeared from the ranked
    list."""
    _finding(ctx.evidence, "victim.test", "high", "SQLi")
    _frame_finding(
        ctx.evidence, "framing.absent", {"present": False, "checked_via": "cdp"}
    )

    TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    detail = _audit_detail(ctx, "triage.policy_class")
    assert detail["kept"] == 1
    assert detail["downgraded"][0]["id"] == 2
    assert detail["downgraded"][0]["class"] == "framing.absent-without-action"
    assert "Doktrin" in detail["downgraded"][0]["reason"]


def test_model_never_sees_downgraded_findings(ctx: ModuleContext) -> None:
    """The gate runs before the model: invalid classes never reach the
    prompt, so model context and token budget are spent on reportable
    findings only."""
    _frame_finding(
        ctx.evidence, "framing.absent", {"present": False, "checked_via": "cdp"}
    )
    sqli = _finding(ctx.evidence, "victim.test", "high", "SQLi")
    model = StubModel(
        json.dumps(
            {"ranked": [{"id": sqli, "priority": "high", "rationale": "injected"}]}
        )
    )

    TriagePlugin(client=model).run(["victim.test"], ctx)

    payload = json.loads(model.prompts[0].split("\n", 1)[1])
    assert [p["id"] for p in payload] == [sqli]
    assert [p["title"] for p in payload] == ["SQLi"]


def test_unaffected_classes_keep_current_behavior(ctx: ModuleContext) -> None:
    """The register is deliberately small: scanner findings of classes that
    no vendor verdict has closed stay ranked exactly as before."""
    _ev_finding(
        ctx.evidence,
        "gobuster",
        "victim.test",
        "info",
        "dir found",
        {"path": "/admin", "status": 200},
    )
    _finding(ctx.evidence, "victim.test", "critical", "Log4Shell")

    out = TriagePlugin(client=StubModel("not json")).run(["victim.test"], ctx)

    res = out["results"][0]
    assert res["candidates"] == []
    assert [r["finding_id"] for r in res["ranked"]] == [2, 1]
