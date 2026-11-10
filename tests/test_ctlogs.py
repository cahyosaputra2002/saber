"""CtLogs plugin tests — fully hermetic: fake crt.sh responses, fake resolver.

No request ever leaves the process: every crt.sh response is injected, the
stub records the URLs it was handed, and the scope gate gets a stub resolver
so no real DNS is queried either.
"""

from __future__ import annotations

import json
from dataclasses import replace

import pytest

from saber.core.config import GuardrailConfig
from saber.core.evidence import EvidenceStore
from saber.core.http import HttpResponse
from saber.core.plugin import ModuleContext
from saber.core.scope import Scope, ScopeGate
from saber.plugins.ctlogs import CtLogsPlugin, ct_query_domains

CRT = "https://crt.sh"


# ---------- fakes ----------


def stub_resolver(host: str) -> list[str]:
    """Hermetic resolver: every *.wing.com name 'exists', nothing else."""
    if host == "wing.com" or host.endswith(".wing.com"):
        return ["203.0.113.7"]
    return []


class FakeHttp:
    """Deterministic stand-in for RealHttp. Unknown URLs → 503 (service error)."""

    def __init__(self, pages: dict[str, HttpResponse] | None = None) -> None:
        self.pages = dict(pages or {})
        self.calls: list[dict] = []

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        self.calls.append({"url": url, "timeout": timeout})
        if url in self.pages:
            return self.pages[url]
        return HttpResponse(status=503, url=url, body="", error="HTTP 503")


class RaisingHttp(FakeHttp):
    """Any GET is a bug — used to prove dry_run sends nothing."""

    def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        follow_redirects: bool = True,
    ) -> HttpResponse:
        raise AssertionError(f"unexpected http.get({url})")


class FakeNet:
    """Resolver stub that 'knows' a fixed set of hosts."""

    def __init__(self, alive: set[str]) -> None:
        self.alive = set(alive)
        self.resolved: list[str] = []

    def resolve(self, host: str) -> list[str]:
        self.resolved.append(host)
        return ["203.0.113.9"] if host in self.alive else []


def make_ctx(
    tmp_path,
    allow: list[str],
    dry: bool = False,
    config: GuardrailConfig | None = None,
    gate_resolver=stub_resolver,
) -> ModuleContext:
    store = EvidenceStore(tmp_path / "t.db")
    gate = ScopeGate(Scope(allow=list(allow)), resolver=gate_resolver)
    return ModuleContext(
        scope=gate, evidence=store, config=config or GuardrailConfig(), dry_run=dry
    )


def crt_url(domain: str) -> str:
    return f"{CRT}/?q=%25.{domain}&output=json"


def crt_page(names: list[str], status: int = 200) -> HttpResponse:
    body = json.dumps([{"name_value": n} for n in names])
    return HttpResponse(status=status, url="", body=body, headers={})


def run(plugin: CtLogsPlugin, ctx: ModuleContext, targets: list[str]) -> dict:
    return plugin.run(targets, ctx)


def audit_actions(ctx: ModuleContext) -> list[str]:
    return [
        a
        for (a,) in ctx.evidence._conn.execute(  # noqa: SLF001
            "SELECT action FROM audit_log"
        ).fetchall()
    ]


# ---------- target normalization ----------


@pytest.mark.parametrize(
    "target,expected",
    [
        ("wing.com", ["wing.com"]),
        ("www.wing.com", ["www.wing.com", "wing.com"]),
        ("https://www.wing.com", ["www.wing.com", "wing.com"]),
        ("https://www.wing.com:443/some/path", ["www.wing.com", "wing.com"]),
        ("fleetsuite-staging.waymo.com", ["fleetsuite-staging.waymo.com", "waymo.com"]),
    ],
)
def test_query_domains_includes_parent(target: str, expected: list[str]) -> None:
    assert ct_query_domains(target) == expected


@pytest.mark.parametrize("target", ["localhost", "1.2.3.4", "", "wing"])
def test_query_domains_rejects_non_domains(target: str) -> None:
    assert ct_query_domains(target) == []


# ---------- dry run ----------


def test_dry_run_sends_nothing(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = run(
        CtLogsPlugin(http=RaisingHttp(), net=FakeNet({"www.wing.com"})),
        ctx,
        ["wing.com"],
    )
    res = out["results"][0]
    assert res["status"] == "dry-run"
    assert res["ct_hosts"] == 0
    assert "ctlogs.dry_run" in audit_actions(ctx)


def test_dry_run_skips_out_of_scope(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"], dry=True)
    out = run(CtLogsPlugin(http=RaisingHttp()), ctx, ["evil.com"])
    assert out["results"] == []
    assert "target.skipped" in audit_actions(ctx)


# ---------- discovery ----------


def test_records_hosts_and_finding(tmp_path) -> None:
    http = FakeHttp(
        {
            crt_url("wing.com"): crt_page(
                [
                    "wing.com",
                    "www.wing.com",
                    "delivery.wing.com",
                    "admin.wing.com",
                ]
            )
        }
    )
    net = FakeNet({"www.wing.com", "delivery.wing.com", "admin.wing.com", "wing.com"})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(CtLogsPlugin(http=http, net=net), ctx, ["wing.com"])

    res = out["results"][0]
    assert res["status"] == "ok"
    assert res["ct_hosts"] == 4
    assert res["resolvable"] == 4
    assert set(res["hosts"]) == {
        "wing.com",
        "www.wing.com",
        "delivery.wing.com",
        "admin.wing.com",
    }
    assert http.calls[0]["url"] == crt_url("wing.com")

    findings = ctx.evidence.findings_for("wing.com")
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert "CT attack surface" in findings[0]["title"]
    assert findings[0]["evidence"]["target_traffic"] == "none"
    assert "ctlogs.done" in audit_actions(ctx)


def test_typosquat_certificates_rejected(tmp_path) -> None:
    """%.wing.com also matches lookalike certs like angel--wing.com in the
    CT log; the suffix filter must keep them out of the reported surface."""
    http = FakeHttp(
        {
            crt_url("wing.com"): crt_page(
                [
                    "www.wing.com",
                    "angel--wing.com",
                    "eternal--wing.com",
                    "wing.com.evil.com",
                ]
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(CtLogsPlugin(http=http, net=FakeNet({"www.wing.com"})), ctx, ["wing.com"])
    assert out["results"][0]["hosts"] == ["www.wing.com"]


def test_underscore_and_wildcard_names_cleaned(tmp_path) -> None:
    http = FakeHttp(
        {
            crt_url("wing.com"): crt_page(
                [
                    "_dmarc.wing.com",
                    "*.wildcard.wing.com",
                    "real.wing.com",
                ]
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        CtLogsPlugin(http=http, net=FakeNet({"real.wing.com"})), ctx, ["wing.com"]
    )
    assert out["results"][0]["hosts"] == ["real.wing.com"]


def test_discovered_host_must_pass_scope_gate(tmp_path) -> None:
    """With an exact-host allow list, a discovered sibling is refused and
    audited — the scope gate applies to discovered names, not just targets."""
    http = FakeHttp(
        {
            crt_url("wing.com"): crt_page(
                [
                    "www.wing.com",
                    "api.wing.com",
                ]
            )
        }
    )
    ctx = make_ctx(tmp_path, ["www.wing.com"])
    out = run(
        CtLogsPlugin(http=http, net=FakeNet({"www.wing.com", "api.wing.com"})),
        ctx,
        ["www.wing.com"],
    )
    res = out["results"][0]
    assert res["hosts"] == ["www.wing.com"]
    assert "host.out_of_scope" in audit_actions(ctx)


def test_no_resolve_mode_records_hosts_without_dns(tmp_path) -> None:
    http = FakeHttp({crt_url("wing.com"): crt_page(["www.wing.com"])})
    net = FakeNet(set())
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(CtLogsPlugin(http=http, net=net, resolve=False), ctx, ["wing.com"])
    assert out["results"][0]["hosts"] == ["www.wing.com"]
    assert out["results"][0]["resolvable"] == 0
    assert net.resolved == []


def test_parent_domain_also_queried(tmp_path) -> None:
    http = FakeHttp(
        {
            crt_url("www.wing.com"): crt_page(["www.wing.com"]),
            crt_url("wing.com"): crt_page(["sibling.wing.com"]),
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        CtLogsPlugin(http=http, net=FakeNet({"www.wing.com", "sibling.wing.com"})),
        ctx,
        ["www.wing.com"],
    )
    urls = [c["url"] for c in http.calls]
    assert crt_url("www.wing.com") in urls
    assert crt_url("wing.com") in urls
    assert set(out["results"][0]["hosts"]) == {"www.wing.com", "sibling.wing.com"}


def test_max_hosts_cap(tmp_path) -> None:
    http = FakeHttp(
        {crt_url("wing.com"): crt_page([f"h{i}.wing.com" for i in range(50)])}
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        CtLogsPlugin(http=http, net=FakeNet(set()), resolve=False, max_hosts=10),
        ctx,
        ["wing.com"],
    )
    assert out["results"][0]["ct_hosts"] == 10


# ---------- failure modes ----------


def test_crt_sh_error_recorded_without_crash(tmp_path) -> None:
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(CtLogsPlugin(http=FakeHttp()), ctx, ["wing.com"])
    res = out["results"][0]
    assert res["status"] == "error"
    assert "crt.sh" in res["error"]
    assert out["error"]
    assert ctx.evidence.all_findings() == []


def test_partial_result_when_parent_query_fails(tmp_path) -> None:
    http = FakeHttp({crt_url("www.wing.com"): crt_page(["www.wing.com"])})
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(
        CtLogsPlugin(http=http, net=FakeNet({"www.wing.com"})), ctx, ["www.wing.com"]
    )
    res = out["results"][0]
    assert res["status"] == "partial"
    assert res["hosts"] == ["www.wing.com"]


def test_html_body_parses_to_empty_not_crash(tmp_path) -> None:
    """crt.sh serves HTML on internal errors; that is a parse miss, not a
    false-positive surface and never a crash."""
    http = FakeHttp(
        {
            crt_url("wing.com"): HttpResponse(
                status=200, url="", body="<html>busy</html>", headers={}
            )
        }
    )
    ctx = make_ctx(tmp_path, ["*.wing.com"])
    out = run(CtLogsPlugin(http=http), ctx, ["wing.com"])
    assert out["results"][0]["status"] == "ok"
    assert out["results"][0]["ct_hosts"] == 0


# ---------- config ----------


def test_timeout_read_from_config(tmp_path) -> None:
    http = FakeHttp({crt_url("wing.com"): crt_page(["www.wing.com"])})
    cfg = replace(GuardrailConfig(), ctlogs_timeout_sec=42)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    run(CtLogsPlugin(http=http, net=FakeNet(set()), resolve=False), ctx, ["wing.com"])
    assert http.calls[0]["timeout"] == 42


def test_explicit_constructor_argument_wins(tmp_path) -> None:
    http = FakeHttp({crt_url("wing.com"): crt_page(["www.wing.com"])})
    cfg = replace(GuardrailConfig(), ctlogs_max_hosts=1)
    ctx = make_ctx(tmp_path, ["*.wing.com"], config=cfg)
    out = run(
        CtLogsPlugin(http=http, net=FakeNet(set()), resolve=False, max_hosts=100),
        ctx,
        ["wing.com"],
    )
    assert out["results"][0]["ct_hosts"] == 1


def test_yaml_keys_documented_in_example_map(tmp_path) -> None:
    """saber.yaml.example documents modules.ctlogs.ctlogs_*; load_config must
    accept the prefixed form as well as the bare one (bare wins when both).

    Regression guard: the ctlogs mappings were once parsed but never passed
    to the constructor — ctlogs config was silently ignored.
    """
    from saber.core.config import load_config

    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n"
        "  ctlogs:\n"
        "    ctlogs_timeout_sec: 9\n"
        "    ctlogs_max_hosts: 33\n"
        "    ctlogs_resolve: false\n"
        '    ctlogs_base_url: "https://ct.example.org"\n',
        encoding="utf-8",
    )
    cfg = load_config(prefixed)
    assert cfg.ctlogs_timeout_sec == 9
    assert cfg.ctlogs_max_hosts == 33
    assert cfg.ctlogs_resolve is False
    assert cfg.ctlogs_base_url == "https://ct.example.org"

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n"
        "  ctlogs:\n"
        "    timeout_sec: 4\n"
        "    max_hosts: 12\n"
        "    resolve: false\n",
        encoding="utf-8",
    )
    cfg = load_config(bare)
    assert cfg.ctlogs_timeout_sec == 4
    assert cfg.ctlogs_max_hosts == 12
    assert cfg.ctlogs_resolve is False

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n  ctlogs:\n    timeout_sec: 3\n    ctlogs_timeout_sec: 9\n",
        encoding="utf-8",
    )
    assert load_config(both).ctlogs_timeout_sec == 3
