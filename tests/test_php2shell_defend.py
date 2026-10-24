"""Php2shell-defend plugin tests — fully hermetic.

FakeHttp answers from a URL -> (status, body, headers) map. No real connection
is ever attempted: version verdicts come only from the headers the fake serves,
so a "vulnerable" verdict here is a parsing claim, never a live claim.
"""

from __future__ import annotations

from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.php2shell_defend import Php2shellDefendPlugin

BASE = "http://in-scope.test"
BASES = "https://in-scope.test"   # second probe when no scheme is forced


class FakeHttp:
    """Deterministic HTTP stand-in. Unknown URLs are connection failures."""

    def __init__(self, pages: dict[str, tuple[int, str, dict[str, str]]]
                 | None = None) -> None:
        self.pages = dict(pages or {})
        self.gets: list[str] = []

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0, follow_redirects: bool = True) -> HttpResponse:
        self.gets.append(url)
        entry = self.pages.get(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="", headers={},
                                error="connection refused")
        status, body, hdrs = entry
        return HttpResponse(status=status, url=url, body=body, headers=dict(hdrs))


def _RESOLVE(host: str) -> list[str]:
    """Only the engagement host resolves — anything else is out of scope."""
    return ["10.10.14.10"] if host == "in-scope.test" else []


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "*.in-scope.test", "10.10.14.0/24"],
                  deny=["10.10.14.12"])
    gate = ScopeGate(scope, resolver=_RESOLVE)
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


def _run(ctx: ModuleContext, pages: dict[str, tuple[int, str, dict[str, str]]],
         targets: tuple[str, ...] = (BASE,), dry_run: bool = False):
    http = FakeHttp(pages)
    if dry_run:
        ctx.dry_run = True
    out = Php2shellDefendPlugin(http=http).run(list(targets), ctx)
    return out, http


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# ---------------------------------------------------- vulnerable: mod_php

def test_vulnerable_mod_php_is_critical(ctx):
    pages = {BASE: (200, "<html></html>", {
        "Server": "Apache/2.4.62 (Debian) mod_php/8.3.7",
        "X-Powered-By": "PHP/8.3.7"})}
    out, http = _run(ctx, pages)
    checks = out["results"][0]["checks"]
    assert checks == {"php_version": "8.3.7", "sapi": "mod_php",
                      "status": "vulnerable"}
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "critical"
    assert f["evidence"]["fixed_in"] == "8.3.36"
    assert "CVE-2026-109619" in f["evidence"]["cves"]
    recs = out["results"][0]["recommendations"]
    assert any("8.3.36" in r for r in recs)
    assert "php2shell-defend.probe" in _audit_actions(ctx)
    assert http.gets == [BASE]


# ---------------------------------------------------- vulnerable: php-fpm

def test_vulnerable_fpm_is_high(ctx):
    pages = {BASE: (200, "<html></html>", {
        "Server": "nginx/1.26.0", "X-Powered-By": "PHP/8.2.20"})}
    out, _ = _run(ctx, pages)
    checks = out["results"][0]["checks"]
    assert checks["php_version"] == "8.2.20"
    assert checks["sapi"] == "php-fpm"
    assert checks["status"] == "vulnerable"
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "high"
    assert f["evidence"]["fixed_in"] == "8.2.35"


# --------------------------------------------------------- fixed version

def test_fixed_version_is_info_with_positive_evidence(ctx):
    pages = {BASE: (200, "<html></html>", {
        "Server": "nginx/1.26.0", "X-Powered-By": "PHP/8.4.27"})}
    out, _ = _run(ctx, pages)
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "info"
    assert f["evidence"]["status"] == "fixed"
    assert "tertambal" in f["title"]


# ------------------------------------------------------------------ EOL

def test_eol_branch_is_high_and_has_no_fixed_in(ctx):
    pages = {BASE: (200, "<html></html>", {
        "Server": "Apache/2.4.62 (Debian)", "X-Powered-By": "PHP/7.4.33"})}
    out, _ = _run(ctx, pages)
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "high"
    assert f["evidence"]["status"] == "eol"
    assert f["evidence"]["fixed_in"] is None
    assert any("Upgrade" in r for r in out["results"][0]["recommendations"])


# ---------------------------------------------- version not disclosed

def test_hidden_version_is_never_reported_safe(ctx):
    pages = {BASE: (200, "<html></html>", {"Server": "nginx/1.26.0"})}
    out, _ = _run(ctx, pages)
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "info"
    assert f["evidence"]["status"] == "not-disclosed"
    assert "TIDAK bisa dinyatakan aman" in f["title"]


# ------------------------------------------------------------- unreachable

def test_unreachable_target_is_info_not_failure(ctx):
    out, http = _run(ctx, {})
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["severity"] == "info"
    assert out["results"][0]["checks"]["status"] == "unreachable"
    assert http.gets == [BASE]   # one attempt was made and recorded


# ------------------------------------------------------------- dry run

def test_dry_run_fetches_nothing(ctx):
    out, http = _run(ctx, {}, dry_run=True)
    assert http.gets == []
    assert out["results"][0]["dry_run"] is True
    assert "php2shell-defend.would_run" in _audit_actions(ctx)
    assert ctx.evidence.findings_for(BASE) == []


# --------------------------------------------------------- scope gate

def test_out_of_scope_target_is_skipped(ctx):
    out, http = _run(ctx, {}, targets=("http://evil.test",))
    assert out["results"] == []
    assert http.gets == []
    assert "target.skipped" in _audit_actions(ctx)


# --------------------------------------------------- scheme fallback

def test_scheme_fallback_https_first_then_http(ctx):
    pages = {BASE: (200, "<html></html>",
                    {"X-Powered-By": "PHP/8.3.36", "Server": "Apache"})}
    out, http = _run(ctx, pages, targets=("in-scope.test",))
    assert out["results"][0]["checks"]["php_version"] == "8.3.36"
    assert http.gets == [BASES, BASE]


# ----------------------------------------------------- rules staging

def test_verdict_points_at_staged_detection_rules(ctx):
    pages = {BASE: (200, "<html></html>", {
        "Server": "Apache mod_php/8.1.0", "X-Powered-By": "PHP/8.1.0"})}
    out, _ = _run(ctx, pages)
    f = ctx.evidence.findings_for(BASE)[0]
    assert f["evidence"]["status"] == "eol"          # 8.1 = EOL, no fix
    rules = f["evidence"]["detection_rules"]
    assert any("php2shell.rules" in r for r in rules)
    assert any("modsecurity.conf" in r for r in rules)
    assert any("sigma" in r for r in rules)
