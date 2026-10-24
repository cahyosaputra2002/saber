"""Wpauth plugin tests — fully hermetic.

FakeHttp answers from a URL -> (status, body, headers) map and records POSTs;
StubNet answers the scheme probe deterministically. No real connection is
ever attempted. The dummy password must never leak into the evidence store,
which one test below asserts explicitly.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.core.http import HttpResponse
from saber.plugins.wpauth import DUMMY_PASS, DUMMY_USER, WpauthPlugin

BASE = "http://in-scope.test"

REST_USERS_PAGE = json.dumps([
    {"id": 1, "slug": "admin", "name": "admin", "link": f"{BASE}/author/admin/"},
    {"id": 2, "slug": "editor", "name": "editor", "link": f"{BASE}/author/editor/"},
])

XMLRPC_MULTICALL = (
    '<?xml version="1.0"?><methodResponse><params><param><value><array>'
    '<data><value><string>system.multicall</string></value>'
    '<value><string>system.listMethods</string></value>'
    '<value><string>wp.getUsersBlogs</string></value>'
    '</data></array></value></param></params></methodResponse>'
)

LOCKED_LOGIN_BODY = (
    '<html><body><div id="login_error">ERROR: Too many failed login attempts '
    '(limit-login) — try again in 30 minutes.</div></body></html>'
)
UNPROTECTED_LOGIN_BODY = (
    '<html><body><div id="login_error">ERROR: The password you entered for '
    'the username audit-probe is incorrect. Lost your password?</div>'
    '</body></html>'
)
LOGIN_GET_BODY = (
    '<html><body><form name="loginform" action="wp-login.php" method="post">'
    '<input type="text" name="log"><input type="password" name="pwd">'
    '</form></body></html>'
)


class FakeHttp:
    """Deterministic HTTP stand-in. Unknown URLs are connection failures."""

    def __init__(self, pages: dict[str, tuple[int, str, dict[str, str]]]
                 | None = None) -> None:
        self.pages = dict(pages or {})
        self.gets: list[str] = []
        self.posts: list[tuple[str, Any]] = []
        self.raise_post: bool = False

    def _entry(self, url: str) -> tuple[int, str, dict[str, str]] | None:
        entry = self.pages.get(url)
        if entry is None:  # fall back to the query-less URL
            entry = self.pages.get(
                str(urlsplit(url)._replace(query="").geturl()))
        return entry

    def get(self, url: str, headers: dict[str, str] | None = None,
            timeout: float = 15.0) -> HttpResponse:
        self.gets.append(url)
        entry = self._entry(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="",
                                error="connection refused")
        status, body, hdrs = entry
        return HttpResponse(status=status, url=url, body=body, headers=dict(hdrs))

    def post(self, url: str, body: Any = None,
             headers: dict[str, str] | None = None,
             timeout: float = 15.0) -> HttpResponse:
        self.posts.append((url, body))
        if self.raise_post:
            raise OSError("post exploded")
        entry = self._entry(url)
        if entry is None:
            return HttpResponse(status=0, url=url, body="",
                                error="connection refused")
        status, resp_body, hdrs = entry
        return HttpResponse(status=status, url=url, body=resp_body,
                            headers=dict(hdrs))


class StubNet:
    """Deterministic network stand-in for the scheme probe."""

    def __init__(self, tls_ports: set[int] | None = None) -> None:
        self.tls_ports = set(tls_ports) if tls_ports is not None else set()
        self.tls_calls: list[tuple[str, int]] = []
        self.tcp_calls: list[tuple[str, int]] = []

    def resolve(self, host: str) -> list[str]:
        return ["10.10.14.10"]

    def tcp_connect(self, ip: str, port: int, timeout: float) -> bool:
        self.tcp_calls.append((ip, port))
        return port == 80

    def banner_grab(self, ip: str, port: int, timeout: float,
                    payload: bytes) -> bytes:
        return b""

    def tls_handshake(self, host: str, ip: str, port: int,
                      timeout: float) -> str | None:
        self.tls_calls.append((ip, port))
        return "TLSv1.3" if port in self.tls_ports else None


def _pages(**extra: tuple[int, str, dict[str, str]]
           ) -> dict[str, tuple[int, str, dict[str, str]]]:
    pages: dict[str, tuple[int, str, dict[str, str]]] = {
        f"{BASE}/wp-json/wp/v2/users/": (200, REST_USERS_PAGE, {}),
        f"{BASE}/xmlrpc.php": (200, XMLRPC_MULTICALL,
                               {"Content-Type": "text/xml"}),
        f"{BASE}/wp-json/wp/v2/users/me": (
            401, json.dumps({"code": "incorrect_password",
                             "message": "The password for审计 is incorrect"}),
            {}),
        f"{BASE}/wp-login.php": (200, LOGIN_GET_BODY, {}),
    }
    pages.update(extra)
    return pages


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


def _titles(ctx: ModuleContext, target: str = BASE) -> list[str]:
    return [f["title"] for f in ctx.evidence.findings_for(target)]


def _checks(out: dict[str, Any]) -> dict[str, str]:
    return out["results"][0]["checks"]


def _audit_actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


# ---------------------------------------------------------------- dry run

def test_dry_run_never_fetches(ctx: ModuleContext) -> None:
    """dry_run reports intent only — not a single request goes out."""
    ctx.dry_run = True
    http = FakeHttp(_pages())
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert http.gets == []
    assert http.posts == []
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "wpauth.dry_run" in _audit_actions(ctx)


def test_dry_run_audits_would_fetch_and_login_probe(ctx: ModuleContext) -> None:
    ctx.dry_run = True
    plugin = WpauthPlugin(http=FakeHttp(_pages()), net=StubNet())
    plugin.run([BASE], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='wpauth.dry_run'"
    ).fetchall()
    detail = json.loads(rows[0][0])
    assert len(detail["would_fetch"]) == 4
    assert detail["login_probe"] is True


# ---------------------------------------------------------------- scope

def test_out_of_scope_target_is_skipped(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages())
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run(["http://out-of-scope.test"], ctx)

    assert out["results"] == []
    assert http.gets == []
    actions = _audit_actions(ctx)
    assert "target.skipped" in actions
    assert "wpauth.start" not in actions


def test_scheme_probed_when_target_has_no_scheme(ctx: ModuleContext) -> None:
    """bare host → StubNet says 80/http (no TLS) → base url becomes http://."""
    net = StubNet()
    plugin = WpauthPlugin(http=FakeHttp(_pages()), net=net)
    out = plugin.run(["in-scope.test"], ctx)

    assert out["results"][0]["target"] == "in-scope.test"
    assert net.tcp_calls, "scheme probe must hit the wire via NetworkProvider"
    assert "scheme.probe" in _audit_actions(ctx)


# ---------------------------------------------------------------- full run

def test_full_audit_exposed_site(ctx: ModuleContext) -> None:
    """Everything wide open → 4 surfaces, 6 findings, 4 recommendations."""
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-login.php": (200, UNPROTECTED_LOGIN_BODY, {})}
    ))
    # GET wp-login returns the form, POST returns the wrong-password page.
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    result = out["results"][0]
    checks = _checks(out)
    assert checks["rest_users"] == "exposed:2"
    assert checks["xmlrpc"] == "exposed:3"
    assert checks["basic_auth"] == "accepted"
    assert checks["login_protection"] == "unprotected"
    titles = _titles(ctx)
    assert "wpauth: REST user enumeration — admin" in titles
    assert "wpauth: REST user enumeration — editor" in titles
    assert any("system.multicall" in t for t in titles)
    assert any("Basic Auth" in t for t in titles)
    assert any("no brute-force protection" in t for t in titles)
    assert len(result["findings"]) == 5
    assert len(result["recommendations"]) == 4
    assert "wpauth.start" in _audit_actions(ctx)
    assert "wpauth.done" in _audit_actions(ctx)


def test_xmlrpc_without_multicall_is_low(ctx: ModuleContext) -> None:
    body = ('<?xml version="1.0"?><methodResponse><params><param><value>'
            '<array><data><value><string>wp.getUsersBlogs</string></value>'
            '</data></array></value></param></params></methodResponse>')
    http = FakeHttp(_pages(**{f"{BASE}/xmlrpc.php": (200, body, {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["xmlrpc"] == "exposed:1"
    assert any("without system.multicall" in t for t in _titles(ctx))
    recs = out["results"][0]["recommendations"]
    assert any("xmlrpc" in r for r in recs)
    assert not any("multicall" in r for r in recs)


def test_xmlrpc_disabled_is_blocked(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(**{f"{BASE}/xmlrpc.php": (403, "Forbidden", {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["xmlrpc"] == "blocked"
    assert not any("XML-RPC" in t for t in _titles(ctx))


def test_rest_users_blocked(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-json/wp/v2/users/": (401, "Unauthorized", {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["rest_users"] == "blocked"
    assert not any("user enumeration" in t for t in _titles(ctx))


def test_rest_users_garbage_is_not_list(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-json/wp/v2/users/": (200, '{"ok": true}', {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["rest_users"] == "not-list"
    assert not any("user enumeration" in t for t in _titles(ctx))


def test_basic_auth_rejected(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(**{
        f"{BASE}/wp-json/wp/v2/users/me": (
            401, json.dumps({"code": "rest_not_logged_in",
                             "message": "not logged in"}), {}),
    }))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["basic_auth"] == "rejected"
    assert not any("Basic Auth" in t for t in _titles(ctx))


def test_basic_auth_no_rest_api(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(**{
        f"{BASE}/wp-json/wp/v2/users/me": (404, "Not Found", {}),
    }))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["basic_auth"] == "no-rest"


def test_login_locked_no_finding(ctx: ModuleContext) -> None:
    """limit-login marker in the POST body → protected, no finding."""
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-login.php": (200, LOCKED_LOGIN_BODY, {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert _checks(out)["login_protection"].startswith("protected:")
    assert not any("brute-force protection" in t for t in _titles(ctx))
    assert "wpauth.locked" in _audit_actions(ctx)


def test_login_probe_posts_dummy_once(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-login.php": (200, UNPROTECTED_LOGIN_BODY, {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    # xmlrpc POSTs system.listMethods (read-only); the login POST is the
    # only credential attempt and happens exactly once.
    login_posts = [(u, b) for u, b in http.posts
                   if u == f"{BASE}/wp-login.php"]
    assert len(login_posts) == 1
    _, body = login_posts[0]
    assert b"log=audit-probe" in body   # always the fixed dummy identity
    assert _checks(out)["login_protection"] == "unprotected"


def test_login_probe_disabled_skips_post(ctx: ModuleContext) -> None:
    """login_probe false → read-only module, no credential POST at all."""
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-login.php": (200, UNPROTECTED_LOGIN_BODY, {})}))
    plugin = WpauthPlugin(login_probe=False, http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert all(u != f"{BASE}/wp-login.php" for u, _ in http.posts)
    assert _checks(out)["login_protection"] == "exposed:no-probe"
    assert any("protection not probed" in t for t in _titles(ctx))


# ------------------------------------------------------- error paths

def test_target_unreachable_all_checks_fail(ctx: ModuleContext) -> None:
    http = FakeHttp()   # empty map: every URL is a connection failure
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    checks = _checks(out)
    assert all(v == "failed" for v in checks.values())
    assert out["results"][0]["findings"] == []
    assert _audit_actions(ctx).count("wpauth.probe_failed") == 4


def test_exception_in_a_check_is_contained(ctx: ModuleContext) -> None:
    """A probe raising mid-run becomes a per-target error, never a crash."""
    http = FakeHttp(_pages())
    http.raise_post = True   # xmlrpc POST explodes
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    result = out["results"][0]
    assert "error" in result
    assert "post exploded" in result["error"]
    assert "wpauth.error" in _audit_actions(ctx)


def test_dummy_password_never_recorded(ctx: ModuleContext) -> None:
    """The dummy credential must not leak into findings or the audit log."""
    http = FakeHttp(_pages(
        **{f"{BASE}/wp-login.php": (200, UNPROTECTED_LOGIN_BODY, {})}))
    plugin = WpauthPlugin(http=http, net=StubNet())
    plugin.run([BASE], ctx)

    rows = ctx.evidence._conn.execute(
        "SELECT evidence FROM findings").fetchall()
    blobs = " ".join(r[0] for r in rows)
    audit = ctx.evidence._conn.execute("SELECT detail FROM audit_log").fetchall()
    blobs += " " + " ".join(r[0] for r in audit)
    assert DUMMY_PASS not in blobs
    assert "pwd=" not in blobs


# ---------------------------------------------------------------- config

def test_prefixed_yaml_keys_documented_in_example_map(tmp_path) -> None:
    """saber.yaml.example and docs/reference.md document
    modules.wpauth.wpauth_*; load_config must accept the prefixed form as
    well as the bare one, and the bare key wins when both are set."""
    from saber.core.config import load_config

    prefixed = tmp_path / "prefixed.yaml"
    prefixed.write_text(
        "modules:\n"
        "  wpauth:\n"
        "    wpauth_timeout_sec: 9\n"
        "    wpauth_login_probe: false\n", encoding="utf-8")
    cfg = load_config(prefixed)
    assert cfg.wpauth_timeout_sec == 9
    assert cfg.wpauth_login_probe is False

    bare = tmp_path / "bare.yaml"
    bare.write_text(
        "modules:\n"
        "  wpauth:\n"
        "    timeout_sec: 4\n"
        "    login_probe: true\n", encoding="utf-8")
    cfg = load_config(bare)
    assert cfg.wpauth_timeout_sec == 4
    assert cfg.wpauth_login_probe is True

    both = tmp_path / "both.yaml"
    both.write_text(
        "modules:\n"
        "  wpauth:\n"
        "    timeout_sec: 3\n"
        "    wpauth_timeout_sec: 9\n", encoding="utf-8")
    assert load_config(both).wpauth_timeout_sec == 3


def test_config_applies_when_ctor_args_absent(ctx: ModuleContext) -> None:
    cfg = GuardrailConfig()
    cfg.wpauth_timeout_sec = 7
    cfg.wpauth_login_probe = False
    ctx.config = cfg

    http = FakeHttp(_pages())
    plugin = WpauthPlugin(http=http, net=StubNet())
    out = plugin.run([BASE], ctx)

    assert plugin.timeout_sec == 7
    assert plugin.login_probe is False
    assert all(u != f"{BASE}/wp-login.php" for u, _ in http.posts)
    assert _checks(out)["login_protection"] == "exposed:no-probe"


def test_ctor_args_win_over_config(ctx: ModuleContext) -> None:
    http = FakeHttp(_pages())
    plugin = WpauthPlugin(timeout_sec=3, login_probe=True, http=http,
                          net=StubNet())
    plugin.run([BASE], ctx)

    assert plugin.timeout_sec == 3
    assert sum(1 for u, _ in http.posts if u == f"{BASE}/wp-login.php") == 1


# ---------------------------------------------------------------- identity

def test_plugin_identity() -> None:
    plugin = WpauthPlugin()
    assert plugin.name == "wpauth"
    assert plugin.risk_level == "active"
