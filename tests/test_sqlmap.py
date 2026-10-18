"""Sqlmap plugin tests — hermetic: sqlmap is never spawned.

A stub runner answers subprocess calls with canned sqlmap stdout, so injection
parsing, scope handling, argv building, and evidence recording are asserted
deterministically. No binary runs and no traffic leaves the process.
"""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.sqlmap import SqlmapPlugin

IN_SCOPE = "http://in-scope.test/?id=1"

# Realistic sqlmap run on one injectable GET parameter: three confirmed
# techniques, MySQL fingerprinted at the end.
SQLMAP_INJECTABLE = """\
        ___
       __H__
 ___ ___[.]_____ ___ ___  {1.8.10#stable}
|_ -| . [.]     | .'| . |
|___|_  [.]_|_|_|__,|  _|
      |_|V...       |_|   http://sqlmap.org

[!] legal disclaimer: Usage of sqlmap for attacking targets without prior mutual consent is illegal.

[*] starting @ 14:32:10 /2026-10-12/

[INFO] testing connection to the target URL
[INFO] testing if the target URL content is stable
[INFO] target URL content is stable
[INFO] testing if GET parameter 'id' is dynamic
[INFO] heuristic (basic) test shows that GET parameter 'id' might be injectable
[INFO] testing for SQL injection on GET parameter 'id'
sqlmap identified the following injection point(s) with a total of 13 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND 5985=5985 - True
    Payload: id=1 AND 5985=5985

    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based delay (benchmark)
    Payload: id=1 AND SLEEP(5)

    Type: UNION query
    Title: Generic UNION query (NULL) - 3 columns
    Payload: id=1 UNION ALL SELECT NULL,NULL,NULL
---
[INFO] the back-end DBMS is MySQL
[*] shutting down at 14:33:02 /2026-10-12/
"""

# Two injectable parameters (GET + a header reached at --level >= 2).
SQLMAP_MULTI = """\
sqlmap identified the following injection point(s) with a total of 41 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND 1=1
    Payload: id=1 AND 1=1
---
Parameter: User-Agent (Header)
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based delay
    Payload: User-Agent: Mozilla' AND SLEEP(5) AND 'x'='x
---
[INFO] the back-end DBMS is MySQL
"""

# Clean target: sqlmap found nothing worth reporting.
SQLMAP_NOT_INJECTABLE = """\
[INFO] testing connection to the target URL
[INFO] testing if the target URL content is stable
[INFO] target URL content is stable
[INFO] testing for SQL injection on GET parameter 'id'
[CRITICAL] all tested parameters do not appear to be injectable
[*] shutting down at 14:33:02 /2026-10-12/
"""

# Enumeration output (--current-db / --current-user / --dbs style), using the
# colon spelling of the fingerprint line that some sqlmap versions print.
SQLMAP_ENUM = """\
[INFO] the back-end DBMS is MySQL
back-end DBMS: MySQL
[INFO] fetching current database
current database: 'testdb'
[INFO] fetching current user
current user: 'root'@'localhost'
available databases [3]:
[*] information_schema
[*] mysql
[*] testdb
"""


class StubRunner:
    def __init__(self, stdout: str = SQLMAP_INJECTABLE, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def script_path(tmp_path) -> str:
    """A fake sqlmap.py that exists on disk so find_binary resolves it."""
    path = tmp_path / "sqlmap.py"
    path.write_text("#!/usr/bin/env python\n# fake sqlmap, never executed\n",
                    encoding="utf-8")
    return str(path)


@pytest.fixture
def exe_path(tmp_path) -> str:
    """A fake standalone sqlmap build."""
    path = tmp_path / "sqlmap.exe"
    path.write_bytes(b"PE\x00\x00 fake")
    return str(path)


def audit_rows(ctx: ModuleContext) -> list[tuple[str, str]]:
    return ctx.evidence._conn.execute(
        "SELECT action, detail FROM audit_log").fetchall()


def _url_of(argv: list[str]) -> str:
    return argv[argv.index("-u") + 1]


# ---------- parsing ----------

def test_sqlmap_parses_injection_point(ctx: ModuleContext, script_path: str) -> None:
    out = SqlmapPlugin(binary=script_path, runner=StubRunner()).run([IN_SCOPE], ctx)
    findings = out["results"][0]["findings"]
    assert len(findings) == 3
    first = findings[0]
    assert first["param"] == "id"
    assert first["type"] == "boolean-based blind"
    assert first["title"] == "AND 5985=5985 - True"
    assert first["payload"] == "id=1 AND 5985=5985"
    assert first["dbms"] == "MySQL"
    assert first["url"] == IN_SCOPE
    assert {f["type"] for f in findings} == {
        "boolean-based blind", "time-based blind", "UNION query"}


def test_sqlmap_records_critical_findings_in_evidence(
        ctx: ModuleContext, script_path: str) -> None:
    SqlmapPlugin(binary=script_path, runner=StubRunner()).run([IN_SCOPE], ctx)
    rows = ctx.evidence.findings_for(IN_SCOPE)
    severities = sorted(r["severity"] for r in rows)
    assert severities == ["critical", "critical", "critical", "info"]
    titles = [r["title"] for r in rows]
    assert "sql injection: id (boolean-based blind)" in titles
    assert "sql injection: id (UNION query)" in titles
    assert any(r["module"] == "sqlmap" for r in rows)


def test_sqlmap_not_injectable_yields_no_findings(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner(SQLMAP_NOT_INJECTABLE)
    out = SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["findings"] == []
    assert res["info"] == []
    assert ctx.evidence.all_findings() == []
    details = {a: json.loads(d) for a, d in audit_rows(ctx)}
    assert details["sqlmap.done"]["injectable"] is False


def test_sqlmap_parses_multiple_parameters(ctx: ModuleContext, script_path: str) -> None:
    out = SqlmapPlugin(binary=script_path,
                       runner=StubRunner(SQLMAP_MULTI)).run([IN_SCOPE], ctx)
    findings = out["results"][0]["findings"]
    assert len(findings) == 2
    assert [f["param"] for f in findings] == ["id", "User-Agent"]
    assert findings[1]["type"] == "time-based blind"
    assert findings[1]["payload"] == "User-Agent: Mozilla' AND SLEEP(5) AND 'x'='x"


def test_sqlmap_dbms_fingerprint_is_info_finding(
        ctx: ModuleContext, script_path: str) -> None:
    out = SqlmapPlugin(binary=script_path, runner=StubRunner()).run([IN_SCOPE], ctx)
    info = out["results"][0]["info"]
    assert len(info) == 1
    assert info[0]["title"] == "sqlmap: back-end DBMS MySQL"
    assert info[0]["evidence"]["dbms"] == "MySQL"
    rows = [r for r in ctx.evidence.findings_for(IN_SCOPE) if r["severity"] == "info"]
    assert len(rows) == 1


def test_sqlmap_accepts_colon_form_dbms_line(ctx: ModuleContext, script_path: str) -> None:
    """Older sqlmap prints `back-end DBMS: MySQL` rather than `... is MySQL`."""
    out = SqlmapPlugin(binary=script_path,
                       runner=StubRunner("back-end DBMS: MySQL\n")).run([IN_SCOPE], ctx)
    assert out["results"][0]["info"][0]["evidence"]["dbms"] == "MySQL"


def test_sqlmap_enumeration_lines_are_info_findings(
        ctx: ModuleContext, script_path: str) -> None:
    out = SqlmapPlugin(binary=script_path,
                       runner=StubRunner(SQLMAP_ENUM)).run([IN_SCOPE], ctx)
    titles = {i["title"] for i in out["results"][0]["info"]}
    assert titles == {
        "sqlmap: back-end DBMS MySQL",
        "sqlmap: current database 'testdb'",
        "sqlmap: current user 'root'",
        "sqlmap: 3 available databases",
    }
    dbs = [i for i in out["results"][0]["info"]
           if i["title"].endswith("available databases")]
    assert dbs[0]["evidence"]["databases"] == ["information_schema", "mysql", "testdb"]


def test_sqlmap_unparsable_output_is_not_a_crash(ctx: ModuleContext, script_path: str) -> None:
    """Garbage stdout must degrade to zero findings, never raise."""
    out = SqlmapPlugin(binary=script_path,
                       runner=StubRunner("")).run([IN_SCOPE], ctx)
    assert out["results"][0]["findings"] == []
    out = SqlmapPlugin(binary=script_path,
                       runner=StubRunner("---\nParameter: id (GET)\n")
                       ).run([IN_SCOPE], ctx)
    assert out["results"][0]["findings"] == []  # box with no technique details


# ---------- argv ----------

def test_sqlmap_script_runs_via_python_interpreter(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[0] == sys.executable
    assert argv[1] == script_path
    assert _url_of(argv) == IN_SCOPE
    assert "--batch" in argv


def test_sqlmap_standalone_exe_runs_directly(
        ctx: ModuleContext, exe_path: str) -> None:
    runner = StubRunner()
    SqlmapPlugin(binary=exe_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[0] == exe_path
    assert sys.executable not in argv


def test_sqlmap_level_risk_and_tamper_reach_argv(
        ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, level=3, risk=2, tamper="space2comment",
                 runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--level") + 1] == "3"
    assert argv[argv.index("--risk") + 1] == "2"
    assert argv[argv.index("--tamper") + 1] == "space2comment"
    assert argv[argv.index("--threads") + 1] == "1"
    assert "--flush-session" not in argv  # session reuse stays on
    assert "--output-dir" in argv


def test_sqlmap_keeps_existing_scheme(ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    assert _url_of(runner.calls[0]) == IN_SCOPE
    assert "scheme.probe" not in {a for a, _ in audit_rows(ctx)}


def test_sqlmap_probes_scheme_for_bare_host(ctx: ModuleContext, script_path: str) -> None:
    """A bare host gets a scheme from the probe, using the scope-resolved IPs."""
    seen: list[tuple[str, list[str]]] = []

    def probe(host: str, ips: list[str]) -> str:
        seen.append((host, ips))
        return "http"

    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner,
                 scheme_probe=probe).run(["in-scope.test"], ctx)
    assert _url_of(runner.calls[0]) == "http://in-scope.test"
    assert seen == [("in-scope.test", ["10.10.14.10"])]
    assert "scheme.probe" in {a for a, _ in audit_rows(ctx)}


# ---------- guardrails ----------

def test_sqlmap_dry_run_never_invokes_runner(ctx: ModuleContext, script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("runner must not be called in dry_run")

    ctx.dry_run = True
    out = SqlmapPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    res = out["results"][0]
    assert res["dry_run"] is True
    assert res["findings"] == []
    assert ctx.evidence.all_findings() == []
    details = {a: json.loads(d) for a, d in audit_rows(ctx)}
    assert details["sqlmap.dry_run"]["would_run"][0] == sys.executable


def test_sqlmap_skips_out_of_scope(ctx: ModuleContext, script_path: str) -> None:
    runner = StubRunner()
    out = SqlmapPlugin(binary=script_path, runner=runner).run(["evil.test"], ctx)
    assert out["results"] == []
    assert runner.calls == []
    assert any(a == "target.skipped" for a, _ in audit_rows(ctx))


def test_sqlmap_missing_binary_reports_error(ctx: ModuleContext,
                                             monkeypatch) -> None:
    monkeypatch.setattr("saber.plugins.sqlmap.find_binary",
                        lambda *a, **k: None)
    out = SqlmapPlugin(binary=None).run([IN_SCOPE], ctx)
    assert out["error"] == "sqlmap binary not found"
    assert out["results"] == []
    assert any(a == "binary.missing" for a, _ in audit_rows(ctx))


def test_sqlmap_config_supplies_unset_parameters(
        ctx: ModuleContext, script_path: str, monkeypatch) -> None:
    """saber.yaml wins for arguments the constructor left at defaults."""
    monkeypatch.setattr(ctx.config, "sqlmap_level", 4)
    monkeypatch.setattr(ctx.config, "sqlmap_risk", 3)
    monkeypatch.setattr(ctx.config, "sqlmap_tamper", "charencode")
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--level") + 1] == "4"
    assert argv[argv.index("--risk") + 1] == "3"
    assert argv[argv.index("--tamper") + 1] == "charencode"


# ---------- POST body (form targets) ----------

def test_sqlmap_post_data_reaches_argv(ctx: ModuleContext, script_path: str) -> None:
    """`--data` turns a GET URL scan into a form-POST body scan."""
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, data="log=admin&pwd=x",
                 runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--data") + 1] == "log=admin&pwd=x"


def test_sqlmap_no_data_by_default(ctx: ModuleContext, script_path: str) -> None:
    """Without `data` nothing changes — query-string scan, no --data flag."""
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    assert "--data" not in runner.calls[0]


def test_sqlmap_data_from_config(ctx: ModuleContext, script_path: str,
                                 monkeypatch) -> None:
    monkeypatch.setattr(ctx.config, "sqlmap_data", "u=a&p=b")
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--data") + 1] == "u=a&p=b"


def test_sqlmap_explicit_data_beats_config(ctx: ModuleContext, script_path: str,
                                           monkeypatch) -> None:
    """An explicit constructor argument wins over saber.yaml, as everywhere."""
    monkeypatch.setattr(ctx.config, "sqlmap_data", "from=config")
    runner = StubRunner()
    SqlmapPlugin(binary=script_path, data="from=ctor",
                 runner=runner).run([IN_SCOPE], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("--data") + 1] == "from=ctor"


def test_sqlmap_timeout_is_handled(ctx: ModuleContext, script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(argv, timeout)

    out = SqlmapPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert any(a == "sqlmap.timeout" for a, _ in audit_rows(ctx))


def test_sqlmap_os_error_is_handled(ctx: ModuleContext, script_path: str) -> None:
    def boom(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise OSError("binary vanished")

    out = SqlmapPlugin(binary=script_path, runner=boom).run([IN_SCOPE], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert any(a == "sqlmap.error" for a, _ in audit_rows(ctx))
