"""Gobuster plugin tests — hermetic: gobuster is never spawned.

A stub runner answers subprocess calls with canned gobuster quiet-mode output,
so path parsing, severity logic, argv construction, scope handling, and
evidence recording are asserted deterministically. No packet ever leaves the
process.
"""

from __future__ import annotations

import subprocess

import pytest

import saber.plugins.gobuster as gobuster_mod
from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.gobuster import GobusterPlugin

# Real gobuster `dir -q` shape: modern "(Status:) [Size:]" lines, a legacy
# bare-path line, 200/301/403 statuses, plus noise that must be ignored.
GOBUSTER_DIR_OUTPUT = "\n".join(
    [
        "/admin (Status: 200) [Size: 1234]",
        "/api/key (Status: 200) [Size: 10]",
        "/login (Status: 301) [Size: 512]",
        "/forbidden (Status: 403) [Size: 277]",
        "/backup",  # legacy redirect-only form, no status
        "/images (Status: 200) [Size: 8192]",
        "/monkey (Status: 200) [Size: 99]",
        "/.git (Status: 200) [Size: 403]",
        "\x1b[32m/colored\x1b[0m (Status: 200) [Size: 5]",
        "",  # blank lines tolerated
        "Starting gobuster v3.6.0",  # status line has spaces: no match
        "test",  # bare word: not a dir path
    ]
)

# gobuster `dns -q` prints one line per find. Since 3.8 the line is
# "<host> <ip>,<ip>,..." (host + its resolved addresses); older builds
# printed bare hostnames, optionally "Found:"-prefixed. Words that do not
# resolve print nothing. Shapes below captured from the bundled 3.8.2
# binary — see brain/kerja/google-vrp/gobuster_dns_real.txt.
GOBUSTER_DNS_OUTPUT = "\n".join(
    [
        "admin.in-scope.test 10.10.14.10,10.10.14.11",
        "Found: dev.in-scope.test",
        "",
        "Resolving target... done",  # noise: address-guard rejects it
    ]
)

# Real gobuster 3.8.2 (urfave/cli v2) stdout when it rejects a flag: the
# "Incorrect Usage" line, then the whole help page, then exit 1. Captured
# from an actual run of the bundled binary. The single-token heading lines
# (NAME:/USAGE:/COMMANDS:/OPTIONS:) are exactly what the entry regex would
# misread as discovered paths — the usage-dump guard exists for this dump.
GOBUSTER_USAGE_OUTPUT = "\n".join(
    [
        'Incorrect Usage: invalid value "in-scope.test" for flag -d: parse error',
        "",
        "NAME:",
        "   gobuster dns - Uses DNS subdomain enumeration mode",
        "",
        "USAGE:",
        "   gobuster dns [command options]",
        "",
        "COMMANDS:",
        "   help, h  Shows a list of commands or help for one command",
        "",
        "OPTIONS:",
        "    --domain value, --do value            The target domain",
        "    --delay value, -d value               Time each thread waits between "
        "requests (e.g. 1500ms) (default: 0s)",
        "    --wordlist value, -w value            Path to the wordlist. Set to - "
        "to use STDIN.",
        "    --quiet, -q                           Don't print the banner and other "
        "noise (default: false)",
    ]
)


class StubRunner:
    def __init__(self, stdout: str = GOBUSTER_DIR_OUTPUT, returncode: int = 0):
        self.stdout = stdout
        self.returncode = returncode
        self.calls: list[list[str]] = []
        self.timeouts: list[int] = []

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        self.timeouts.append(timeout)
        return subprocess.CompletedProcess(argv, self.returncode, self.stdout, "")


class ExplodingRunner:
    """Fails the test if gobuster is ever actually invoked."""

    def __call__(self, argv: list[str], timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError(f"gobuster should not run, got argv={argv}")


@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    dns = {"in-scope.test": ["10.10.14.10"]}  # unknown hosts fail to resolve
    gate = ScopeGate(scope, resolver=lambda h: dns.get(h, []))
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store, config=GuardrailConfig())


@pytest.fixture
def fake_bin(tmp_path) -> str:
    """A real path on disk — find_binary only trusts explicit paths that exist."""
    exe = tmp_path / "gobuster.exe"
    exe.write_bytes(b"fake")
    return str(exe)


@pytest.fixture
def wordlist(tmp_path) -> str:
    """gobuster needs a wordlist that actually exists on disk."""
    wl = tmp_path / "words.txt"
    wl.write_text("admin\nbackup\nlogin\n", encoding="utf-8")
    return str(wl)


def _audit_actions(ctx: ModuleContext) -> list[str]:
    return [r[0] for r in ctx.evidence._conn.execute("SELECT action FROM audit_log")]


def _by_path(out: dict) -> dict[str, dict]:
    return {f["path"]: f for f in out["results"][0]["findings"]}


# ---------- parsing ----------


def _severities(
    ctx: ModuleContext, target: str = "http://in-scope.test"
) -> dict[str, str]:
    """Severity lives in the evidence store, not the parsed result entries."""
    return {
        r["evidence"]["path"]: r["severity"] for r in ctx.evidence.findings_for(target)
    }


def test_gobuster_parses_dir_output(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    out = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=StubRunner()).run(
        ["http://in-scope.test"], ctx
    )
    assert out["module"] == "gobuster"
    found = _by_path(out)
    # 10 real finds; the blank line and the status line are noise. gobuster
    # >= 3.8 prints bare paths ("admin.txt"), which normalize to "/admin.txt".
    assert len(found) == 10
    admin = found["/admin"]
    assert admin["status"] == 200
    assert admin["size"] == "1234"
    assert found["/login"]["status"] == 301  # redirect still a find
    assert found["/forbidden"]["status"] == 403  # 403 still a find
    assert found["/backup"]["status"] is None  # legacy form, no status
    assert found["/backup"]["size"] is None
    assert found["/colored"]["status"] == 200  # ANSI escapes stripped


def test_gobuster_parses_dns_output() -> None:
    entries = GobusterPlugin._parse_entries(GOBUSTER_DNS_OUTPUT, "dns")
    assert [e["path"] for e in entries] == ["admin.in-scope.test", "dev.in-scope.test"]
    assert all(e["status"] is None for e in entries)
    assert entries[0]["addresses"] == "10.10.14.10,10.10.14.11"


def test_gobuster_parses_real_dns_line() -> None:
    """A line exactly as gobuster 3.8.2 printed it against google.com during
    the live engagement: host becomes the path, address list the evidence."""
    real = (
        "admin.google.com 2404:6800:4003:c02::64,2404:6800:4003:c02::8b,"
        "142.250.4.139,142.250.4.113"
    )
    entries = GobusterPlugin._parse_entries(real, "dns")
    assert [e["path"] for e in entries] == ["admin.google.com"]
    assert entries[0]["addresses"].startswith("2404:6800:4003:c02::64")
    assert entries[0]["status"] is None


def test_gobuster_empty_output_yields_no_findings(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=StubRunner(""))
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []


# ---------- severity ----------


def test_gobuster_elevates_sensitive_paths(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=StubRunner())
    plugin.run(["http://in-scope.test"], ctx)
    sev = _severities(ctx)
    assert sev["/admin"] == "low"
    assert sev["/.git"] == "low"
    assert sev["/api/key"] == "low"


def test_gobuster_benign_paths_stay_info(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    """A 200 on a harmless path stays info, and "/monkey" must not trip the
    "key" substring rule (word-boundary matching)."""
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=StubRunner())
    plugin.run(["http://in-scope.test"], ctx)
    sev = _severities(ctx)
    assert sev["/images"] == "info"
    assert sev["/monkey"] == "info"
    # sensitive but not readable → disclosure only, no elevation
    assert sev["/forbidden"] == "info"
    assert sev["/backup"] == "info"


def test_gobuster_records_findings_in_evidence(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=StubRunner())
    plugin.run(["http://in-scope.test"], ctx)
    rows = ctx.evidence.findings_for("http://in-scope.test")
    assert len(rows) == 10
    assert all(r["module"] == "gobuster" for r in rows)
    titles = {r["title"] for r in rows}
    assert "/admin (HTTP 200)" in titles
    assert "/backup" in titles  # no status → bare title
    admin = next(r for r in rows if r["evidence"]["path"] == "/admin")
    assert admin["severity"] == "low"
    assert admin["evidence"]["mode"] == "dir"
    assert admin["evidence"]["url"] == "http://in-scope.test"


# ---------- argv ----------


def test_gobuster_default_argv_shape(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    runner = StubRunner()
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=runner)
    out = plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[0] == fake_bin
    assert argv[1] == "dir"
    assert argv[argv.index("-u") + 1] == "http://in-scope.test"
    assert argv[argv.index("-w") + 1] == wordlist
    assert argv[argv.index("-t") + 1] == "10"
    assert "-q" in argv and "--ne" in argv and "--np" in argv and "--nc" in argv
    assert out["results"][0]["mode"] == "dir"
    assert "gobuster.done" in _audit_actions(ctx)


def test_gobuster_dns_mode_argv(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    runner = StubRunner(GOBUSTER_DNS_OUTPUT)
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, modes=("dns",), runner=runner
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[1] == "dns"
    # gobuster 3.8 (urfave/cli v2) renamed dns -d to --domain/--do; the long
    # flag is the one spelling valid across old and new builds.
    assert argv[argv.index("--domain") + 1] == "in-scope.test"  # domain, not URL
    assert "-u" not in argv
    assert out["results"][0]["mode"] == "dns"
    assert len(out["results"][0]["findings"]) == 2


def test_gobuster_vhost_mode_argv(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    runner = StubRunner()
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, modes=("vhost",), runner=runner
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[1] == "vhost"
    assert argv[argv.index("-u") + 1] == "http://in-scope.test"
    assert out["results"][0]["mode"] == "vhost"


def test_gobuster_runs_every_mode(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    runner = StubRunner(GOBUSTER_DNS_OUTPUT)
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, modes=("dir", "dns"), runner=runner
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert [r["mode"] for r in out["results"]] == ["dir", "dns"]
    assert [c[1] for c in runner.calls] == ["dir", "dns"]


# ---------- scheme handling ----------


def test_gobuster_keeps_existing_scheme(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    runner = StubRunner()
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=runner)
    plugin.run(["http://in-scope.test"], ctx)
    assert "scheme.probe" not in _audit_actions(ctx)
    assert runner.calls[0][runner.calls[0].index("-u") + 1] == "http://in-scope.test"


def test_gobuster_probes_scheme_for_bare_host(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    """A bare host is probed (injected here) and the result recorded."""
    runner = StubRunner()
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        runner=runner,
        scheme_probe=lambda host, ips: "https",
    )
    plugin.run(["in-scope.test"], ctx)
    assert runner.calls[0][runner.calls[0].index("-u") + 1] == "https://in-scope.test"
    assert "scheme.probe" in _audit_actions(ctx)


# ---------- guardrails ----------


def test_gobuster_dry_run_never_invokes_binary(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, runner=ExplodingRunner()
    )
    ctx.dry_run = True
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["results"][0]["dry_run"] is True
    assert out["results"][0]["findings"] == []
    assert "gobuster.dry_run" in _audit_actions(ctx)
    assert ctx.evidence.findings_for("http://in-scope.test") == []


def test_gobuster_skips_out_of_scope(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, runner=ExplodingRunner()
    )
    out = plugin.run(["evil.test"], ctx)  # not in allow list, unresolvable
    assert out["results"] == []
    assert "target.skipped" in _audit_actions(ctx)


def test_gobuster_missing_binary_reports_error(ctx: ModuleContext) -> None:
    plugin = GobusterPlugin(binary=None, runner=ExplodingRunner())
    orig = gobuster_mod.find_binary
    gobuster_mod.find_binary = lambda name, binary=None, bundled=(): None
    try:
        out = plugin.run(["http://in-scope.test"], ctx)
    finally:
        gobuster_mod.find_binary = orig
    assert out["error"] == "gobuster binary not found"
    assert out["results"] == []
    assert "binary.missing" in _audit_actions(ctx)


def test_gobuster_empty_wordlist_reports_error(
    ctx: ModuleContext, fake_bin: str
) -> None:
    plugin = GobusterPlugin(binary=fake_bin, wordlist="", runner=ExplodingRunner())
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["error"] == (
        "gobuster requires a wordlist (set modules.gobuster.wordlist)"
    )
    assert out["results"] == []


def test_gobuster_nonexistent_wordlist_reports_error(
    ctx: ModuleContext, fake_bin: str, tmp_path
) -> None:
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=str(tmp_path / "nope.txt"), runner=ExplodingRunner()
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert "requires a wordlist" in out["error"]
    assert "wordlist.missing" in _audit_actions(ctx)


def test_gobuster_unsupported_mode_reports_error(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        modes=("dir", "fuzz"),
        runner=ExplodingRunner(),
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert "fuzz" in out["error"]
    assert out["results"] == []
    assert "mode.unsupported" in _audit_actions(ctx)


# ---------- failure handling ----------


def test_gobuster_timeout_is_handled(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    def boom(argv, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=boom)
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["results"][0]["error"] == "timeout"
    assert out["results"][0]["findings"] == []
    assert "gobuster.timeout" in _audit_actions(ctx)


def test_gobuster_os_error_is_handled(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    def boom(argv, timeout):
        raise OSError("binary vanished")

    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=boom)
    out = plugin.run(["http://in-scope.test"], ctx)
    assert "binary vanished" in out["results"][0]["error"]
    assert "gobuster.error" in _audit_actions(ctx)


def test_gobuster_nonzero_returncode_still_parsed(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    # gobuster exits non-zero when the wordlist is bad but paths were found.
    plugin = GobusterPlugin(
        binary=fake_bin, wordlist=wordlist, runner=StubRunner(returncode=1)
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert len(out["results"][0]["findings"]) == 10


# ---------- usage-page guard ----------


def test_gobuster_usage_dump_never_becomes_findings(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    """A rejected-flag run (gobuster >= 3.8) prints 'Incorrect Usage' plus the
    whole help page and exits 1 — that page must not become findings, and the
    run must not poison the evidence store."""
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        modes=("dns",),
        runner=StubRunner(GOBUSTER_USAGE_OUTPUT, returncode=1),
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []
    assert ctx.evidence.findings_for("http://in-scope.test") == []


def test_gobuster_help_skeleton_dropped_without_marker(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    """A bare help skeleton (no Incorrect Usage line) is still not a find."""
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        runner=StubRunner("NAME:\nUSAGE:\nOPTIONS:\n"),
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert out["results"][0]["findings"] == []


def test_gobuster_nonzero_rc_no_finds_reports_error(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    """rc != 0 with nothing parsed must surface an error and a nonzero audit
    row, not silently record a zero-finding success."""
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        modes=("dns",),
        runner=StubRunner(GOBUSTER_USAGE_OUTPUT, returncode=1),
    )
    out = plugin.run(["http://in-scope.test"], ctx)
    assert "error" in out["results"][0]
    assert out["results"][0]["findings"] == []
    assert "gobuster.nonzero" in _audit_actions(ctx)


# ---------- config ----------


def test_gobuster_reads_config_when_not_explicit(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    ctx.config.gobuster_threads = 40
    ctx.config.gobuster_timeout_sec = 45
    runner = StubRunner()
    plugin = GobusterPlugin(binary=fake_bin, wordlist=wordlist, runner=runner)
    plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-t") + 1] == "40"
    assert runner.timeouts[0] == 45


def test_gobuster_reads_wordlist_and_modes_from_config(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    ctx.config.gobuster_wordlist = wordlist
    ctx.config.gobuster_modes = ["dns"]
    runner = StubRunner(GOBUSTER_DNS_OUTPUT)
    plugin = GobusterPlugin(binary=fake_bin, runner=runner)
    out = plugin.run(["http://in-scope.test"], ctx)
    assert runner.calls[0][1] == "dns"
    assert runner.calls[0][runner.calls[0].index("-w") + 1] == wordlist
    assert len(out["results"][0]["findings"]) == 2


def test_gobuster_explicit_args_win_over_config(
    ctx: ModuleContext, fake_bin: str, wordlist: str
) -> None:
    ctx.config.gobuster_threads = 40
    ctx.config.gobuster_timeout_sec = 45
    ctx.config.gobuster_modes = ["dns"]
    runner = StubRunner()
    # a mode equal to the default means "not pinned" (see nmap), so pin vhost.
    plugin = GobusterPlugin(
        binary=fake_bin,
        wordlist=wordlist,
        threads=8,
        modes=("vhost",),
        timeout_sec=120,
        runner=runner,
    )
    plugin.run(["http://in-scope.test"], ctx)
    argv = runner.calls[0]
    assert argv[argv.index("-t") + 1] == "8"
    assert argv[1] == "vhost"
    assert runner.timeouts[0] == 120


# ---------- registration ----------


def test_gobuster_registers_in_registry() -> None:
    from saber.core.registry import registry
    import saber.plugins.gobuster  # noqa: F401  (self-registers on import)

    assert registry.get("gobuster") is not None
    assert registry.get("gobuster").name == "gobuster"
