"""CLI exploit gate — modules with risk_level='exploit' need confirmation.

The gate lives in the scan command: passive/active modules run straight
through, exploit modules prompt unless --yes or --dry-run is in effect.
"""

import sys

import pytest
from typer.testing import CliRunner

from saber.cli.app import app
from saber.core.registry import registry

# saber.cli.__init__ does `from .app import app`, which shadows the module
# attribute — so take the real module out of sys.modules instead.
cli = sys.modules["saber.cli.app"]


runner = CliRunner()

SCOPE = "allow:\n  - 127.0.0.1\ndenied: []\n"


class FakePlugin:
    """Stands in for a registered module so no real tool is ever spawned."""

    def __init__(self, name: str, risk_level: str):
        self.name = name
        self.risk_level = risk_level
        self.ran = False
        self.dry_run = None

    def run(self, targets, ctx):
        self.ran = True
        self.dry_run = ctx.dry_run
        return {"module": self.name, "results": []}


@pytest.fixture
def scope_file(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(SCOPE, encoding="utf-8")
    return p


@pytest.fixture
def restore_modules():
    """swap a fake module into the registry, put the real one back after."""
    originals = {}
    yield originals
    for name, plugin in originals.items():
        cli.registry._plugins[name] = plugin


def _patch(name: str, risk_level: str, originals: dict):
    originals[name] = cli.registry._plugins.get(name)
    cli.registry._plugins[name] = FakePlugin(name, risk_level)
    return cli.registry._plugins[name]


def _run(*args, scope_file, stdin=""):
    return runner.invoke(
        app, ["scan", *args, "--scope-file", str(scope_file)], input=stdin
    )


def test_exploit_module_is_gated(scope_file, restore_modules, monkeypatch):
    """The confirmation prompt belongs to LIVE scans — a plain scan now
    plans (dry) by default via guardrails.exploit.dry_run_default, so this
    gate test must opt into live explicitly."""
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run(
        "127.0.0.1",
        "--modules",
        "hydra",
        "--no-dry-run",
        scope_file=scope_file,
        stdin="n\n",
    )

    assert result.exit_code == 0
    assert "not confirmed" in result.output
    assert plugin.ran is False, "declining the prompt must not run the module"


def test_exploit_module_runs_after_confirm(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", scope_file=scope_file, stdin="y\n")

    assert result.exit_code == 0
    assert plugin.ran is True


def test_yes_flag_skips_the_prompt(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", "--yes", scope_file=scope_file)

    assert result.exit_code == 0
    assert "confirm" not in result.output
    assert plugin.ran is True


def test_dry_run_skips_the_prompt(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", "--dry-run", scope_file=scope_file)

    assert result.exit_code == 0
    assert "confirm" not in result.output
    assert plugin.ran is True


def test_passive_module_needs_no_prompt(scope_file, restore_modules, monkeypatch):
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "rdns", scope_file=scope_file)

    assert result.exit_code == 0
    assert "exploit module" not in result.output
    assert plugin.ran is True


# ---------- dry_run_default: the config field must govern a plain scan ----------
#
# guardrails.exploit.dry_run_default exists in DEFAULT_CONFIG (True) since the
# fase-0 commit, and engagement configs set it with the explicit contract
# "scan default: catat intent, nol traffic" — but the CLI hardcoded
# typer.Option(False) and never read the field, so every plain `saber scan`
# went live despite the config. Found during the Google VRP engagement when a
# 12-GET webexplore crawl ran instead of the intended dry-run.


def _config(tmp_path, dry_run_default: bool):
    p = tmp_path / "saber.yaml"
    p.write_text(
        "guardrails:\n"
        "  exploit:\n"
        f"    dry_run_default: {str(dry_run_default).lower()}\n",
        encoding="utf-8",
    )
    return p


def test_config_dry_run_default_true_makes_plain_scan_dry(
    scope_file, restore_modules, monkeypatch, tmp_path
):
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run(
        "127.0.0.1",
        "--modules",
        "rdns",
        "--config-file",
        str(_config(tmp_path, True)),
        scope_file=scope_file,
    )

    assert result.exit_code == 0
    assert plugin.ran is True
    assert plugin.dry_run is True


def test_no_dry_run_flag_overrides_config_default(
    scope_file, restore_modules, monkeypatch, tmp_path
):
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run(
        "127.0.0.1",
        "--modules",
        "rdns",
        "--config-file",
        str(_config(tmp_path, True)),
        "--no-dry-run",
        scope_file=scope_file,
    )

    assert result.exit_code == 0
    assert plugin.ran is True
    assert plugin.dry_run is False


def test_dry_run_flag_overrides_config_false(
    scope_file, restore_modules, monkeypatch, tmp_path
):
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run(
        "127.0.0.1",
        "--modules",
        "rdns",
        "--config-file",
        str(_config(tmp_path, False)),
        "--dry-run",
        scope_file=scope_file,
    )

    assert result.exit_code == 0
    assert plugin.ran is True
    assert plugin.dry_run is True


def test_missing_config_file_defaults_to_dry_run(
    scope_file, restore_modules, monkeypatch
):
    """DEFAULT_CONFIG ships dry_run_default: True — a plain scan with no
    saber.yaml anywhere must plan, not touch the wire."""
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "rdns", scope_file=scope_file)

    assert result.exit_code == 0
    assert plugin.ran is True
    assert plugin.dry_run is True


# ---------- filesystem targets (capture files) for path-consuming modules -----
#
# Field lesson (Ping Identity AIC, 19 Nov 2026): `saber scan --modules
# sessionrpc <capture.sh>` was impossible — the CLI scope-gates EVERY target as
# a network host, so the capture path died as "unresolvable host: c" before the
# module ever saw it, and the operator had to stage a directory and pass the
# hostname instead. A module that declares `accepts_capture_paths` now receives
# the path as-is; that module gates the URL inside each capture, which is the
# boundary that actually matters. Host targets stay gated exactly as before.


class PathPlugin(FakePlugin):
    accepts_capture_paths = True


def test_capture_path_target_reaches_a_path_consuming_module(
    scope_file, restore_modules, monkeypatch, tmp_path
):
    originals = restore_modules
    originals["sessionrpc"] = cli.registry._plugins.get("sessionrpc")
    plugin = PathPlugin("sessionrpc", "exploit")
    cli.registry._plugins["sessionrpc"] = plugin
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    cap = tmp_path / "cap.sh"
    cap.write_text("curl 'https://api.wing.com/x'", encoding="utf-8")

    result = _run(str(cap), "--modules", "sessionrpc", "--yes", scope_file=scope_file)

    assert result.exit_code == 0
    assert plugin.ran is True
    assert "filesystem target" in result.output


def test_path_target_is_still_gated_for_host_modules(
    scope_file, restore_modules, monkeypatch, tmp_path
):
    plugin = _patch("rdns", "passive", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    cap = tmp_path / "cap.sh"
    cap.write_text("curl 'https://api.wing.com/x'", encoding="utf-8")

    result = _run(str(cap), "--modules", "rdns", scope_file=scope_file)

    assert result.exit_code == 2
    assert "no targets in scope" in result.output
    assert plugin.ran is False
