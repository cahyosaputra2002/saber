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

    def run(self, targets, ctx):
        self.ran = True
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
    return runner.invoke(app, ["scan", *args, "--scope-file", str(scope_file)],
                         input=stdin)


def test_exploit_module_is_gated(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", scope_file=scope_file,
                  stdin="n\n")

    assert result.exit_code == 0
    assert "not confirmed" in result.output
    assert plugin.ran is False, "declining the prompt must not run the module"


def test_exploit_module_runs_after_confirm(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", scope_file=scope_file,
                  stdin="y\n")

    assert result.exit_code == 0
    assert plugin.ran is True


def test_yes_flag_skips_the_prompt(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", "--yes",
                  scope_file=scope_file)

    assert result.exit_code == 0
    assert "confirm" not in result.output
    assert plugin.ran is True


def test_dry_run_skips_the_prompt(scope_file, restore_modules, monkeypatch):
    plugin = _patch("hydra", "exploit", restore_modules)
    monkeypatch.setattr(cli, "_load_modules", lambda: None)

    result = _run("127.0.0.1", "--modules", "hydra", "--dry-run",
                  scope_file=scope_file)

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
