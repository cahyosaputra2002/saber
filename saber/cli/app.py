"""Saber CLI entrypoint."""

from __future__ import annotations

from pathlib import Path

import typer

from .. import __version__
from ..core import EvidenceStore, Scope, ScopeGate, load_config

app = typer.Typer(
    name="saber",
    help="Saber — active pentesting orchestration toolkit. AUTHORIZED USE ONLY.",
    no_args_is_help=True,
)


@app.command()
def init(scope_file: Path = typer.Option(Path("scope.yaml"), help="Scope file to create")) -> None:
    """Write an engagement scope template."""
    if scope_file.exists():
        typer.echo(f"[!] {scope_file} already exists; not overwriting")
        raise typer.Exit(code=1)
    scope_file.write_text(Scope().as_template(), encoding="utf-8")
    typer.echo(f"[+] wrote scope template to {scope_file}")


@app.command()
def check(
    target: str = typer.Argument(..., help="Target to evaluate"),
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Engagement scope file"),
) -> None:
    """Check a single target against engagement scope (no packets sent)."""
    gate = ScopeGate(Scope.from_file(scope_file))
    decision = gate.check(target)
    status = "ALLOWED" if decision else "REFUSED"
    typer.echo(f"[{status}] {decision.target} resolved={decision.resolved} — {decision.reason}")
    if not decision:
        raise typer.Exit(code=2)


@app.command()
def guardrail_report(
    config_file: Path = typer.Option(Path("saber.yaml"), help="Config file (optional)"),
) -> None:
    """Show active guardrail state and warnings at startup."""
    cfg = load_config(config_file) if config_file.exists() else load_config()
    typer.echo(f"saber {__version__}")
    warnings = cfg.warnings()
    if not warnings:
        typer.echo("[+] all guardrails at default (safe) settings")
    else:
        for w in warnings:
            typer.echo(f"[!] {w}")


@app.command()
def scan(
    targets: list[str] = typer.Argument(..., help="Targets to test"),
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Engagement scope file"),
    config_file: Path = typer.Option(Path("saber.yaml"), help="Config file (optional)"),
    dry_run: bool = typer.Option(False, help="Report actions without sending traffic"),
    yes: bool = typer.Option(False, help="Auto-confirm every exploit this session (SOFT guardrail)"),
) -> None:
    """Run active modules against targets. (Modules land in later phases.)"""
    gate = ScopeGate(Scope.from_file(scope_file))
    cfg = load_config(config_file) if config_file.exists() else load_config()
    store = EvidenceStore(Path("saber.db"), enabled=cfg.audit_enabled)

    typer.echo(f"saber {__version__} — guardrail warnings:")
    for w in cfg.warnings():
        typer.echo(f"  [!] {w}")

    allowed: list[str] = []
    for t in targets:
        d = gate.check(t)
        typer.echo(f"  [{'+' if d else 'x'}] {d.target}: {d.reason}")
        if d:
            allowed.append(t)

    if not allowed:
        typer.echo("[!] no targets in scope; aborting")
        raise typer.Exit(code=2)

    store.audit(actor="cli", action="scan.start", target=",".join(allowed),
                detail={"dry_run": dry_run, "yes": yes, "count": len(allowed)})
    typer.echo(f"[i] {len(allowed)} target(s) in scope. No modules registered yet (phase 0).")
    store.close()


if __name__ == "__main__":
    app()
