"""Saber CLI entrypoint."""

from __future__ import annotations

import importlib
from pathlib import Path

import typer

from .. import __version__
from ..core import (
    EvidenceStore,
    GuardrailConfig,
    ModuleContext,
    Scope,
    ScopeGate,
    load_config,
)
from ..core.registry import registry

app = typer.Typer(
    name="saber",
    help="Saber — active pentesting orchestration toolkit. AUTHORIZED USE ONLY.",
    no_args_is_help=True,
)

_MODULES = [
    # phase 1-4 (foundation)
    "saber.plugins.recon",
    "saber.plugins.vulnscan",
    "saber.plugins.exploit",
    "saber.plugins.triage",
    # tool integrations
    "saber.plugins.nmap",
    "saber.plugins.nikto",
    "saber.plugins.gobuster",
    "saber.plugins.webexplore",
    "saber.plugins.xray",
    "saber.plugins.ghrecon",
    "saber.plugins.sqlmap",
    "saber.plugins.capture",
    "saber.plugins.mimikatz",
    "saber.plugins.burp",
    "saber.plugins.routeros",
    "saber.plugins.rdns",
    "saber.plugins.ctlogs",
    "saber.plugins.probe",
    "saber.plugins.hydra",
    "saber.plugins.php2shell",
    "saber.plugins.php2shell_defend",
    "saber.plugins.wpauth",
    "saber.plugins.wpa",
    "saber.plugins.hashcrack",
    "saber.plugins.webverify",
    "saber.plugins.frameaudit",
    "saber.plugins.deepdiver",
    "saber.plugins.wireless",
    "saber.plugins.accesscontrol",
    "saber.plugins.programheader",
    "saber.plugins.crossaccount",
    "saber.plugins.sessionrpc",
    "saber.plugins.cdpcapture",
]


def _load_modules() -> None:
    """Import plugin modules so they register themselves."""
    for mod in _MODULES:
        importlib.import_module(mod)


@app.command()
def init(
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Scope file to create"),
) -> None:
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
    typer.echo(
        f"[{status}] {decision.target} resolved={decision.resolved} — {decision.reason}"
    )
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


def _is_path_target(target: str) -> bool:
    """True when a CLI target is a filesystem artifact (a capture file or a
    directory of captures) rather than a network host.

    Only consulted for modules that declare ``accepts_capture_paths``. A
    missing path still looks like a capture when it ends in ``.sh`` so the
    module can report "capture file not found" instead of the CLI silently
    host-resolving a filename.
    """
    t = (target or "").strip()
    if not t or "://" in t:
        return False
    return Path(t).exists() or t.lower().endswith(".sh")


def _notify_after_scan(store: "EvidenceStore", cfg: "GuardrailConfig") -> None:
    """Opt-in Telegram ping for findings at/above notify_min_severity.

    Plumbing only: a notification problem must never fail the scan that
    produced the findings — failures are echoed and the next run retries
    (a failed send is not marked as notified in the dedupe gate).
    """
    from ..core.notify import TelegramNotifier, notify_critical_findings

    if not cfg.notify_telegram:
        return
    notifier = TelegramNotifier(
        bot_token_env=cfg.notify_bot_token_env, chat_id_env=cfg.notify_chat_id_env
    )
    try:
        results = notify_critical_findings(store, cfg.notify_min_severity, notifier)
    except Exception as exc:
        typer.echo(f"    [!] notify: unexpected error ({type(exc).__name__})")
        return
    for r in results:
        if r.get("ok"):
            typer.echo(f"    [telegram] notified: {r['key']}")
        else:
            typer.echo(f"    [!] notify failed: {r.get('error', '?')}")


@app.command()
def scan(
    targets: list[str] = typer.Argument(..., help="Targets to test"),
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Engagement scope file"),
    config_file: Path = typer.Option(Path("saber.yaml"), help="Config file (optional)"),
    db: Path = typer.Option(
        Path("saber.db"), help="Evidence database — findings + audit log"
    ),
    modules: str = typer.Option("recon", help="Comma-separated module names to run"),
    dry_run: bool | None = typer.Option(
        None,
        "--dry-run/--no-dry-run",
        help="Report actions without sending traffic (default: config "
        "guardrails.exploit.dry_run_default, which ships True)",
    ),
    yes: bool = typer.Option(
        False, help="Auto-confirm every exploit this session (SOFT guardrail)"
    ),
) -> None:
    """Run active modules against targets (scope-gated)."""
    _load_modules()
    gate = ScopeGate(Scope.from_file(scope_file))
    cfg = load_config(config_file) if config_file.exists() else load_config()
    # An explicit flag wins; otherwise the engagement config decides. The
    # config field exists specifically so a plain `saber scan` plans instead
    # of touching the wire — honoring it is a compliance contract, not a
    # nicety (engagement configs state "scan default: nol traffic").
    if dry_run is None:
        dry_run = cfg.dry_run_default
    store = EvidenceStore(db, enabled=cfg.audit_enabled)
    ctx = ModuleContext(
        scope=gate,
        evidence=store,
        config=cfg,
        dry_run=dry_run,
        yes_mode=yes or cfg.yes_mode,
    )

    typer.echo(f"saber {__version__} — guardrail warnings:")
    for w in cfg.warnings():
        typer.echo(f"  [!] {w}")

    # Expand CIDR targets into individual hosts first, so scanning
    # 10.10.14.0/24 hits every box, not just the network address.
    requested = [m.strip() for m in modules.split(",") if m.strip()]
    unknown = [m for m in requested if not registry.get(m)]
    if unknown:
        typer.echo(f"[!] unknown module(s): {', '.join(unknown)}")
        typer.echo(f"[i] available: {', '.join(registry.names())}")
        raise typer.Exit(code=2)
    # A module may declare that it consumes FILESYSTEM targets (capture files /
    # a directory of them). Such a target is passed through without a host
    # scope check, because the only meaningful boundary is the URL inside the
    # capture — and the module gates that itself, per capture. Nothing else is
    # relaxed: every host target still goes through the gate below.
    accepts_paths = any(
        getattr(registry.get(m), "accepts_capture_paths", False) for m in requested
    )

    targets = ScopeGate.expand_targets(targets)
    allowed: list[str] = []
    for t in targets:
        if accepts_paths and _is_path_target(t):
            typer.echo(f"  [+] {t}: filesystem target (module gates each capture URL)")
            allowed.append(t)
            continue
        d = gate.check(t)
        typer.echo(f"  [{'+' if d else 'x'}] {d.target}: {d.reason}")
        if d:
            allowed.append(t)

    if not allowed:
        typer.echo("[!] no targets in scope; aborting")
        raise typer.Exit(code=2)

    store.audit(
        actor="cli",
        action="scan.start",
        target=",".join(allowed),
        detail={"dry_run": dry_run, "yes": yes, "count": len(allowed)},
    )

    confirmed = dry_run or yes or cfg.yes_mode
    for name in requested:
        plugin = registry.get(name)
        if plugin and plugin.risk_level == "exploit" and not confirmed:
            typer.echo(
                f"[!] {name} is an exploit module — it can break the "
                f"target (lockouts, data changes)."
            )
            if not typer.confirm(
                f"Run {name} against {len(allowed)} in-scope target(s)?", default=False
            ):
                typer.echo(f"    [i] skipping {name} (not confirmed)")
                continue
            confirmed = True
        typer.echo(f"[+] running module: {name}")
        try:
            out = registry.run(name, allowed, ctx)
        except RuntimeError as exc:
            # Guardrail stops (missing credential/identity, exhausted budget)
            # are outcomes the operator must read, not tracebacks. The module
            # has already written the reason to the audit log.
            typer.echo(f"    [stopped] {exc}")
            continue
        if out.get("refused"):
            # A refusal is a result, not a failure: the module declined to
            # produce a verdict because the evidence for one was missing.
            typer.echo(f"    [refused] {out['refused']}")
        if out.get("error"):
            typer.echo(f"    [!] {out['error']}")
        if not out.get("results") and not out.get("error"):
            typer.echo(
                f"    [i] no work configured for {name} "
                f"(register modules/options in your saber config)"
            )
        for res in out.get("results", []):
            if "open_ports" in res:  # recon
                typer.echo(
                    f"    {res['target']}: ports={res['open_ports']}"
                    f" services={res.get('services', {})}"
                    f" subdomains={len(res.get('subdomains', []))}"
                )
            elif "ct_hosts" in res:  # ctlogs
                typer.echo(
                    f"    {res['target']}: ct_hosts={res['ct_hosts']}"
                    f" resolvable={res.get('resolvable', 0)}"
                    f" status={res.get('status', '?')}"
                )
            elif "classification" in res and "mode" in res:  # sessionrpc
                summary = res["classification"].get("summary") or "no signal"
                typer.echo(
                    f"    {res['capture']} [{res['mode']}]: {res['method']}"
                    f" {res['url']} -> status={res['status']}"
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
                if not res.get("dry_run"):
                    typer.echo(f"      {summary}")
            elif "cookie_source" in res:  # cdpcapture
                typer.echo(
                    f"    {res['capture']}: {res['method']} {res['url']}"
                    f" -> status={res['status']}"
                    f" cookies={res['cookie_source']}"
                )
                typer.echo(f"      capture file: {res['file']}")
            elif "page" in res and res.get("dry_run"):  # cdpcapture plan
                typer.echo(f"    [plan] browse {res['page']} (harvest + capture)")
            elif "bundles" in res:  # deepdiver
                typer.echo(
                    f"    {res['target']}: bundles={len(res['bundles'])}"
                    f" requests={res.get('requests', '?')}"
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
                if res.get("error"):
                    typer.echo(f"      [!] {res['error']}")
                for err in res.get("bundle_errors") or []:
                    typer.echo(f"      [bundle error] {err['url']}: {err['error']}")
                for f in res["findings"]:
                    sev = str(f.get("severity", "info")).upper()
                    typer.echo(f"      [{sev}] {f.get('title', 'finding')}")
            elif "would_request" in res:  # crossaccount dry-run plan
                typer.echo(f"    [plan] {res['target']}:")
                for step in res["would_request"]:
                    typer.echo(f"      - {step}")
            elif "status_owner" in res:  # crossaccount
                typer.echo(
                    f"    {res['target']}: verdict={res.get('verdict', '?')}"
                    f" owner={res.get('status_owner')}"
                    f" second={res.get('status_second')}"
                    f" anon={res.get('anonymous_status')}"
                    f" findings={len(res.get('findings') or [])}"
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
                for f in res.get("findings") or []:
                    sev = str(f.get("severity", "info")).upper()
                    typer.echo(f"      [{sev}] {f.get('title', 'finding')}")
            elif "status" in res:  # probe
                redirect = f" -> {res['final_url']}" if res.get("redirected") else ""
                kind = f":{res['auth_kind']}" if res.get("auth_kind") else ""
                typer.echo(
                    f"    {res['target']}: status={res['status']}"
                    f" verdict={res.get('verdict') or '?'}{kind}"
                    f" server={res.get('server') or '?'}"
                    f" tech={res.get('tech') or []}"
                    f"{redirect}"
                    + (" [down]" if res.get("down") else "")
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
            elif (
                "classification" in res and "framing" in res["classification"]
            ):  # frameaudit
                cl = res["classification"]
                typer.echo(
                    f"    {res['target']}: framing={cl.get('framing', '?')}"
                    f" referrer={cl.get('referrer_policy', '?')}"
                    f" cookies={cl.get('cookie_count', 0)}"
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
                if res.get("error"):
                    typer.echo(f"      [!] {res['error']}")
                for f in res["findings"]:
                    sev = str(f.get("severity", "info")).upper()
                    typer.echo(f"      [{sev}] {f.get('title', 'finding')}")
            elif "findings" in res and isinstance(res["findings"], list):
                typer.echo(
                    f"    {res['target']}: {len(res['findings'])} finding(s)"
                    + (" [dry-run]" if res.get("dry_run") else "")
                )
                for f in res["findings"]:
                    label = f.get("name") or f.get("title") or "finding"
                    extra = (
                        f" ({f['template_id']}) @ {f['matched_at']}"
                        if "template_id" in f
                        else ""
                    )
                    sev = str(f.get("severity", "info")).upper()
                    typer.echo(f"      [{sev}] {label}{extra}")
            elif "ranked" in res:  # triage
                ranked = res["ranked"]
                typer.echo(
                    f"    {res['target']}: {len(ranked)} ranked"
                    f" [{res.get('source', '?')}]"
                )
                for row in ranked[:10]:
                    typer.echo(
                        f"      #{row['rank']} [{row['priority'].upper()}]"
                        f" finding={row['finding_id']}"
                        f" — {row['rationale']}"
                    )
                cands = res.get("candidates") or []
                if cands:
                    typer.echo(
                        f"    {res['target']}: {len(cands)} candidate(s)"
                        " downgraded by the policy-class gate (Doktrin 3-Gate G1)"
                    )
                    for row in cands[:10]:
                        typer.echo(
                            f"      [{row['policy_class']}]"
                            f" finding={row['finding_id']}"
                            f" — {row['rationale']}"
                        )
            elif "job_id" in res:  # exploit
                typer.echo(
                    f"    {res['target']}: module={res['module']}"
                    f" job={res['job_id']}"
                    f" sessions={res['sessions']}"
                )
                if res.get("error"):
                    typer.echo(f"      [!] {res['error']}")
            else:
                typer.echo(f"    {res}")
    _notify_after_scan(store, ctx.config)
    store.close()


@app.command()
def report(
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Engagement scope file"),
    outdir: Path = typer.Option(Path("reports"), help="Directory to write report into"),
    name: str = typer.Option(
        "report", help="Output file stem (report.md / report.json)"
    ),
    db: Path = typer.Option(Path("saber.db"), help="Evidence database"),
    style: str = typer.Option("standard", help="Report style: standard | flowaudit"),
    prev: Path = typer.Option(
        None, help="Previous run's report.json — flowaudit rerun diff + health trend"
    ),
) -> None:
    """Generate the engagement report (Markdown + JSON) from recorded evidence.

    `--style flowaudit` renders the client-facing audit format (verdict ->
    P0/P1/P2 backlog -> remediasi -> rerun diff -> health score) instead of
    the operator-facing detail report. Pass `--prev <old>/report.json` from
    the previous run to produce the closing diff.
    """
    import json as _json

    from ..core.report import (
        build_report,
        render_flowaudit,
        render_json,
        render_markdown,
        write_report,
    )

    if style not in ("standard", "flowaudit"):
        typer.echo(f"[!] unknown style: {style} (standard | flowaudit)")
        raise typer.Exit(code=2)
    if not db.exists():
        typer.echo(f"[!] evidence database not found: {db} — run `saber scan` first")
        raise typer.Exit(code=2)

    store = EvidenceStore(db)
    scope = Scope.from_file(scope_file) if scope_file.exists() else None
    rep = build_report(
        store,
        scope=scope,
        meta={"tool": "saber", "version": __version__, "database": str(db)},
    )
    store.close()

    if style == "flowaudit":
        prev_rep = None
        if prev:
            if not prev.exists():
                typer.echo(f"[!] previous report not found: {prev}")
                raise typer.Exit(code=2)
            prev_rep = _json.loads(prev.read_text(encoding="utf-8"))
        outdir.mkdir(parents=True, exist_ok=True)
        md = outdir / f"{name}_flowaudit.md"
        js = outdir / f"{name}.json"
        md.write_text(render_flowaudit(rep, prev=prev_rep), encoding="utf-8")
        # JSON of THIS run is still written: it is the --prev for the next run.
        js.write_text(render_json(rep), encoding="utf-8")
        typer.echo(f"[+] wrote {md}")
        typer.echo(f"[+] wrote {js}")
        typer.echo(
            f"[i] {rep['summary']['findings']} finding(s) across"
            f" {rep['summary']['targets']} target(s)"
        )
        # headline preview: verdict + health score
        text = render_flowaudit(rep, prev=prev_rep)
        verdict = next((l for l in text.splitlines() if l.startswith("**")), "")
        typer.echo("\n" + verdict)
        return

    paths = write_report(rep, outdir, name)
    typer.echo(f"[+] wrote {paths['markdown']}")
    typer.echo(f"[+] wrote {paths['json']}")
    typer.echo(
        f"[i] {rep['summary']['findings']} finding(s) across"
        f" {rep['summary']['targets']} target(s)"
    )

    # stdout preview so an operator sees the headline without opening the file.
    typer.echo("\n" + render_markdown(rep).split("## Engagement scope")[0].rstrip())


if __name__ == "__main__":
    app()
