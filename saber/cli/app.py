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
    ScopeExpansionError,
    ScopeGate,
    load_config,
)
from ..core.registry import registry

app = typer.Typer(
    name="saber",
    help="Saber — active pentesting orchestration toolkit. AUTHORIZED USE ONLY.",
    no_args_is_help=True,
)

# Plugin discovery: every module in saber/plugins is imported so it registers
# itself. This used to be a hand-maintained _MODULES list — adding a plugin
# without editing that list left it silently unavailable while its own tests
# (which import the module directly) still passed. Discovery removes that trap.
_PLUGIN_PACKAGE = "saber.plugins"


def _discover_modules() -> list[str]:
    """Importable module names inside saber.plugins, sorted, stable."""
    import pkgutil

    import saber.plugins as pkg

    names = []
    for info in pkgutil.iter_modules(pkg.__path__):
        if info.name.startswith("_"):
            continue
        names.append(f"{_PLUGIN_PACKAGE}.{info.name}")
    return sorted(names)


_MODULES = _discover_modules()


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


def _apply_tool_policy(cfg: "GuardrailConfig") -> None:
    """Install the engagement's binary verification policy for this scan."""
    from ..core.binary import configure_tools_policy

    configure_tools_policy(verify=cfg.tools_verify, lock_path=cfg.tools_lock_path)


def _is_path_target(target: str) -> bool:
    """True when a CLI target is a filesystem artifact (a capture file or a
    directory of captures) rather than a network host.

    Only consulted for modules that declare ``accepts_capture_paths``. A
    missing path still looks like a capture when it ends in ``.sh`` or
    ``.sh.enc`` so the module can report "capture file not found" instead of
    the CLI silently host-resolving a filename.
    """
    t = (target or "").strip()
    if not t or "://" in t:
        return False
    return Path(t).exists() or t.lower().endswith((".sh", ".sh.enc"))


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
    max_hosts: int | None = typer.Option(
        None,
        help="Cap on hosts a single CIDR may expand into "
        "(default: guardrails.scan.max_expand_hosts)",
    ),
) -> None:
    """Run active modules against targets (scope-gated)."""
    _load_modules()
    gate = ScopeGate(Scope.from_file(scope_file))
    cfg = load_config(config_file) if config_file.exists() else load_config()
    _apply_tool_policy(cfg)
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

    typer.echo(f"saber {__version__} - guardrail warnings:")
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

    try:
        targets = ScopeGate.expand_targets(
            targets, max_hosts=max_hosts if max_hosts is not None
            else cfg.max_expand_hosts,
        )
    except ScopeExpansionError as exc:
        typer.echo(f"[x] {exc}")
        raise typer.Exit(code=2) from exc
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


# --------------------------------------------------------------------- tools --
tools_app = typer.Typer(help="Bundled-tool integrity (checksum lock).",
                        no_args_is_help=True)
app.add_typer(tools_app, name="tools")


def _tools_dir() -> Path:
    from ..core.binary import TOOLS_DIR

    return TOOLS_DIR


@tools_app.command("lock")
def tools_lock(
    lock: Path | None = typer.Option(None, help="Lock file path (default: tools.lock.json)"),
    min_bytes: int = typer.Option(4096, help="Ignore files smaller than this"),
) -> None:
    """Hash bundled executables and Python scripts into the lock file."""
    from ..core import tools_lock as tl

    tdir = _tools_dir()
    if not tdir.exists():
        typer.echo(f"[x] tools directory not found: {tdir}")
        raise typer.Exit(code=1)
    entries = tl.scan_tools(tdir, min_bytes=min_bytes)
    if not entries:
        typer.echo("[!] no candidate tool files found; nothing locked")
        raise typer.Exit(code=1)
    path = tl.write_lock(entries, lock or tdir.parent / tl.LOCK_FILENAME, tdir)
    typer.echo(f"[+] locked {len(entries)} file(s) -> {path}")
    typer.echo("[i] commit this file; `saber tools verify` checks against it")


@tools_app.command("verify")
def tools_verify(
    lock: Path | None = typer.Option(None, help="Lock file path"),
    strict: bool = typer.Option(
        False, help="Also fail on bundled tool files missing from the lock"
    ),
) -> None:
    """Check bundled executables and Python scripts against the lock."""
    from ..core import tools_lock as tl

    tdir = _tools_dir()
    lock_path = lock or tdir.parent / tl.LOCK_FILENAME
    if not lock_path.exists():
        typer.echo(f"[x] no lock file at {lock_path} - run `saber tools lock` first")
        raise typer.Exit(code=1)
    entries = tl.load_lock(lock_path, tdir)
    bad = 0
    for rel, expected in sorted(entries.items()):
        path = tdir / rel
        if not path.exists():
            typer.echo(f"  [x] {rel}: listed in lock but missing on disk")
            bad += 1
            continue
        try:
            actual = tl.sha256_file(path)
        except OSError as exc:
            typer.echo(f"  [x] {rel}: cannot hash ({exc})")
            bad += 1
            continue
        if actual.lower() == expected.lower():
            typer.echo(f"  [+] {rel}")
        else:
            typer.echo(f"  [x] {rel}: sha256 mismatch")
            bad += 1
    if strict:
        for rel in sorted(set(tl.scan_tools(tdir)) - set(entries)):
            typer.echo(f"  [!] {rel}: not locked")
            bad += 1
    typer.echo(
        f"[i] {len(entries)} locked, {bad} problem(s)"
        + (" - MISMATCH IS A STOP SIGN" if bad else " - all clean")
    )
    if bad:
        raise typer.Exit(code=1)


# -------------------------------------------------------------------- doctor --
@app.command()
def doctor(
    scope_file: Path = typer.Option(Path("scope.yaml"), help="Scope file to check"),
    config_file: Path = typer.Option(Path("saber.yaml"), help="Config file to check"),
    db: Path = typer.Option(Path("saber.db"), help="Evidence DB to check"),
) -> None:
    """Check this machine's readiness before an engagement (sends no traffic)."""
    import platform
    import shutil
    import sys

    from ..core import tools_lock as tl
    from ..core.redact import is_local_endpoint
    from ..core.securefile import file_is_private

    fails = 0

    def line(status: str, text: str) -> None:
        nonlocal fails
        if status == "FAIL":
            fails += 1
        typer.echo(f"  [{status}] {text}")

    typer.echo(f"saber {__version__} — doctor\n")

    typer.echo("runtime")
    line("OK" if sys.version_info >= (3, 10) else "FAIL",
         f"python {platform.python_version()} on {platform.platform()}")
    for mod, why in (("typer", "CLI"), ("yaml", "scope/config"),
                     ("pymetasploit3", "exploit module"),
                     ("websocket_client", "cdpcapture")):
        try:
            __import__(mod)
            line("OK", f"dependency {mod} ({why})")
        except ImportError:
            line("WARN", f"dependency {mod} missing — {why} will not work")

    typer.echo("\nconfig")
    cfg = load_config(config_file) if config_file.exists() else load_config()
    line("OK" if config_file.exists() else "WARN",
         f"config {config_file}" if config_file.exists()
         else "defaults only (no saber.yaml)")
    line("OK", f"CIDR expand cap: {cfg.max_expand_hosts:,} hosts per run")
    line("OK" if cfg.tools_verify != "off" else "WARN",
         f"bundled-tool checksum policy: {cfg.tools_verify}")
    line("OK" if cfg.audit_enabled else "FAIL",
         f"audit log {'enabled' if cfg.audit_enabled else 'DISABLED'}")
    for w in cfg.warnings():
        line("WARN", w)

    typer.echo("\nscope")
    if scope_file.exists():
        try:
            sc = Scope.from_file(scope_file)
            line("OK", f"{scope_file}: {len(sc.allow)} allow, {len(sc.deny)} deny")
            if not sc.allow:
                line("WARN", "allow list is empty - every target will be refused")
        except Exception as exc:  # noqa: BLE001 - the operator needs the message
            line("FAIL", f"{scope_file} unreadable: {exc}")
    else:
        line("WARN", f"no scope file at {scope_file} - scans will refuse every target")

    typer.echo("\ntools")
    tdir = _tools_dir()
    if tdir.exists():
        bins = tl.scan_tools(tdir)
        size = sum(f.stat().st_size for f in tdir.rglob("*") if f.is_file())
        line("OK", f"{tdir} - {len(bins)} locked candidates, {size / 1048576:.0f} MB")
        lock_path = tdir.parent / tl.LOCK_FILENAME
        if lock_path.exists():
            try:
                lock = tl.load_lock(lock_path, tdir)
            except ValueError as exc:
                lock = {}
                line("FAIL", str(exc))
            mismatch = 0
            for rel, expected in lock.items():
                path = tdir / rel
                try:
                    if path.exists() and tl.sha256_file(path).lower() != expected.lower():
                        mismatch += 1
                except OSError:
                    mismatch += 1
            unlocked = len(set(bins) - set(lock))
            line("FAIL" if mismatch else "OK",
                 f"lock: {len(lock)} pinned, {mismatch} mismatch, "
                 f"{unlocked} unlocked tool file(s)")
            if unlocked and not mismatch:
                line("WARN", "some bundled tool files are unpinned - run `saber tools lock`")
        else:
            line("WARN", f"no {tl.LOCK_FILENAME} - bundled tool files unverified")
    else:
        line("WARN", f"no tools directory at {tdir} (PATH binaries will be used)")
    for name in ("nmap", "nikto", "gobuster", "sqlmap", "hydra", "tshark"):
        found = shutil.which(name)
        line("OK" if found else "WARN", f"{name}: {found or 'not on PATH'}")

    typer.echo("\nevidence")
    if db.exists():
        private = file_is_private(db)
        line("OK", f"{db} ({db.stat().st_size:,} bytes)")
        if __import__("os").name != "posix":
            line("OK", "db permissions: per-user ACL (Windows default)")
        else:
            line("OK" if private else "WARN",
                 "db permissions " + ("owner-only" if private
                                      else "group/world readable"))
    else:
        line("OK", f"{db} not created yet (first run creates it)")

    typer.echo("\nllm / egress")
    local = is_local_endpoint(cfg.llm_base_url)
    line("OK" if (local or cfg.llm_allow_remote) else "WARN",
         f"{cfg.llm_base_url} ({'loopback' if local else 'REMOTE'})")
    if not local and not cfg.llm_allow_remote:
        line("WARN", "remote endpoint without llm_allow_remote - triage will refuse")
    line("OK" if (local or cfg.llm_redact_remote) else "WARN",
         f"remote prompt redaction: {'on' if cfg.llm_redact_remote else 'OFF'}")

    typer.echo("\ncaptures")
    if cfg.cdpcapture_outdir:
        line("OK", f"outdir {cfg.cdpcapture_outdir}")
        line("OK", "encryption " + ("on" if cfg.cdpcapture_encrypt
                                    else "off (files written 0600)"))
    else:
        line("WARN", "cdpcapture outdir empty - the module fail-closes by design")

    typer.echo("\nmodules")
    _load_modules()
    names = registry.names()
    risky = [n for n in names
             if getattr(registry.get(n), "risk_level", "") == "exploit"]
    line("OK" if names else "FAIL", f"{len(names)} plugins registered")
    line("OK", f"exploit-class modules: {', '.join(risky) or '-'}")

    typer.echo("")
    if fails:
        typer.echo(f"[x] {fails} blocking problem(s) - fix before an engagement")
        raise typer.Exit(code=1)
    typer.echo("[+] no blocking problems")



def main() -> None:
    """Console-script entry point (`saber` after `pip install -e .`)."""
    app()


if __name__ == "__main__":
    main()
