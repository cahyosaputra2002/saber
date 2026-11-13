"""Deepdiver plugin -- JS bundle trust-map extraction (Fase 2a: collector).

The doktrin's winning vector class (Issue 585135317, delivery.wing.com) was
found by reading ONE bundle the page serves anyway: a public route with no
gate (`/check`), a widget state machine, and a hidden PII sink (a 0x0
`name=hiddenFrame` iframe + a silent Salesforce Web-to-Lead POST). That
research is manual and repeatable -- this module automates it in stages.

Stage 2a (this file) collects the material:

- one GET of the page (whichever in-scope URL the operator points at), then
- one GET per in-scope `<script src>` -- the same requests a browser
  visiting the page would issue, nothing more.

Out-of-scope script hosts, inline scripts and non-http srcs (data:/blob:)
are skipped, and every one of those decisions rides the audit log. Every
fetch passes the scope gate first; dry_run audits intent and sends
nothing. Bodies stay in memory for the extraction stages; what lands in
the evidence store are PROVENANCE POINTERS -- url, sha256, size -- not
content. `bundle.collected` is therefore research intel, never a finding:
per docs/DOKTRIN-HUNTING.md the 3-Gate evaluation decides what becomes a
report, and the collector has no opinion on that.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin


@dataclass
class Bundle:
    """A collected JS bundle: provenance + content digest.

    The body lives in memory for the extraction stages; persistence and
    evidence carry pointers (url, sha256, size) only. A bundle is a public
    asset, but findings must not duplicate megabytes of minified code."""

    url: str
    status: int
    sha256: str
    size: int
    body: str


class _ScriptCollector(HTMLParser):
    """Collect `<script src=...>` references; inline scripts are ignored."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        for name, value in attrs:
            if name.lower() == "src" and value:
                self.srcs.append(value)


class DeepdiverPlugin(SaberPlugin):
    """Collects in-scope JS bundles for trust-map extraction.

    risk_level is `passive`: GETs only. `http` is injected so tests never
    touch the wire; `max_bundles` bounds per-target collection so a
    script-heavy page cannot turn a passive audit into a crawl."""

    name = "deepdiver"
    risk_level = "passive"

    _UNSET = object()

    def __init__(
        self,
        timeout_sec: Any = _UNSET,
        http: HttpProvider | None = None,
        max_bundles: int = 8,
    ) -> None:
        """`timeout_sec` falls back to GuardrailConfig.deepdiver_timeout_sec
        unless set here (bundle bodies can be megabytes, hence 30s)."""
        self._explicit = timeout_sec is not self._UNSET
        self.timeout_sec = 30 if timeout_sec is self._UNSET else int(timeout_sec)
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.max_bundles = max_bundles

    # -- helpers ------------------------------------------------------

    @staticmethod
    def _normalize(target: str) -> str:
        """deepdiver wants page URLs; a bare host gets an https:// prefix."""
        if "://" in target:
            return target
        return f"https://{target}"

    @staticmethod
    def _sha256(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    @staticmethod
    def _label(url: str) -> str:
        """Short label for finding titles: the bundle file name."""
        tail = urlsplit(url).path.rsplit("/", 1)[-1]
        return tail if tail else url

    def _record(
        self,
        ctx: ModuleContext,
        target: str,
        severity: str,
        title: str,
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=target,
                severity=severity,
                title=title,
                evidence=evidence,
            )
        )
        return evidence

    # -- run ----------------------------------------------------------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.deepdiver_timeout_sec
        results: list[dict[str, Any]] = []
        for target in targets:
            res = self._run_one(ctx, target)
            if res is not None:
                results.append(res)
        return {"module": self.name, "results": results}

    def _run_one(self, ctx: ModuleContext, target: str) -> dict[str, Any] | None:
        decision = ctx.scope.check(target)
        if not decision.allowed:
            ctx.evidence.audit(
                actor=self.name,
                action="target.skipped",
                target=target,
                detail={"reason": decision.reason},
            )
            return None

        url = self._normalize(target)
        if ctx.dry_run:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.dry_run",
                target=target,
                detail={
                    "url": url,
                    "would_send": "GET page + one GET per in-scope script src",
                    "requests": "1 + in-scope scripts",
                    "max_bundles": self.max_bundles,
                    "note": "passive collection: the same GETs a browser issues",
                },
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "dry_run": True,
                "requests": 0,
            }

        ctx.evidence.audit(
            actor=self.name,
            action="deepdiver.start",
            target=target,
            detail={
                "url": url,
                "timeout_sec": self.timeout_sec,
                "max_bundles": self.max_bundles,
            },
        )
        try:
            resp = self.http.get(
                url, timeout=float(self.timeout_sec), follow_redirects=True
            )
        except Exception as exc:  # a flaky provider must not kill the run
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.probe_failed",
                target=target,
                detail={"url": url, "error": str(exc)},
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "error": str(exc),
                "requests": 0,
            }
        if resp.status == 0:
            ctx.evidence.audit(
                actor=self.name,
                action="deepdiver.probe_failed",
                target=target,
                detail={"url": url, "error": resp.error},
            )
            return {
                "target": target,
                "url": url,
                "bundles": [],
                "bundle_errors": [],
                "findings": [],
                "error": resp.error or "unreachable",
                "requests": 0,
            }

        base = resp.url or url
        collector = _ScriptCollector()
        collector.feed(resp.body or "")
        bundles, bundle_errors = self._collect_bundles(
            ctx, target, base, collector.srcs
        )

        findings: list[dict[str, Any]] = []
        for bundle in bundles:
            findings.append(
                self._record(
                    ctx,
                    target,
                    "info",
                    f"js bundle collected: {self._label(bundle.url)}",
                    {
                        "family": "bundle.collected",
                        "url": bundle.url,
                        "sha256": bundle.sha256,
                        "size": bundle.size,
                        "status": bundle.status,
                        "note": "provenance pointer; content analysed in-memory",
                    },
                )
            )
        requests = 1 + len(bundles)
        ctx.evidence.audit(
            actor=self.name,
            action="deepdiver.done",
            target=target,
            detail={
                "url": base,
                "status": resp.status,
                "scripts": len(collector.srcs),
                "bundles": len(bundles),
                "requests": requests,
            },
        )
        return {
            "target": target,
            "url": base,
            "status": resp.status,
            "bundles": [
                {
                    "url": b.url,
                    "sha256": b.sha256,
                    "size": b.size,
                    "status": b.status,
                }
                for b in bundles
            ],
            "bundle_errors": bundle_errors,
            "findings": findings,
            "requests": requests,
        }

    def _collect_bundles(
        self,
        ctx: ModuleContext,
        target: str,
        base: str,
        srcs: list[str],
    ) -> tuple[list[Bundle], list[dict[str, Any]]]:
        """Fetch each in-scope, http(s) script src up to the per-target cap.

        Skips are audited individually so the collection is reviewable: an
        operator can see exactly which third-party hosts were left out and
        why. A failed bundle fetch is recorded and does not stop the rest."""
        bundles: list[Bundle] = []
        bundle_errors: list[dict[str, Any]] = []
        for src in srcs:
            abs_url = urljoin(base, src)
            scheme = urlsplit(abs_url).scheme.lower()
            if scheme not in ("http", "https"):
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_unsupported",
                    target=target,
                    detail={"src": src, "scheme": scheme or "relative-unresolvable"},
                )
                continue
            bdecision = ctx.scope.check(abs_url)
            if not bdecision.allowed:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_out_of_scope",
                    target=target,
                    detail={"url": abs_url, "reason": bdecision.reason},
                )
                continue
            if len(bundles) >= self.max_bundles:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_limit",
                    target=target,
                    detail={
                        "max_bundles": self.max_bundles,
                        "reason": "per-target cap; remaining srcs not fetched",
                    },
                )
                break
            try:
                bresp = self.http.get(
                    abs_url, timeout=float(self.timeout_sec), follow_redirects=True
                )
            except Exception as exc:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_fetch_failed",
                    target=target,
                    detail={"url": abs_url, "error": str(exc)},
                )
                bundle_errors.append({"url": abs_url, "error": str(exc)})
                continue
            if bresp.status == 0:
                ctx.evidence.audit(
                    actor=self.name,
                    action="deepdiver.bundle_fetch_failed",
                    target=target,
                    detail={"url": abs_url, "error": bresp.error},
                )
                bundle_errors.append(
                    {"url": abs_url, "error": bresp.error or "unreachable"}
                )
                continue
            body = bresp.body or ""
            bundles.append(
                Bundle(
                    url=abs_url,
                    status=bresp.status,
                    sha256=self._sha256(body),
                    size=len(body),
                    body=body,
                )
            )
        return bundles, bundle_errors
