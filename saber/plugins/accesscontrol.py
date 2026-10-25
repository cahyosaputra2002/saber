"""Accesscontrol plugin - authorization/IDOR audit for web targets.

Missing access control (OWASP A01) is the most common class of bug in
government web apps: an authenticated user reads another user's record by
changing one number in the URL, or an admin page answers with no login at
all. This plugin tests exactly those three failures, from the OUTSIDE,
with a single low-privilege account the operator owns:

1. unauthenticated_access - the resource URL is fetched WITHOUT the
   session cookie. If it still returns the data, authentication is not
   enforced at all (critical).
2. idor_tamper - object references found in the URL (numeric path
   segments, numeric/UUID query values) are replaced with neighbors
   (id+1, id-1, ...) and re-fetched WITH the session cookie. A 200 whose
   JSON key set matches the honest response but whose content differs is
   another user's record: horizontal privilege escalation (high).
3. vertical_probe - admin paths from the config are requested with and
   without the session cookie, filtered through a soft-404 control (a
   random path) so a catch-all SPA route does not produce a false
   finding (high).

PoC discipline (matches bug-bounty rules that forbid exfiltration): we
never store another user's data values. Evidence carries only the URL we
requested, the status, a sha256-16 digest of the response, its length,
and the JSON key names. That is enough to prove the bug and nothing more.

The session cookie is read from an environment variable NAME configured
in modules.accesscontrol.session_cookie_env (default SABER_SESSION_COOKIE
 -  put only the name in config, never the value). Without a cookie the
plugin still runs: checks 1 and 3 stay meaningful, and check 2 then tests
unauthenticated reference tampering.

Targets are FULL URLs containing at least one object reference, e.g.
https://app.example.com/api/users/123/profile - pair this module with
webexplore (crawl) to collect candidate URLs first.

risk_level is "active": it sends GETs at the target, under a hard request
budget (max_requests). Rate is NOT brute force: two neighbors per
reference plus a handful of admin paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import string
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.net import NetworkProvider, RealNetwork
from ..core.plugin import ModuleContext, SaberPlugin

# Object reference patterns we understand. Two digits minimum so /year/2024
# style single-digit noise stays out; 5+ digits is very likely a row id.
_NUM_PATH_RE = re.compile(r"/(\d{2,})(?=[/?#]|$)")
_NUM_QUERY_RE = re.compile(r"[?&][^&=]*=(\d{2,})(?=&|$)")
_UUID_RE = re.compile(
    r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}"
    r"-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b")

# Admin route markers that count when a body looks privileged.
_ADMIN_MARKERS = ("admin", "administrator", "dashboard", "user list",
                  "manage users", "role", "permission", "akun", "pengguna")

_DEFAULT_ADMIN_PATHS = [
    "/admin", "/administrator", "/dashboard", "/manage", "/panel",
    "/api/admin", "/api/v1/admin", "/api/admin/users",
]

_CHECKS = ("unauthenticated_access", "idor_tamper", "vertical_probe")


def _digest(body: str) -> str:
    return hashlib.sha256(body.encode("utf-8", "ignore")).hexdigest()[:16]


def _structure(body: str) -> tuple[bool, list[str] | None, int]:
    """(is_json, sorted key names when JSON, length) - structure only."""
    try:
        data = json.loads(body)
    except ValueError:
        return False, None, len(body)
    keys: list[str] = []
    if isinstance(data, dict):
        keys = sorted(str(k) for k in data.keys())
    elif isinstance(data, list) and data and isinstance(data[0], dict):
        keys = sorted(str(k) for k in data[0].keys())
    return True, keys, len(body)


class AccesscontrolPlugin(SaberPlugin):
    name = "accesscontrol"
    risk_level = "active"

    _UNSET: Any = object()

    def __init__(self, timeout_sec: Any = _UNSET, max_requests: Any = _UNSET,
                 tamper_neighbors: Any = _UNSET,
                 admin_paths: Any = _UNSET,
                 session_cookie_env: Any = _UNSET,
                 http: HttpProvider | None = None,
                 net: NetworkProvider | None = None) -> None:
        self._explicit = not (timeout_sec is self._UNSET
                              and max_requests is self._UNSET
                              and tamper_neighbors is self._UNSET
                              and admin_paths is self._UNSET
                              and session_cookie_env is self._UNSET)
        self.timeout_sec = (20 if timeout_sec is self._UNSET
                            else int(timeout_sec))
        self.max_requests = (60 if max_requests is self._UNSET
                             else int(max_requests))
        self.tamper_neighbors = (2 if tamper_neighbors is self._UNSET
                                 else int(tamper_neighbors))
        self.admin_paths = (list(_DEFAULT_ADMIN_PATHS)
                            if admin_paths is self._UNSET
                            else list(admin_paths))
        self.session_cookie_env = ("SABER_SESSION_COOKIE"
                                   if session_cookie_env is self._UNSET
                                   else str(session_cookie_env))
        self.http: HttpProvider = http if http is not None else RealHttp()
        self.net: NetworkProvider = net if net is not None else RealNetwork()

    # ---------- helpers ----------

    def _cookie(self) -> str:
        return os.environ.get(self.session_cookie_env) or ""

    def _get(self, url: str, ctx: ModuleContext,
             with_cookie: bool = True) -> Any:
        """Budget-aware GET. Returns the response, or None when the budget
        is exhausted (the caller reports it, never silently)."""
        if self.max_requests <= 0:
            return None
        self.max_requests -= 1
        headers: dict[str, str] = {}
        if with_cookie:
            cookie = self._cookie()
            if cookie:
                headers["Cookie"] = cookie
        return self.http.get(url, headers=headers, timeout=self.timeout_sec)

    def _record(self, ctx: ModuleContext, target: str, severity: str,
                title: str, evidence: dict[str, Any]) -> dict[str, Any]:
        ctx.evidence.record_finding(Finding(
            module=self.name, target=target, severity=severity,
            title=title, evidence=evidence))
        return evidence

    @staticmethod
    def _references(url: str) -> list[tuple[str, str]]:
        """Object references in a URL: (kind, value).

        kind is 'path' for /<id> segments, 'query' for ?k=<id>, 'uuid' for
        UUID-shaped values anywhere. Duplicates collapse.
        """
        refs: list[tuple[str, str]] = []
        for m in _NUM_PATH_RE.finditer(url):
            refs.append(("path", m.group(1)))
        for m in _NUM_QUERY_RE.finditer(url):
            refs.append(("query", m.group(1)))
        for m in _UUID_RE.finditer(url):
            refs.append(("uuid", m.group(1)))
        seen: set[tuple[str, str]] = set()
        out: list[tuple[str, str]] = []
        for r in refs:
            if r not in seen:
                seen.add(r)
                out.append(r)
        return out

    @staticmethod
    def _replace(url: str, ref: tuple[str, str], new_value: str) -> str:
        kind, old = ref
        if kind == "path":
            return url.replace(f"/{old}", f"/{new_value}", 1)
        if kind == "uuid":
            return url.replace(old, new_value, 1)
        # query: replace the value of the first matching parameter
        return re.sub(rf"([?&][^&=]*=){re.escape(old)}(?=&|$)",
                      rf"\g<1>{new_value}", url, count=1)

    def _candidates(self, ref: tuple[str, str]) -> list[str]:
        kind, value = ref
        if kind == "uuid":
            # One random UUID: enough to prove the endpoint serves arbitrary
            # records without claiming a specific neighbor.
            return ["".join(random.choice(string.hexdigits.lower())
                            for _ in range(8))
                    + "-0000-0000-0000-000000000000"]
        try:
            n = int(value)
        except ValueError:
            return []
        out = []
        for d in (1, -1, 2, -2, 10, -10)[:self.tamper_neighbors * 2]:
            if n + d > 0:
                out.append(str(n + d))
        return out

    # ---------- checks ----------

    def _check_unauthenticated(self, url: str, target: str,
                               ctx: ModuleContext,
                               baseline: dict[str, Any] | None
                               ) -> tuple[str, list[dict[str, Any]]]:
        r = self._get(url, ctx, with_cookie=False)
        if r is None:
            return "budget", []
        if r.status == 0:
            ctx.evidence.audit(actor=self.name,
                               action="accesscontrol.probe_failed",
                               target=target, detail={"url": url,
                                                      "error": r.error})
            return "failed", []
        if r.status == 401 or r.status == 403:
            return "enforced", []   # good negative: auth gate works
        if r.status >= 400:
            return f"status:{r.status}", []
        is_json, keys, length = _structure(r.body or "")
        if r.status == 200 and baseline and baseline.get("is_json"):
            if is_json and keys == baseline.get("keys") and keys:
                ev = self._record(ctx, target, "critical",
                                  "accesscontrol: resource served without "
                                  "authentication (same JSON structure)",
                                  {"surface": "ac.unauthenticated",
                                   "url": url, "status": r.status,
                                   "json_keys": keys,
                                   "content_digest": _digest(r.body or "")})
                return "unauthenticated", [ev]
        if r.status == 200 and (is_json or length > 200):
            # Data-shaped response with no login at all: worth reporting as
            # critical even without an authed baseline to compare to.
            ev = self._record(ctx, target, "critical",
                              "accesscontrol: data returned without "
                              "authentication",
                              {"surface": "ac.unauthenticated",
                               "url": url, "status": r.status,
                               "is_json": is_json, "length": length,
                               "content_digest": _digest(r.body or "")})
            return "unauthenticated", [ev]
        return "no-data", []

    def _check_idor(self, url: str, target: str,
                    ctx: ModuleContext,
                    baseline: dict[str, Any] | None
                    ) -> tuple[str, list[dict[str, Any]]]:
        refs = self._references(url)
        if not refs:
            return "no-references", []
        findings: list[dict[str, Any]] = []
        found_any = False
        probed = 0
        for ref in refs:
            for cand in self._candidates(ref):
                probed += 1
                tampered = self._replace(url, ref, cand)
                r = self._get(tampered, ctx, with_cookie=True)
                if r is None:
                    return ("budget", findings) if findings else ("budget", [])
                if r.status == 0:
                    ctx.evidence.audit(actor=self.name,
                                       action="accesscontrol.probe_failed",
                                       target=target,
                                       detail={"url": tampered,
                                               "error": r.error})
                    continue
                if r.status != 200:
                    continue
                is_json, keys, length = _structure(r.body or "")
                if baseline and baseline.get("is_json"):
                    if not is_json or not keys:
                        continue
                    if keys == baseline.get("keys"):
                        # Same shape, different content = not our record.
                        digest = _digest(r.body or "")
                        if digest != baseline.get("digest"):
                            found_any = True
                            ev = self._record(
                                ctx, target, "high",
                                "accesscontrol: IDOR - reference tampering "
                                "returns another record (same JSON shape)",
                                {"surface": "ac.idor",
                                 "url": tampered, "status": r.status,
                                 "json_keys": keys,
                                 "content_digest": digest})
                            findings.append(ev)
                elif baseline and r.status == 200 and not is_json:
                    if baseline.get("is_json") is False:
                        lo = baseline.get("length", 0) * 0.6
                        hi = max(baseline.get("length", 0) * 1.6, 1)
                        if lo <= length <= hi:
                            digest = _digest(r.body or "")
                            if digest != baseline.get("digest"):
                                found_any = True
                                ev = self._record(
                                    ctx, target, "medium",
                                    "accesscontrol: IDOR (HTML) - reference "
                                    "tampering returns a similar-length page",
                                    {"surface": "ac.idor",
                                     "url": tampered, "status": r.status,
                                     "length": length,
                                     "content_digest": digest})
                                findings.append(ev)
        if found_any:
            return f"idor:{len(findings)}", findings
        if probed == 0:
            return "no-probes", []
        return "no-idor", []

    def _check_vertical(self, url: str, target: str,
                        ctx: ModuleContext) -> tuple[str, list[dict[str, Any]]]:
        parts = urlsplit(url)
        if not parts.scheme or not parts.netloc:
            return "bad-url", []
        base = f"{parts.scheme}://{parts.netloc}"

        # soft-404 control: what does the server answer for nothing?
        noise_path = "/__ac_" + "".join(random.choice(string.ascii_lowercase)
                                        for _ in range(10))
        noise = self._get(base + noise_path, ctx, with_cookie=False)
        if noise is None:
            return "budget", []
        noise_status = noise.status if noise.status != 0 else -1
        noise_len = len(noise.body or "")

        findings: list[dict[str, Any]] = []
        hits = 0
        for path in self.admin_paths:
            candidate = base + path
            for authed in (False, True):
                r = self._get(candidate, ctx, with_cookie=authed)
                if r is None:
                    return ("budget", findings) if findings else ("budget", [])
                if r.status == 0:
                    continue
                if r.status >= 400:
                    continue
                body = r.body or ""
                length = len(body)
                # Same answer as the noise control => soft 404, not admin.
                if r.status == noise_status and abs(length - noise_len) < 40:
                    continue
                markers = [m for m in _ADMIN_MARKERS if m in body.lower()]
                if r.status == 200 and (markers or length > 500):
                    hits += 1
                    label = "with session" if authed else "without session"
                    ev = self._record(
                        ctx, target, "high",
                        "accesscontrol: admin path reachable "
                        f"({label}, {path})",
                        {"surface": "ac.vertical", "url": candidate,
                         "status": r.status, "authenticated": authed,
                         "admin_markers": markers[:4],
                         "content_digest": _digest(body[:4096])})
                    findings.append(ev)
                    break   # one finding per path, do not duplicate
        if hits:
            return f"admin-reachable:{hits}", findings
        return "no-admin", []

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        if not self._explicit:
            self.timeout_sec = ctx.config.accesscontrol_timeout_sec
            self.max_requests = ctx.config.accesscontrol_max_requests
            self.tamper_neighbors = ctx.config.accesscontrol_tamper_neighbors
            self.admin_paths = list(ctx.config.accesscontrol_admin_paths)
            self.session_cookie_env = ctx.config.accesscontrol_session_cookie_env

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target,
                                   detail={"reason": decision.reason})
                continue
            if "://" not in target:
                # accesscontrol works on full URLs: references live in the
                # path/query. A bare host has nothing to tamper.
                ctx.evidence.audit(actor=self.name,
                                   action="accesscontrol.no_url",
                                   target=target,
                                   detail={"reason": "module needs full URLs "
                                           "with object references"})
                results.append({"target": target, "findings": [], "checks": {},
                                "error": "needs a full URL with object "
                                         "references",
                                "requests": 0})
                continue

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name,
                                   action="accesscontrol.dry_run",
                                   target=target,
                                   detail={"url": target,
                                           "refs_found":
                                               len(self._references(target)),
                                           "admin_paths":
                                               self.admin_paths,
                                           "max_requests":
                                               self.max_requests,
                                           "session_cookie_env":
                                               self.session_cookie_env,
                                           "has_session_cookie":
                                               bool(self._cookie())})
                results.append({"target": target, "findings": [], "checks": {},
                                "dry_run": True, "requests": 0})
                continue

            requests_start = self.max_requests
            ctx.evidence.audit(actor=self.name,
                               action="accesscontrol.start", target=target,
                               detail={"url": target,
                                       "refs_found":
                                           len(self._references(target)),
                                       "budget": self.max_requests,
                                       "has_session_cookie":
                                           bool(self._cookie())})
            try:
                checks: dict[str, str] = {}
                findings: list[dict[str, Any]] = []

                baseline = None
                r = self._get(target, ctx, with_cookie=True)
                if r is not None and r.status == 200:
                    is_json, keys, length = _structure(r.body or "")
                    baseline = {"is_json": is_json, "keys": keys,
                                "length": length,
                                "digest": _digest(r.body or "")}
                elif r is not None and r.status == 401:
                    checks["baseline"] = "requires-auth"
                elif r is not None and r.status == 0:
                    ctx.evidence.audit(actor=self.name,
                                       action="accesscontrol.probe_failed",
                                       target=target,
                                       detail={"url": target,
                                               "error": r.error})

                for name, fn in (
                    ("unauthenticated_access",
                     lambda: self._check_unauthenticated(target, target, ctx,
                                                         baseline)),
                    ("idor_tamper",
                     lambda: self._check_idor(target, target, ctx, baseline)),
                    ("vertical_probe",
                     lambda: self._check_vertical(target, target, ctx)),
                ):
                    status, found = fn()
                    checks[name] = status
                    findings += found

                used = requests_start - self.max_requests
                ctx.evidence.audit(actor=self.name,
                                   action="accesscontrol.done",
                                   target=target,
                                   detail={"findings": len(findings),
                                           "checks": checks,
                                           "requests": used})
                results.append({"target": target, "findings": findings,
                                "checks": checks, "requests": used})
            except Exception as exc:
                ctx.evidence.audit(actor=self.name,
                                   action="accesscontrol.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "findings": [], "checks": {},
                                "error": str(exc)})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(AccesscontrolPlugin())
