"""GhRecon plugin — GitHub repository reconnaissance via the public GitHub API.

Pure-python OSINT: given a GitHub owner (org or user) it collects public repo
metadata, flags repos whose names look sensitive, and asks GitHub code search
where credentials may be referenced. It never touches the engagement target
directly — every request goes to api.github.com — so it is risk_level passive.

Like recon/nmap, the HTTP layer is injectable (HttpProvider): tests drive a fake
provider and no real traffic ever leaves the process. In dry_run mode the plugin
reports what it WOULD query and sends nothing.

Token handling: the GitHub token is read from an environment variable and is
NEVER written to the audit log — only "present"/"absent". Without a token the
plugin keeps working in anonymous mode (60 requests/hour, code search disabled).
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, HttpResponse, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

# Constructor defaults mirrored by GuardrailConfig (ghrecon_*). An argument equal
# to these means "not pinned by the caller" → config wins.
_DEFAULT_TOKEN_ENV = "SABER_GITHUB_TOKEN"
_DEFAULT_TIMEOUT_SEC = 30
_DEFAULT_MAX_PAGES = 5

API_BASE = "https://api.github.com"
_ACTIVE_DAYS = 30
_PER_PAGE = 100

# Repo names that hint at sensitive material worth a closer look.
SENSITIVE_KEYWORDS = (
    "secret", "credential", "password", "key", "token", "config",
    "infra", "prod", "backup", "internal", "admin", "vpn", "payroll",
)

# Code search terms that surface credential references.
CODE_SEARCH_TERMS = ("password", "api_key")

# GitHub owner names: alphanumeric plus single hyphens, 1-39 chars.
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")


def extract_owner(target: str) -> str | None:
    """Interpret an engagement target as a GitHub owner name.

    Accepts a bare owner ("octocat"), "github.com/octocat", or any URL whose
    host is github.com. Hostnames/IPs (anything containing a dot that is not
    part of a github.com URL) are NOT owners → None.
    """
    raw = (target or "").strip()
    if not raw:
        return None

    if raw.lower().startswith("github.com/"):
        owner = raw[len("github.com/"):]
    elif "://" in raw:
        rest = raw.split("://", 1)[1]
        netloc = rest.split("/", 1)[0]
        if netloc.lower() != "github.com":
            return None
        path = rest.split("/", 1)
        if len(path) < 2:
            return None
        owner = path[1]
    else:
        owner = raw

    # A trailing query/fragment is not part of an owner name.
    owner = owner.split("?", 1)[0].split("#", 1)[0].strip().strip("/")
    if not owner or "." in owner:
        return None
    if not _OWNER_RE.match(owner):
        return None
    return owner


class GhReconPlugin(SaberPlugin):
    name = "ghrecon"
    risk_level = "passive"

    def __init__(self, token_env: str = _DEFAULT_TOKEN_ENV,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 max_pages: int = _DEFAULT_MAX_PAGES,
                 http: HttpProvider | None = None) -> None:
        """`http` injects the HTTP layer so tests never touch the network."""
        self._token_env = token_env
        self._explicit_token_env = token_env != _DEFAULT_TOKEN_ENV
        self.timeout_sec = timeout_sec
        self._explicit_timeout = timeout_sec != _DEFAULT_TIMEOUT_SEC
        self.max_pages = max_pages
        self._explicit_max_pages = max_pages != _DEFAULT_MAX_PAGES
        self._http = http or RealHttp()

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see nmap.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_token_env:
            self._token_env = cfg.ghrecon_token_env
        if not self._explicit_timeout:
            self.timeout_sec = cfg.ghrecon_timeout_sec
        if not self._explicit_max_pages:
            self.max_pages = cfg.ghrecon_max_pages

    # ---------- helpers ----------

    def _headers(self, ctx: ModuleContext, owner_target: str) -> dict[str, str]:
        """Base request headers. The token itself is never audited."""
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "saber/1.0",
        }
        token = os.environ.get(self._token_env) or ""
        if token:
            headers["Authorization"] = f"Bearer {token}"
            ctx.evidence.audit(actor=self.name, action="token.present",
                               target=owner_target, detail={"token": "present"})
        else:
            ctx.evidence.audit(actor=self.name, action="token.missing",
                               target=owner_target,
                               detail={"token": "absent", "mode": "anonymous",
                                       "note": "unauthenticated API is rate "
                                               "limited; code search unavailable"})
        return headers

    @staticmethod
    def _quota_exhausted(resp: HttpResponse) -> bool:
        """True when GitHub's x-ratelimit-remaining header reads "0"."""
        return (resp.headers or {}).get("x-ratelimit-remaining") == "0"

    @staticmethod
    def _load_json(resp: HttpResponse) -> Any:
        try:
            return json.loads(resp.body or "")
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _pushed_recently(pushed_at: Any, cutoff: datetime) -> bool:
        if not isinstance(pushed_at, str):
            return False
        try:
            stamp = datetime.fromisoformat(pushed_at.replace("Z", "+00:00"))
        except ValueError:
            return False
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp >= cutoff

    # ---------- repos ----------

    def _fetch_repos(self, owner: str, target: str, ctx: ModuleContext,
                     headers: dict[str, str]) -> tuple[list[dict[str, Any]], str]:
        """Page through /users/{owner}/repos. Returns (repos, status).

        status is one of: ok | notfound | ratelimited | error. Any non-2xx that
        is not a 404/403 stops pagination and returns what we have.
        """
        repos: list[dict[str, Any]] = []
        for page in range(1, self.max_pages + 1):
            url = f"{API_BASE}/users/{owner}/repos?per_page={_PER_PAGE}&page={page}"
            resp = self._http.get(url, headers=headers, timeout=self.timeout_sec)
            ctx.evidence.audit(
                actor=self.name, action="ghrecon.repos.page", target=target,
                detail={"owner": owner, "page": page, "status": resp.status,
                        "rate_limit_remaining":
                            (resp.headers or {}).get("x-ratelimit-remaining")},
            )

            if resp.status == 0 or resp.error:
                ctx.evidence.audit(
                    actor=self.name, action="repos.error", target=target,
                    detail={"owner": owner, "page": page,
                            "status": resp.status, "error": resp.error},
                )
                return repos, "error"

            if resp.status == 404:
                ctx.evidence.audit(
                    actor=self.name, action="owner.notfound", target=target,
                    detail={"owner": owner, "status": 404},
                )
                return repos, "notfound"

            if resp.status == 403:
                # 403 bodies are error objects, not repo lists.
                ctx.evidence.audit(
                    actor=self.name, action="ratelimited", target=target,
                    detail={"owner": owner, "page": page, "status": 403,
                            "reason": "github api rate limit reached"},
                )
                return repos, "ratelimited"

            if not resp.ok:
                ctx.evidence.audit(
                    actor=self.name, action="repos.error", target=target,
                    detail={"owner": owner, "page": page, "status": resp.status},
                )
                return repos, "error"

            page_repos = self._load_json(resp)
            if not isinstance(page_repos, list):
                ctx.evidence.audit(
                    actor=self.name, action="repos.error", target=target,
                    detail={"owner": owner, "page": page,
                            "reason": "unexpected response body"},
                )
                return repos, "error"

            repos.extend(page_repos)

            # The page was already paid for — keep it, then stop if the quota
            # is exhausted (x-ratelimit-remaining: 0).
            if self._quota_exhausted(resp):
                ctx.evidence.audit(
                    actor=self.name, action="ratelimited", target=target,
                    detail={"owner": owner, "page": page, "status": resp.status,
                            "reason": "github api rate limit reached"},
                )
                return repos, "ratelimited"

            if len(page_repos) < _PER_PAGE:
                return repos, "ok"  # last page

        return repos, "ok"

    def _repo_evidence(self, repo: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": repo.get("name"),
            "full_name": repo.get("full_name"),
            "html_url": repo.get("html_url"),
            "description": repo.get("description"),
            "language": repo.get("language"),
            "pushed_at": repo.get("pushed_at"),
            "default_branch": repo.get("default_branch"),
            "visibility": repo.get("visibility"),
            "size_kb": repo.get("size"),
            "fork": repo.get("fork"),
        }

    def _record_repo_findings(self, owner: str, target: str, ctx: ModuleContext,
                              repos: list[dict[str, Any]]) -> int:
        cutoff = datetime.now(timezone.utc) - timedelta(days=_ACTIVE_DAYS)
        recorded = 0
        for repo in repos:
            if not isinstance(repo, dict):
                continue
            name = repo.get("name") or "?"
            lname = str(name).lower()
            sensitive = any(k in lname for k in SENSITIVE_KEYWORDS)
            active = self._pushed_recently(repo.get("pushed_at"), cutoff)
            if sensitive:
                severity, title = "low", f"sensitive-looking repo: {name}"
            else:
                severity, title = "info", f"github repo: {owner}/{name}"
            evidence = self._repo_evidence(repo)
            evidence["active_30d"] = active
            evidence["sensitive_name"] = sensitive
            ctx.evidence.record_finding(Finding(
                module=self.name, target=target, severity=severity,
                title=title, evidence=evidence,
            ))
            recorded += 1
        return recorded

    # ---------- code search ----------

    def _code_search(self, owner: str, target: str, ctx: ModuleContext,
                     headers: dict[str, str]) -> tuple[int, str | None]:
        """Search GitHub code for credential references.

        Code search requires authentication: a 401/422 is expected for anonymous
        requests and is handled gracefully. Deliberately records NO code
        snippets — a hit may contain a live secret.
        """
        hits = 0
        for term in CODE_SEARCH_TERMS:
            url = (f"{API_BASE}/search/code?q={owner}+{term}"
                   f"&per_page={_PER_PAGE}")
            resp = self._http.get(url, headers=headers, timeout=self.timeout_sec)
            ctx.evidence.audit(
                actor=self.name, action="ghrecon.codesearch", target=target,
                detail={"owner": owner, "term": term, "status": resp.status},
            )

            if resp.status in (401, 422):
                ctx.evidence.audit(
                    actor=self.name, action="codesearch.unauthenticated",
                    target=target,
                    detail={"owner": owner, "term": term, "status": resp.status,
                            "reason": "github code search requires a token"},
                )
                return hits, "unauthenticated"

            if resp.status == 0 or resp.error:
                ctx.evidence.audit(
                    actor=self.name, action="codesearch.error", target=target,
                    detail={"owner": owner, "term": term,
                            "status": resp.status, "error": resp.error},
                )
                return hits, "error"

            if resp.status == 403:
                ctx.evidence.audit(
                    actor=self.name, action="ratelimited", target=target,
                    detail={"owner": owner, "term": term, "status": 403},
                )
                return hits, "ratelimited"

            if not resp.ok:
                ctx.evidence.audit(
                    actor=self.name, action="codesearch.error", target=target,
                    detail={"owner": owner, "term": term, "status": resp.status},
                )
                return hits, "error"

            payload = self._load_json(resp)
            items = payload.get("items", []) if isinstance(payload, dict) else []
            for item in items:
                if not isinstance(item, dict):
                    continue
                repo_name = (item.get("repository") or {}).get("full_name", "?")
                path = item.get("path", "?")
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="medium",
                    title=f"possible credential reference in {repo_name}/{path}",
                    evidence={"path": path, "repo": repo_name,
                              "url": item.get("html_url"), "term": term},
                ))
                hits += 1

            # Record what we already have, then stop on a spent quota.
            if self._quota_exhausted(resp):
                ctx.evidence.audit(
                    actor=self.name, action="ratelimited", target=target,
                    detail={"owner": owner, "term": term, "status": resp.status},
                )
                return hits, "ratelimited"
        return hits, None

    # ---------- org metadata ----------

    def _org_metadata(self, owner: str, target: str, ctx: ModuleContext,
                      headers: dict[str, str]) -> dict[str, Any]:
        """Public contact details have recon value; a 404 here is not fatal."""
        url = f"{API_BASE}/users/{owner}"
        resp = self._http.get(url, headers=headers, timeout=self.timeout_sec)
        ctx.evidence.audit(
            actor=self.name, action="ghrecon.org", target=target,
            detail={"owner": owner, "status": resp.status},
        )
        if not resp.ok or resp.status == 0:
            return {}
        payload = self._load_json(resp)
        if not isinstance(payload, dict):
            return {}
        contacts: list[str] = []
        for field in ("email", "blog"):
            value = (payload.get(field) or "").strip()
            if value:
                contacts.append(value)
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="info",
                    title=f"org public contact: {field}",
                    evidence={"field": field, "value": value,
                              "owner": owner},
                ))
        return {
            "blog": payload.get("blog"),
            "email": payload.get("email"),
            "twitter": payload.get("twitter_username"),
            "company": payload.get("company"),
            "created_at": payload.get("created_at"),
            "public_repos": payload.get("public_repos"),
            "followers": payload.get("followers"),
            "contacts": contacts,
        }

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        results: list[dict[str, Any]] = []
        errors: list[str] = []

        for target in targets:
            owner = extract_owner(target)
            if owner is None:
                ctx.evidence.audit(
                    actor=self.name, action="target.skipped", target=target,
                    detail={"reason": "target is not a github owner"},
                )
                continue

            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name, action="ghrecon.dry_run", target=target,
                    detail={"owner": owner,
                            "would_query": "repos + code search"},
                )
                results.append({
                    "target": target, "owner": owner, "dry_run": True,
                    "would_query": "repos + code search",
                })
                continue

            try:
                res = self._recon_owner(owner, target, ctx)
            except Exception as exc:  # a broken owner must not kill the run
                ctx.evidence.audit(
                    actor=self.name, action="ghrecon.error", target=target,
                    detail={"owner": owner, "error": str(exc)},
                )
                errors.append(f"{owner}: {exc}")
                res = {"target": target, "owner": owner,
                       "error": str(exc), "findings": 0}
            results.append(res)

        out: dict[str, Any] = {"module": self.name, "results": results}
        if errors:
            out["error"] = "; ".join(errors)
        return out

    def _recon_owner(self, owner: str, target: str,
                     ctx: ModuleContext) -> dict[str, Any]:
        headers = self._headers(ctx, target)
        repos, repo_status = self._fetch_repos(owner, target, ctx, headers)

        repo_findings = 0
        if repo_status in ("ok", "ratelimited"):
            repo_findings = self._record_repo_findings(owner, target, ctx, repos)

        code_hits, code_status = 0, None
        if repo_status in ("ok", "ratelimited"):
            code_hits, code_status = self._code_search(owner, target, ctx,
                                                       headers)

        metadata = self._org_metadata(owner, target, ctx, headers)

        findings = repo_findings + code_hits + len(metadata.get("contacts") or [])
        ctx.evidence.audit(
            actor=self.name, action="ghrecon.done", target=target,
            detail={"owner": owner, "repos_found": len(repos),
                    "findings": findings},
        )

        notes: list[str] = []
        if repo_status == "notfound":
            notes.append("owner not found on github")
        elif repo_status == "ratelimited":
            notes.append("partial result: github api rate limit reached")
        elif repo_status == "error":
            notes.append("repo listing incomplete: request error")
        if code_status == "unauthenticated":
            notes.append("code search skipped: requires a token")

        res: dict[str, Any] = {
            "target": target,
            "owner": owner,
            "repos_found": len(repos),
            "repos": [self._repo_evidence(r) for r in repos
                      if isinstance(r, dict)],
            "code_hits": code_hits,
            "org": metadata,
            "findings": findings,
        }
        if notes:
            res["note"] = "; ".join(notes)
        if repo_status == "error" or code_status == "error":
            res["error"] = "one or more github api requests failed"
        return res


from ..core.registry import registry  # noqa: E402

registry.register(GhReconPlugin())
