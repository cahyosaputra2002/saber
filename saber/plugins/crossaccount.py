"""Crossaccount plugin — object-level authorization test with two accounts I own.

`accesscontrol` guesses object references (id+1, id-1) from ONE session, which
is the only option when the operator has one account. That method has two
blind spots: it can trip rate limits while probing neighbors, and a 200 with a
similar JSON shape is weaker evidence than "account B read account A's object".

This module closes both by using the only setup that proves horizontal
escalation with certainty: **two accounts that both belong to the operator**.
Account A owns an object; account B asks for the same URL. No enumeration, no
neighbor guessing — two requests per object, the same URL twice.

Everything else here is a guardrail, because the failure mode of this test
class is a FALSE report (a 200 from a login page, a substituted object, or two
credentials that are secretly the same account):

1. Credentials are fail-closed. Both account secrets come from environment
   variables NAMED in config (``SABER_ACCOUNT_A_AUTH`` / ``..._B_AUTH``) or
   passed directly to the constructor. Missing either one raises
   ``MissingCredential`` and nothing is sent. The program identity header is
   mandatory too — same rule as ``programheader``, and it is read from that
   module's config block because it belongs to the ENGAGEMENT, not to a plugin.

2. Sessions are proven before anything is judged. A configured control URL is
   fetched with BOTH accounts. If either fails, the run refuses with
   ``session-invalid``: 401s from an expired token must never be reported as
   "authorization works", and a broken token must never produce verdicts at all.

3. Two credentials that resolve to the same identity are refused
   (``shared-identity``). Comparing one account with itself is how a false
   "IDOR" is manufactured.

4. Verdicts distinguish the four outcomes that look identical at a glance:
   - ``protected``          B denied (401/403/404) — the boundary working;
   - ``different-object``   B got 200 but a DIFFERENT object (server
                            substituted its own) — not a finding;
   - ``identical-body``     B got the same bytes but the payload has no
                            identifier to compare — recorded as MEDIUM with an
                            explicit "confirm" note, never as high;
   - ``idor-same-object``   B got 200 carrying the SAME identifier A received.

5. Evidence never stores the object payload or either credential. It keeps the
   URL, both statuses, the matched FIELD NAMES, an id prefix + length, body
   lengths and sha256 digests. Enough to prove it, nothing to exfiltrate.

Traffic discipline matches the rest of the repo: GET only, redirects not
followed (the 3xx is evidence), pacing between requests, and a hard budget
checked BEFORE each request so it can never be exceeded by one.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any

from ..core.evidence import Finding
from ..core.http import HttpProvider, RealHttp
from ..core.plugin import ModuleContext, SaberPlugin

_UNSET: Any = object()

_DEFAULT_DELAY_SEC = 1.0
_DEFAULT_MAX_REQUESTS = 40
_DEFAULT_TIMEOUT_SEC = 20
_DEFAULT_USER_AGENT = "saber/1.0 (+authorized-testing)"
_DEFAULT_A_ENV = "SABER_ACCOUNT_A_AUTH"
_DEFAULT_B_ENV = "SABER_ACCOUNT_B_AUTH"

# Identifier fields worth comparing across the two sessions. Suffix rule
# (`*_id`) catches order_id/customer_id/... while the explicit set keeps the
# common spellings that have no suffix.
_ID_KEYS = {"id", "_id", "uuid", "guid", "object_id", "resource_id"}

# Header-shaped credential: "X-Api-Key: value". A cookie string has no colon
# before its first '=', so it never matches this.
_NAMED_HEADER_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9-]*):\s*(.+)$", re.S)

# What the server said about the request's fate — the only headers kept.
_EVIDENCE_HEADERS = (
    "content-type",
    "content-length",
    "location",
    "x-cache",
    "server",
    "via",
    "x-request-id",
    "www-authenticate",
    "retry-after",
)


class MissingCredential(RuntimeError):
    """Raised when an account credential or the program identity is missing.

    Fail-closed on purpose. Testing authorization WITHOUT a working credential
    produces 401s that look like a working boundary (the exact trap recorded as
    Pelajaran #199), and sending traffic without the program's identity header
    is an out-of-policy request. Skipping the run is the honest outcome.
    """


class BudgetExhausted(RuntimeError):
    """Raised when a run would exceed its hard request budget."""


def _digest(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8", "ignore")).hexdigest()[:16]


def _auth_headers(credential: str) -> dict[str, str]:
    """Turn one credential string into request headers.

    Three forms, in order:
      ``Bearer <jwt>``   -> Authorization (modern API tokens)
      ``X-Api-Key: v``   -> that header verbatim (named-scheme APIs)
      anything else      -> Cookie (classic session cookie string)

    The value is used verbatim so the operator's exact credential is what gets
    tested; nothing is normalized or re-encoded.
    """
    value = (credential or "").strip()
    if not value:
        return {}
    if value.lower().startswith("bearer "):
        return {"Authorization": value}
    named = _NAMED_HEADER_RE.match(value)
    if named:
        return {named.group(1): named.group(2).strip()}
    return {"Cookie": value}


def _ids_of(obj: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, value in obj.items():
        name = str(key)
        low = name.lower()
        if not (low in _ID_KEYS or low.endswith("_id")):
            continue
        candidate = ""
        if isinstance(value, dict) and "$oid" in value:
            candidate = str(value["$oid"])
        elif isinstance(value, str):
            candidate = value
        if candidate.strip():
            out[name] = candidate.strip()
    return out


def _extract_ids(body: str) -> dict[str, str]:
    """Identifier values in a JSON object, top level plus one wrapper level.

    ``{"data": {"id": "42"}, "id": "top"}`` yields ``{"id": "top",
    "data.id": "42"}``. Only strings count: an integer ``id`` is not comparable
    across representations without guessing, and a guessed match is how a false
    positive starts.
    """
    try:
        data = json.loads(body or "")
    except ValueError:
        return {}
    if isinstance(data, list):
        data = data[0] if data else {}
    if not isinstance(data, dict):
        return {}
    out = _ids_of(data)
    for key, value in data.items():
        if isinstance(value, dict):
            for nested, ident in _ids_of(value).items():
                out[f"{key}.{nested}"] = ident
    return out


def _evidence_headers(raw: dict[str, str] | None) -> dict[str, str]:
    if not raw:
        return {}
    lowered = {str(k).lower(): v for k, v in raw.items()}
    return {h: lowered[h] for h in _EVIDENCE_HEADERS if h in lowered}


def _is_https(url: str) -> bool:
    return (url or "").strip().lower().startswith("https://")


class CrossAccountPlugin(SaberPlugin):
    """Two-account IDOR test: same URL, second session, evidence-gated verdict."""

    name = "crossaccount"
    risk_level = "active"

    def __init__(
        self,
        http: HttpProvider | None = None,
        *,
        account_a_auth: Any = _UNSET,
        account_b_auth: Any = _UNSET,
        account_a_env: Any = _UNSET,
        account_b_env: Any = _UNSET,
        control_url: Any = _UNSET,
        delay_sec: Any = _UNSET,
        max_requests: Any = _UNSET,
        timeout_sec: Any = _UNSET,
        check_unauthenticated: Any = _UNSET,
        header_name: Any = _UNSET,
        header_value: Any = _UNSET,
        header_value_env: Any = _UNSET,
        user_agent: Any = _UNSET,
    ) -> None:
        """``http`` injects the HTTP layer so tests never touch the network.

        Credential arguments exist for tests and one-off scripts; for real
        engagements put the env var NAME in ``saber.yaml`` and the secret in the
        environment, so no token ever lands in a file.
        """
        self._http = http if http is not None else RealHttp()
        self.account_a_auth = "" if account_a_auth is _UNSET else str(account_a_auth)
        self.account_b_auth = "" if account_b_auth is _UNSET else str(account_b_auth)
        self._explicit_a = account_a_auth is not _UNSET
        self._explicit_b = account_b_auth is not _UNSET
        self.account_a_env = (
            _DEFAULT_A_ENV if account_a_env is _UNSET else str(account_a_env)
        )
        self.account_b_env = (
            _DEFAULT_B_ENV if account_b_env is _UNSET else str(account_b_env)
        )
        self._explicit_a_env = account_a_env is not _UNSET
        self._explicit_b_env = account_b_env is not _UNSET
        self.control_url = "" if control_url is _UNSET else str(control_url).strip()
        self._explicit_control = control_url is not _UNSET
        self.delay_sec = _DEFAULT_DELAY_SEC if delay_sec is _UNSET else float(delay_sec)
        self._explicit_delay = delay_sec is not _UNSET
        self.max_requests = (
            _DEFAULT_MAX_REQUESTS if max_requests is _UNSET else int(max_requests)
        )
        self._explicit_budget = max_requests is not _UNSET
        self.timeout_sec = (
            _DEFAULT_TIMEOUT_SEC if timeout_sec is _UNSET else int(timeout_sec)
        )
        self._explicit_timeout = timeout_sec is not _UNSET
        self.check_unauthenticated = (
            True if check_unauthenticated is _UNSET else bool(check_unauthenticated)
        )
        self._explicit_unauth = check_unauthenticated is not _UNSET
        self.header_name = "" if header_name is _UNSET else str(header_name)
        self.header_value = "" if header_value is _UNSET else str(header_value)
        self.header_value_env = (
            "" if header_value_env is _UNSET else str(header_value_env)
        )
        self._explicit_identity = (
            header_name is not _UNSET
            or header_value is not _UNSET
            or header_value_env is not _UNSET
        )
        self.user_agent = (
            _DEFAULT_USER_AGENT if user_agent is _UNSET else str(user_agent)
        )
        self._explicit_ua = user_agent is not _UNSET

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        cfg = ctx.config
        if not self._explicit_control:
            self.control_url = str(cfg.crossaccount_control_url or "").strip()
        if not self._explicit_delay:
            self.delay_sec = float(cfg.crossaccount_delay_sec)
        if not self._explicit_budget:
            self.max_requests = int(cfg.crossaccount_max_requests)
        if not self._explicit_timeout:
            self.timeout_sec = int(cfg.crossaccount_timeout_sec)
        if not self._explicit_unauth:
            self.check_unauthenticated = bool(cfg.crossaccount_check_unauthenticated)
        if not self._explicit_a_env:
            self.account_a_env = str(cfg.crossaccount_account_a_env)
        if not self._explicit_b_env:
            self.account_b_env = str(cfg.crossaccount_account_b_env)
        # The program identity header belongs to the ENGAGEMENT, so it lives in
        # the programheader block. Reusing it means one place configures it and
        # a run can never be half-compliant. `header_value_env` keeps the env
        # var NAME (never its value) and env wins at request time, so a handle
        # committed to a yaml file can still be overridden without a code change.
        if not self._explicit_identity:
            self.header_name = str(cfg.programheader_header_name or "")
            self.header_value = str(cfg.programheader_header_value or "")
            self.header_value_env = str(cfg.programheader_header_value_env or "")
        if not self._explicit_ua:
            self.user_agent = str(cfg.programheader_user_agent)

    def _credential(self, which: str) -> str:
        literal = self.account_a_auth if which == "a" else self.account_b_auth
        env_name = self.account_a_env if which == "a" else self.account_b_env
        if literal.strip():
            return literal.strip()
        if env_name:
            return (os.environ.get(env_name) or "").strip()
        return ""

    def _identity_value(self) -> str:
        if self.header_value_env:
            value = (os.environ.get(self.header_value_env) or "").strip()
            if value:
                return value
        return (self.header_value or "").strip()

    def _base_headers(self) -> dict[str, str]:
        """Headers every request carries: identity first (fail-closed), then UA."""
        if not self.header_name:
            raise MissingCredential(
                "no program identity header configured "
                "(modules.programheader.header_name)"
            )
        value = self._identity_value()
        if not value:
            raise MissingCredential(
                f"program identity header '{self.header_name}' has no value "
                f"(modules.programheader.header_value or env "
                f"{self.header_value_env or '<unset>'})"
            )
        return {self.header_name: value, "User-Agent": self.user_agent}

    # ---------- plumbing ----------

    def _audit(
        self, ctx: ModuleContext, action: str, target: str, detail: dict[str, Any]
    ) -> None:
        ctx.evidence.audit(actor=self.name, action=action, target=target, detail=detail)

    def _get(
        self, url: str, ctx: ModuleContext, credential: str, sent: list[int]
    ) -> Any:
        """Budget-checked, paced GET. Records how many were sent in ``sent[0]``."""
        if sent[0] >= self.max_requests:
            self._audit(
                ctx,
                "crossaccount.budget_exhausted",
                url,
                {
                    "max_requests": self.max_requests,
                    "requests_sent": sent[0],
                    "not_sent": url,
                },
            )
            raise BudgetExhausted(
                f"request budget of {self.max_requests} exhausted; "
                f"refused to send GET {url}"
            )
        if sent[0] > 0 and self.delay_sec > 0:
            time.sleep(self.delay_sec)
        headers = dict(self._base_headers())
        headers.update(_auth_headers(credential))
        resp = self._http.get(
            url, headers=headers, timeout=self.timeout_sec, follow_redirects=False
        )
        sent[0] += 1
        self._audit(
            ctx,
            "crossaccount.request",
            url,
            {
                "url": url,
                "status": resp.status,
                "authenticated": bool(credential),
                "requests_sent": sent[0],
            },
        )
        return resp

    # ---------- control ----------

    def _control(self, ctx: ModuleContext, sent: list[int]) -> dict[str, Any] | None:
        """Prove both sessions before judging anything. Returns None when OK,
        or a refusal dict describing why the run must stop.

        Each control is validated the moment it arrives: a dead session for
        account A stops the run before account B is asked at all, so a refusal
        costs the fewest requests possible.
        """
        a = self._get(self.control_url, ctx, self._credential("a"), sent)
        if not (200 <= int(a.status) < 300):
            reason = (
                f"session-invalid: control URL answered {a.status} for account "
                f"A — verdicts require both sessions proven, refusing to test"
            )
            self._audit(
                ctx,
                "crossaccount.session_invalid",
                self.control_url,
                {"account": "a", "status": a.status, "requests_sent": sent[0]},
            )
            return {
                "refused": reason,
                "control": {"url": self.control_url, "a_status": a.status},
                "requests_sent": sent[0],
                "results": [],
            }
        b = self._get(self.control_url, ctx, self._credential("b"), sent)
        info = {
            "url": self.control_url,
            "a_status": a.status,
            "b_status": b.status,
            "separate_identities": _digest(a.body or "") != _digest(b.body or ""),
        }
        if not (200 <= int(b.status) < 300):
            reason = (
                f"session-invalid: control URL answered {b.status} for account "
                f"B — verdicts require both sessions proven, refusing to test"
            )
            self._audit(
                ctx,
                "crossaccount.session_invalid",
                self.control_url,
                {"account": "b", "status": b.status, "requests_sent": sent[0]},
            )
            return {
                "refused": reason,
                "control": info,
                "requests_sent": sent[0],
                "results": [],
            }
        if not info["separate_identities"]:
            reason = (
                "shared-identity: both credentials returned the same control "
                "body, so they are the same account; two identical sessions "
                "cannot prove authorization separation, refusing to test"
            )
            self._audit(
                ctx,
                "crossaccount.shared_identity",
                self.control_url,
                {"requests_sent": sent[0]},
            )
            return {
                "refused": reason,
                "control": info,
                "requests_sent": sent[0],
                "results": [],
            }
        self._audit(
            ctx,
            "crossaccount.sessions_verified",
            self.control_url,
            {
                "a_status": a.status,
                "b_status": b.status,
                "separate_identities": True,
            },
        )
        return None

    # ---------- judging ----------

    def _finding(
        self, ctx: ModuleContext, severity: str, title: str, evidence: dict[str, Any]
    ) -> dict[str, Any]:
        ctx.evidence.record_finding(
            Finding(
                module=self.name,
                target=evidence["url"],
                severity=severity,
                title=title,
                evidence=evidence,
            )
        )
        # The CLI renders `severity`/`title` from the result rows, so carry them
        # alongside the evidence instead of making the caller re-derive them.
        return dict(evidence, severity=severity, title=title)

    def _judge(
        self, ctx: ModuleContext, url: str, owner: Any, other: Any, anon: Any
    ) -> tuple[str, list[dict[str, Any]]]:
        """Compare the owner's read with the second account's read."""
        found: list[dict[str, Any]] = []

        if int(owner.status) != 200:
            return "baseline-unavailable", found

        ids_owner = _extract_ids(owner.body or "")
        ids_other = _extract_ids(other.body or "")
        matched = sorted(
            k for k in ids_owner if k in ids_other and ids_other[k] == ids_owner[k]
        )
        base = {
            "url": url,
            "status_owner": owner.status,
            "status_second": other.status,
            "status_anonymous": anon.status if anon is not None else None,
            "digest_owner": _digest(owner.body or ""),
            "digest_second": _digest(other.body or ""),
            "body_len_owner": len(owner.body or ""),
            "body_len_second": len(other.body or ""),
            "object_fields_owner": sorted(ids_owner),
        }

        # Anonymous read of the same object is a stronger bug than IDOR: there
        # is no authorization check at all.
        if anon is not None and int(anon.status) == 200:
            ids_anon = _extract_ids(anon.body or "")
            anon_match = sorted(
                k for k in ids_owner if k in ids_anon and ids_anon[k] == ids_owner[k]
            )
            same_bytes = _digest(anon.body or "") == base["digest_owner"]
            if anon_match or same_bytes:
                found.append(
                    self._finding(
                        ctx,
                        "critical",
                        "crossaccount: object served without any authentication",
                        dict(
                            base,
                            surface="crossaccount.no-auth",
                            matched_fields=anon_match,
                            note="unauthenticated GET returned the same object",
                        ),
                    )
                )

        if int(other.status) in (401, 403, 404):
            return "protected", found
        if int(other.status) == 0:
            return "error", found
        if int(other.status) != 200:
            return f"unexpected-status:{other.status}", found

        if matched:
            value = ids_owner[matched[0]]
            found.append(
                self._finding(
                    ctx,
                    "high",
                    "crossaccount: second account read the owner's object "
                    "(same identifier)",
                    dict(
                        base,
                        surface="crossaccount.idor",
                        matched_fields=matched,
                        id_field=matched[0],
                        id_prefix=value[:6],
                        id_len=len(value),
                        note="both sessions received the same object identifier "
                        "for the same URL; payload values intentionally "
                        "not stored",
                    ),
                )
            )
            return "idor-same-object", found

        if base["digest_owner"] == base["digest_second"]:
            found.append(
                self._finding(
                    ctx,
                    "medium",
                    "crossaccount: identical responses but no identifier to "
                    "compare (confirm manually)",
                    dict(
                        base,
                        surface="crossaccount.identical-body",
                        matched_fields=[],
                        note="same bytes returned to both sessions, but the "
                        "payload exposes no id field to compare; confirm the "
                        "object identity by hand before reporting",
                    ),
                )
            )
            return "identical-body", found

        return "different-object", found

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        sent = [0]

        if not self.control_url:
            reason = (
                "no-control-url: set modules.crossaccount.control_url to an "
                "endpoint that echoes the authenticated identity; without it "
                "the sessions cannot be proven and no verdict is valid"
            )
            self._audit(
                ctx,
                "crossaccount.refused",
                "(all targets)",
                {"reason": reason, "requests_sent": 0},
            )
            return {
                "module": self.name,
                "refused": reason,
                "requests_sent": 0,
                "results": [],
            }

        # Fail-closed validation BEFORE any traffic.
        try:
            self._base_headers()
            for label in ("a", "b"):
                if not self._credential(label):
                    env_name = (
                        self.account_a_env if label == "a" else self.account_b_env
                    )
                    raise MissingCredential(
                        f"no credential for account {label.upper()} "
                        f"(env {env_name or '<unset>'} is empty)"
                    )
        except MissingCredential as exc:
            self._audit(
                ctx,
                "crossaccount.refused",
                "(all targets)",
                {"reason": str(exc), "requests_sent": 0},
            )
            raise

        if ctx.dry_run:
            results = []
            for target in targets:
                decision = ctx.scope.check(target)
                if not decision:
                    self._audit(
                        ctx, "target.skipped", target, {"reason": decision.reason}
                    )
                    continue
                results.append(
                    {
                        "target": target,
                        "dry_run": True,
                        "verdict": "dry-run",
                        "would_request": [
                            f"GET {self.control_url} as A",
                            f"GET {self.control_url} as B",
                            f"GET {target} as A",
                            f"GET {target} as B",
                        ]
                        + (
                            [f"GET {target} anonymous"]
                            if self.check_unauthenticated
                            else []
                        ),
                    }
                )
            self._audit(
                ctx,
                "crossaccount.dry_run",
                "(all targets)",
                {
                    "targets": len(results),
                    "control_url": self.control_url,
                    "budget": self.max_requests,
                    "delay_sec": self.delay_sec,
                    "check_unauthenticated": self.check_unauthenticated,
                },
            )
            return {
                "module": self.name,
                "requests_sent": 0,
                "budget": self.max_requests,
                "dry_run": True,
                "results": results,
            }

        refusal = self._control(ctx, sent)
        if refusal is not None:
            return {
                "module": self.name,
                "delay_sec": self.delay_sec,
                "budget": self.max_requests,
                **refusal,
            }

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                self._audit(ctx, "target.skipped", target, {"reason": decision.reason})
                continue
            if not _is_https(target):
                self._audit(
                    ctx,
                    "target.skipped",
                    target,
                    {"reason": "non-https target refused"},
                )
                continue

            owner = self._get(target, ctx, self._credential("a"), sent)
            other = self._get(target, ctx, self._credential("b"), sent)
            anon = None
            if self.check_unauthenticated:
                anon = self._get(target, ctx, "", sent)

            verdict, found = self._judge(ctx, target, owner, other, anon)
            self._audit(
                ctx,
                "crossaccount.judged",
                target,
                {
                    "verdict": verdict,
                    "status_owner": owner.status,
                    "status_second": other.status,
                    "findings": len(found),
                },
            )
            results.append(
                {
                    "target": target,
                    "verdict": verdict,
                    "status_owner": owner.status,
                    "status_second": other.status,
                    "anonymous_status": anon.status if anon is not None else None,
                    "findings": found,
                }
            )

        return {
            "module": self.name,
            "requests_sent": sent[0],
            "budget": self.max_requests,
            "delay_sec": self.delay_sec,
            "identity_header": self.header_name,
            "control": {
                "url": self.control_url,
                "verified": True,
            },
            "results": results,
        }


from ..core.registry import registry  # noqa: E402

registry.register(CrossAccountPlugin())
