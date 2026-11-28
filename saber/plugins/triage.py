"""Triage plugin — prioritize findings by exploitability, not raw severity.

The ranking methodology follows VulnHunter (Apache-2.0, nealbridges/VulnHunter):
move from pattern-matching to *provability*. A scanner says a pattern matched;
triage says whether an attacker can actually use it. Three things are added on
top of the raw severity:

1. An **exploitability score** for every finding, computed offline from
   evidence already in the store — never from a network lookup:
     - proof: did the tool watch the weakness fire (exploit session, working
       sqlmap payload, reproduction curl command), or only infer it?
     - PoC: is a PoC or exploit artifact recorded in the results?
     - known-exploited: does the finding name a CVE on the known-exploited
       seed list (extendable per engagement, and — only when the operator opts
       in — with CISA KEV ids cached locally), or does an observed
       service+version match a curated seed token?
     - exposure: is the vulnerable service on an open port of a
       publicly-addressed host?
   Unproven findings are capped below proven ones, and every score carries the
   reasons it was given, so an operator can audit the ranking.

2. An **attack-path narrative** for high-priority findings: "attacker does X
   -> gets Y -> reaches Z", built only from facts present in the results.
   Missing context is omitted, never invented.

3. A **policy-class gate** in front of both (Doktrin 3-Gate, gate 1 — see
   docs/DOKTRIN-HUNTING.md): a finding whose *class* the vendor already
   receives as intended is a guaranteed false positive, however exploitable
   it looks — two Google VRP verdicts closed whole classes this way. The
   register of invalid classes is mechanically detectable from recorded
   evidence alone, so it runs before scoring: downgraded findings become
   *candidates* (research material kept in the store, ranked after every
   reportable finding) and never reach the model's prompt.

The model ranks findings using these signals; it NEVER decides what gets
exploited. It produces a ranked list with rationale, and an operator reads it
and decides.

Design rules that make this safe to actually run:
  - model output is untrusted: malformed / partial / hallucinated responses
    are detected and the run degrades to the deterministic exploitability
    ranking, never crashes.
  - an unreachable model is not a hard stop. Triage still produces a usable
    (deterministic) ranking; the audit log records that the model was skipped.
  - passive risk level: triage reads recorded findings and sends them to a
    configured LLM endpoint only. No target is ever touched, and the
    exploitability scoring never leaves the process. The one network fetch
    triage can make is the CISA KEV catalog refresh — off by default, billed
    as a separate step, and never part of scoring.

Send-to-LLM data note: findings describe the target's actual weaknesses. Point
llm_base_url at a server you control unless the engagement allows exfiltrating
findings to a third party. This is recorded in the audit log on every run.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.config import GuardrailConfig
from ..core.evidence import EvidenceStore
from ..core.http import DEFAULT_TIMEOUT, HttpProvider, RealHttp
from ..core.llm import HttpLlmClient, LlmError, LlmProvider
from ..core.plugin import ModuleContext, SaberPlugin

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Priorities that warrant the attack-path narrative.
ANNOTATED_PRIORITIES = frozenset({"critical", "high"})

# --- exploitability reference data -----------------------------------------
# A small seed of widely-exploited vulnerabilities. This is deliberately NOT a
# CVE feed — it is an offline starting point that keeps triage honest without
# reaching out to a third-party service (triage is passive; the scoring never
# touches the network). Extend it per engagement with TriagePlugin(known_cves).
# Each entry is (CVE id, product token). The id is matched against anything a
# scanner wrote; the token is matched only against observed service/version
# banners, which is the "does this service+version match" question.
# The CISA KEV cache (KEV_URL below) extends the ids at runtime — never the
# tokens, because feed product strings are too loose to match banners safely.
KNOWN_EXPLOITED: tuple[tuple[str, str], ...] = (
    ("CVE-2014-0160", "openssl"),  # Heartbleed
    ("CVE-2014-6271", "bash"),  # Shellshock
    ("CVE-2017-0144", "microsoft-ds"),  # EternalBlue (SMB)
    ("CVE-2017-5638", "struts"),  # Apache Struts 2 RCE
    ("CVE-2019-0708", "ms-wbt-server"),  # BlueKeep (RDP)
    ("CVE-2020-5902", "big-ip"),  # F5 BIG-IP
    ("CVE-2021-26855", "exchange"),  # ProxyLogon (Microsoft Exchange)
    ("CVE-2021-44228", "log4j"),  # Log4Shell
    ("CVE-2022-22965", "spring"),  # Spring4Shell
    ("CVE-2022-26134", "confluence"),  # Atlassian Confluence OGNL RCE
    ("CVE-2023-34362", "moveit"),  # MOVEit Transfer SQLi
    ("CVE-2023-4966", "netscaler"),  # Citrix Bleed (NetScaler ADC)
    ("CVE-2024-3400", "pan-os"),  # Palo Alto GlobalProtect
)

# --- CISA KEV catalog (opt-in refresh; scoring stays offline) ---------------
# The official CISA Known Exploited Vulnerabilities feed. Refreshing it is a
# separate, explicit, opt-in step (config kev_refresh_enabled, default off);
# the cached cveIDs extend the known-exploited ids like any other CVE id.
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
DEFAULT_KEV_CACHE_PATH = "data/kev_cves.json"  # relative to the engagement cwd

# Ports whose services are directly reachable from the internet. Any open port
# counts as exposure; these make the reason explicit.
INTERNET_FACING_PORTS = frozenset(
    {
        21,
        22,
        23,
        25,
        53,
        80,
        110,
        143,
        443,
        445,
        161,
        3389,
        5432,
        5900,
        6379,
        8080,
        8081,
        8443,
        8888,
        9000,
        9200,
        1433,
        27017,
        3000,
        5000,
        8000,
    }
)

# How much each signal contributes to the 0..1 exploitability score.
WEIGHT_PROOF = 0.40  # the weakness was observed firing, not just inferred
WEIGHT_POC = 0.20  # a PoC / exploit artifact is present in the results
WEIGHT_KNOWN = 0.30  # known-exploited CVE id or service+version match
WEIGHT_EXPOSED = 0.20  # the vulnerable service is reachable on an open port
UNPROVEN_CAP = 0.60  # without proof a finding stays "plausible", not "proven"

MAX_RATIONALE = 700

SYSTEM_PROMPT = """\
You are a penetration-test triage assistant for an AUTHORIZED engagement.
Rank the findings by real-world exploitability and business impact, not raw
severity alone. Consider exposure, exploit prerequisites, and chained value.

Each finding carries an "exploitability" object: a deterministic score (0..1)
and the evidence signals behind it (proof, PoC, known-exploited match,
exposure). Use it. A finding with proof (a live session, a working payload, a
reproduction command) outranks a heuristic-only finding of equal severity; an
unproven finding is a hypothesis, not a fact.

For your highest priorities, end the rationale with a short attack path of the
form "attacker does X -> gets Y -> reaches Z", built ONLY from facts present in
the findings. Never invent addresses, ports, versions, or technologies.

Reply with ONLY a JSON object, no prose, matching exactly:
{"ranked": [{"id": <finding id int>, "priority": <one of critical|high|medium|low|info>, "rationale": "<one short sentence>"}]}
Every submitted finding id MUST appear exactly once."""


@dataclass
class Exploitability:
    """Why a finding is (or is not) exploitable, grounded in recorded evidence.

    `reasons` are written for an operator to read, so a ranking is never just a
    number someone has to trust.
    """

    score: float = 0.0  # 0.0 = no signal .. 1.0 = proven
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"score": round(self.score, 2), "reasons": list(self.reasons)}


@dataclass
class TriageRow:
    finding_id: int
    target: str
    rank: int
    priority: str
    rationale: str
    title: str
    severity: str

    def to_dict(self) -> dict[str, Any]:
        return self.__dict__


# --- CISA KEV cache ----------------------------------------------------------


def _warn(msg: str) -> None:
    """A cache problem is audible but never fatal: triage degrades to the seed
    list and keeps scoring."""
    print(f"[triage] {msg}", file=sys.stderr)


def load_kev_cves(path: str | Path | None) -> tuple[str, ...]:
    """CVE ids from the local KEV cache, sorted and uppercased (deterministic).

    The cache is an accelerator, never a dependency: a missing, unreadable or
    empty file warns and returns () so scoring falls back to the seed list.
    Both shapes are accepted — our compact cache ({"cves": [...]}) and a
    verbatim copy of the CISA feed ({"vulnerabilities": [{"cveID": ...}]}).
    Never raises.
    """
    if not path:
        return ()
    p = Path(path)
    try:
        if not p.is_file():
            _warn(f"KEV cache not found at {p} — scoring uses the seed list only")
            return ()
        with p.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        _warn(f"KEV cache at {p} is unreadable ({exc}) — seed list only")
        return ()

    raw = data.get("cves") if isinstance(data, dict) else None
    if isinstance(raw, list):
        entries = raw
    else:
        vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
        entries = (
            [v.get("cveID") for v in vulns if isinstance(v, dict)]
            if isinstance(vulns, list)
            else []
        )

    ids = set()
    for entry in entries:
        if isinstance(entry, str):
            cve = entry.strip().upper()
            if cve:
                ids.add(cve)
    if not ids:
        _warn(f"KEV cache at {p} holds no CVE ids — seed list only")
    return tuple(sorted(ids))


def _atomic_write(path: Path, text: str) -> None:
    """Write via tmp + os.replace so a crash mid-write cannot truncate an
    existing cache. Raises OSError for the caller to handle."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def refresh_kev_cache(
    http: HttpProvider | None = None,
    url: str = KEV_URL,
    path: str | Path = DEFAULT_KEV_CACHE_PATH,
) -> int:
    """Fetch the CISA KEV feed and cache its CVE ids locally.

    This is the only network touch in triage, and it is opt-in. Returns the
    number of cached ids; 0 (with a warning, never an exception) when the fetch
    fails or the feed does not look like the KEV schema. A failed refresh
    leaves any existing cache untouched.
    """
    provider = http if http is not None else RealHttp()
    try:
        resp = provider.get(url, timeout=DEFAULT_TIMEOUT)
    except Exception as exc:  # a broken provider must not kill triage
        _warn(f"KEV refresh failed ({exc})")
        return 0
    if not resp.ok:
        _warn(f"KEV refresh failed: {resp.error or f'HTTP {resp.status}'}")
        return 0
    try:
        data = json.loads(resp.body)
    except json.JSONDecodeError as exc:
        _warn(f"KEV feed at {url} is not JSON ({exc})")
        return 0

    vulns = data.get("vulnerabilities") if isinstance(data, dict) else None
    count = data.get("count") if isinstance(data, dict) else None
    if not isinstance(vulns, list) or not isinstance(count, int):
        _warn(
            f"KEV feed at {url} does not match the schema "
            "(expected 'count' and 'vulnerabilities')"
        )
        return 0
    if count != len(vulns):
        # Not fatal: we cache what the feed actually listed and stay conservative.
        _warn(f"KEV feed claims count={count} but lists {len(vulns)} entries")

    cves: list[str] = []
    seen: set[str] = set()
    for v in vulns:
        if not isinstance(v, dict):
            continue
        cve = str(v.get("cveID") or "").strip().upper()
        if cve and cve not in seen:
            seen.add(cve)
            cves.append(cve)
    cves.sort()  # deterministic cache, whatever order the feed happens to use
    if not cves:
        _warn(f"KEV feed at {url} listed no CVE ids")
        return 0

    try:
        _atomic_write(
            Path(path),
            json.dumps({"url": url, "count": len(cves), "cves": cves}, indent=1),
        )
    except OSError as exc:
        _warn(f"KEV cache could not be written to {path} ({exc})")
        return 0
    return len(cves)


# --- exploitability signals --------------------------------------------------


def _evidence_text(finding: dict[str, Any]) -> str:
    """Lowercase text of everything a CVE id could appear in (title, module,
    evidence blob). Product tokens are NOT matched here — see _service_strings."""
    ev = finding.get("evidence") or {}
    blob = json.dumps(ev, sort_keys=True, default=str).lower()
    return " ".join(
        [
            str(finding.get("title", "")).lower(),
            str(finding.get("module", "")).lower(),
            re.sub(r"[^a-z0-9]+", " ", blob),
        ]
    )


def _service_strings(findings: list[dict[str, Any]]) -> list[str]:
    """Observed service/version banners on the target, lowercase. This is the
    only place product tokens are matched, so "service matches a known-exploited
    CVE" cannot fire on stray words in a URL or description."""
    out: list[str] = []
    for f in findings:
        ev = f.get("evidence") or {}
        if not isinstance(ev, dict):
            continue
        ports = ev.get("open_ports")
        if isinstance(ports, list):
            for p in ports:
                if isinstance(p, dict):
                    out.append(
                        " ".join(
                            str(p.get(k, ""))
                            for k in ("service", "product", "version", "extra")
                        )
                    )
                else:
                    out.append(str(p))
        services = ev.get("services")
        if isinstance(services, dict):
            out.extend(f"{port} {name}" for port, name in services.items())
        for key in ("banner", "server", "server_banner", "product", "version"):
            v = ev.get(key)
            if isinstance(v, str) and v.strip():
                out.append(v)
    return [s.lower() for s in out if s.strip()]


def _address_strings(findings: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for f in findings:
        ev = f.get("evidence") or {}
        if not isinstance(ev, dict):
            continue
        for key in ("address", "ip"):
            v = ev.get(key)
            if isinstance(v, str):
                out.append(v)
        for key in ("addresses", "resolved"):
            v = ev.get(key)
            if isinstance(v, list):
                out.extend(x for x in v if isinstance(x, str))
    return out


def _is_global(addr: str) -> bool | None:
    """Is `addr` a publicly routable IP? None when it is not an IP at all
    (a hostname), so "unknown" is never reported as "internal"."""
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return None
    return bool(ip.is_global and not ip.is_private)


def _public_address(findings: list[dict[str, Any]]) -> bool | None:
    """True if the target was seen on a public address, False if it was seen
    only on private space, None if no address was recorded."""
    flags = [g for g in map(_is_global, _address_strings(findings)) if g is not None]
    if not flags:
        return None
    return any(flags)


def _observed_open_ports(findings: list[dict[str, Any]]) -> set[int]:
    """Open ports observed on the target by any earlier module (nmap reports
    port dicts, recon reports plain ints)."""
    out: set[int] = set()
    for f in findings:
        ev = f.get("evidence") or {}
        if not isinstance(ev, dict):
            continue
        ports = ev.get("open_ports")
        if not isinstance(ports, list):
            continue
        for p in ports:
            try:
                if isinstance(p, dict):
                    if str(p.get("state", "open")) == "open":
                        out.add(int(p["port"]))
                else:
                    out.add(int(p))
            except (KeyError, TypeError, ValueError):
                continue
    return out


def _proof_signal(finding: dict[str, Any]) -> tuple[bool, str]:
    """Did the tool watch the weakness fire, or only infer a pattern? This is
    the "confirmed, not heuristic" question, and it carries the largest weight."""
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        return False, ""
    module = str(finding.get("module", ""))
    if module == "exploit" or ev.get("sessions"):
        return True, "an exploit module recorded a live session on the target"
    if module == "sqlmap" and ev.get("payload"):
        return True, "sqlmap confirmed the injection with a working payload"
    # Active scanners that fire a payload at the target and record the working
    # one have watched the weakness happen — a confirmed result, not a guess.
    # xray writes `payload` on every finding it confirms; burp carries a
    # scanner confidence label; nikto's banner check fires on an observed
    # live response.
    if module == "xray" and ev.get("payload"):
        return True, "xray confirmed the weakness with a working payload"
    if module == "burp" and str(ev.get("confidence") or "").strip():
        return True, "Burp Suite reported the issue with scanner confidence"
    if module == "nikto" and ev.get("banner"):
        return True, "nikto observed the server banner in a live response"
    if module == "mimikatz":
        return True, "credentials were extracted from the target"
    if ev.get("curl") or ev.get("curl-command"):
        return (
            True,
            "the scanner matched this against a live response and recorded a reproduction curl command",
        )
    for key in ("confirmed", "verified", "exploited", "proof"):
        if ev.get(key) is True:
            return True, f"the finding's evidence explicitly marks it as {key}"
    return False, ""


def _poc_signal(finding: dict[str, Any], findings: list[dict[str, Any]]) -> bool:
    """Is a PoC or exploit artifact present in the results — for this finding,
    or as a proven weakness of the same target?"""
    ev = finding.get("evidence") or {}
    if isinstance(ev, dict):
        for key in ("payload", "poc", "curl", "curl-command"):
            if ev.get(key):
                return True
    return any(str(f.get("module", "")) == "exploit" for f in findings)


def _known_exploited_hit(
    finding: dict[str, Any],
    findings: list[dict[str, Any]],
    known_cves: tuple[str, ...] = (),
    kev_cves: tuple[str, ...] = (),
) -> str | None:
    """A CVE id on the known-exploited list, or an observed service+version that
    matches one. Three sources merge into one id list, in a deterministic
    (sorted) order: the curated seed, the CISA KEV cache, and per-engagement
    `known_cves`. KEV contributes ids only — feed product strings are not
    matched against banners, where they would fire on stray words."""
    text = _evidence_text(finding)
    cve_ids = {cve.lower() for cve in known_cves}
    cve_ids.update(cve.lower() for cve in kev_cves)
    cve_ids.update(cve.lower() for cve, _ in KNOWN_EXPLOITED)
    for cve in sorted(cve_ids):  # deterministic order
        if cve in text:
            return f"{cve.upper()} is on the known-exploited list"
    services = _service_strings(findings)
    for cve, token in KNOWN_EXPLOITED:
        if any(token in service for service in services):
            return f"observed service+version matches known-exploited {cve}"
    return None


# ---------- Gate 1: the policy-class register (Doktrin 3-Gate) ----------
#
# The register of classes a vendor verdict has already closed as
# "received-as-intended" / "working as intended". A finding on it can never
# be reported — the report is a guaranteed false positive, and false
# positives have a real cost (Pelajaran #165/#166: Google's review modal
# predicted both verdicts before submit). Entries are detected mechanically
# from recorded evidence only, and the register grows ONLY when a verdict
# closes a new class. Never extend it on inference.

CLASS_FRAMING_WITHOUT_ACTION = "framing.absent-without-action"
_REASON_FRAMING_WITHOUT_ACTION = (
    "framing protection absent or ineffective (XFO/CSP frame-ancestors) and"
    " no security-relevant 1-click action proven on the page; the vendor"
    " closed this class as an unrealistic attack scenario unless the page"
    " exposes a public 1-click security-relevant action"
    " (Doktrin 3-Gate G1; Pelajaran #166)"
)
CLASS_CORS_DECORATIVE = "cors.decorative-when-auth-enforced"
_REASON_CORS_DECORATIVE = (
    "reflected ACAO with Allow-Credentials, but no replay of the same target"
    " shows the endpoint answering without the origin-bound Authorization"
    " header, so no credentialed cross-origin read exists"
    " (Doktrin 3-Gate G1; Pelajaran #171)"
)
CLASS_CHAIN_UNREPRODUCED = "chain.composed-unreproduced"
_REASON_CHAIN_UNREPRODUCED = (
    "a chain composed of recorded primitives (framing/route/sink) that has"
    " not been reproduced end-to-end. The doktrin is explicit: an unproven"
    " chain is research material, never a reportable finding, and the proof"
    " is an objective reproduction (CDP), not inference"
    " (Doktrin 3-Gate G2; deepdiver Fase 2c/2d)"
)


def policy_class(
    finding: dict[str, Any], findings: list[dict[str, Any]]
) -> tuple[str, str] | None:
    """Gate 1 of the hunting doktrin: return (class_id, reason) when the
    finding's class is on the vendor-invalid register, else None.

    Determined from recorded evidence only — no network call, no model
    judgement, no store required (a bare finding dict answers). Sibling
    findings of the same target are consulted for cross-finding proofs, the
    same way the exploitability signals do."""
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        return None
    module = str(finding.get("module", ""))

    if module == "frameaudit":
        family = str(ev.get("family", ""))
        # XFO ALLOW-FROM and scheme/wildcard frame-ancestors are honored by
        # no modern browser: a "degraded" page is as frameable as an
        # unprotected one, so both families are the same class.
        if family in ("framing.absent", "framing.degraded"):
            action = ev.get("security_action")
            proven = isinstance(action, dict) and action.get("present") is True
            if not proven:
                return (
                    CLASS_FRAMING_WITHOUT_ACTION,
                    _REASON_FRAMING_WITHOUT_ACTION,
                )

    if module == "deepdiver":
        family = str(ev.get("family", ""))
        if family.startswith("chain.") and ev.get("reproduced") is not True:
            # Composed chains are candidates by construction; the reproducer
            # (Fase 2d) flips `reproduced` when the flow is demonstrated.
            return (
                CLASS_CHAIN_UNREPRODUCED,
                _REASON_CHAIN_UNREPRODUCED,
            )

    if module == "sessionrpc":
        cls = ev.get("classification") or {}
        if isinstance(cls, dict) and cls.get("misconfig_chain"):
            # The chain is only a readable primitive when the endpoint also
            # answers without the origin-bound Authorization header (a
            # cookie-only replay succeeded). Without that proof the reflected
            # ACAO is decorative: the attacker page cannot mint the hash.
            readable = any(
                isinstance(f.get("evidence"), dict)
                and isinstance(f.get("evidence", {}).get("classification"), dict)
                and f["evidence"]["classification"].get("cookie_only_auth")
                for f in findings
                if str(f.get("module", "")) == "sessionrpc"
                and f.get("target") == finding.get("target")
            )
            if not readable:
                return (CLASS_CORS_DECORATIVE, _REASON_CORS_DECORATIVE)
    return None


def _exposure_reason(
    finding: dict[str, Any], findings: list[dict[str, Any]]
) -> str | None:
    """Is the vulnerable service reachable? A web finding that recorded a URL is
    reachable by construction; otherwise we lean on observed open ports and
    whether the host is on a public address."""
    ev = finding.get("evidence") or {}
    if isinstance(ev, dict):
        url = str(ev.get("matched_at") or ev.get("url") or "")
        if url.startswith(("http://", "https://")):
            return f"the vulnerable service is reachable at {url}"
    ports = _observed_open_ports(findings)
    if not ports:
        return None
    facing = sorted(ports & INTERNET_FACING_PORTS)
    public = _public_address(findings)
    if public is True:
        detail = f", including internet-facing {facing}" if facing else ""
        return f"{len(ports)} open port(s) on a public address{detail}"
    if public is None:
        return f"{len(ports)} open port(s) observed on the target"
    return None


def score_exploitability(
    finding: dict[str, Any],
    findings: list[dict[str, Any]],
    known_cves: tuple[str, ...] = (),
    kev_cves: tuple[str, ...] = (),
) -> Exploitability:
    """Score one finding 0..1 from the evidence of the whole target run.

    `findings` is every finding recorded for the target: exposure and PoC
    context legitimately come from what other modules observed. `kev_cves`
    extends the known-exploited ids from the local CISA KEV cache (offline).
    """
    score = 0.0
    reasons: list[str] = []

    proven, proof_reason = _proof_signal(finding)
    if proven:
        score += WEIGHT_PROOF
        reasons.append(proof_reason)

    if _poc_signal(finding, findings):
        score += WEIGHT_POC
        reasons.append("a PoC or exploit artifact is present in the results")

    hit = _known_exploited_hit(finding, findings, known_cves, kev_cves)
    if hit:
        score += WEIGHT_KNOWN
        reasons.append(hit)

    exposed = _exposure_reason(finding, findings)
    if exposed:
        score += WEIGHT_EXPOSED
        reasons.append(exposed)

    if not proven:
        # VulnHunter's "PoC or it didn't happen": without proof, a finding is a
        # hypothesis. It can still rank above severity alone, but never above a
        # proven one.
        score = min(score, UNPROVEN_CAP)
        reasons.append(
            "no working PoC was observed — exploitability is inferred, not proven"
        )

    return Exploitability(score=max(0.0, min(1.0, score)), reasons=reasons)


# --- attack path -------------------------------------------------------------


def _entry_step(finding: dict[str, Any], findings: list[dict[str, Any]]) -> str | None:
    """How the attacker gets there — only from recorded facts."""
    ev = finding.get("evidence") or {}
    if isinstance(ev, dict):
        url = str(ev.get("matched_at") or ev.get("url") or "")
        if url.startswith(("http://", "https://")):
            return f"attacker reaches {url}"
    ports = _observed_open_ports(findings)
    if ports:
        web = sorted(p for p in ports if p in (80, 443, 8080, 8443))
        port = web[0] if web else sorted(ports)[0]
        return f"attacker reaches the exposed service on port {port}"
    return None


def _gain_step(finding: dict[str, Any]) -> str:
    """What the attacker gets, phrased with the finding's own recorded terms."""
    ev = finding.get("evidence") or {}
    if not isinstance(ev, dict):
        ev = {}
    title = str(finding.get("title", ""))
    module = str(finding.get("module", ""))
    if module == "sqlmap" and ev.get("param"):
        backend = f" against the {ev['dbms']} backend" if ev.get("dbms") else ""
        return (
            f"exploits SQL injection in parameter '{ev['param']}'{backend}"
            f" — gains data access"
        )
    if module == "exploit":
        return "runs the exploit and gains an interactive session on the target"
    if module == "mimikatz":
        return "extracts live credentials from the target's memory"
    if module in ("nikto", "vulnscan", "xray", "burp", "webexplore", "gobuster"):
        name = str(ev.get("name") or ev.get("title") or title)
        return f"triggers '{name}' — gains the capability that finding describes"
    if module in ("nmap", "recon"):
        return f"uses '{title}' to map the attack surface before moving on"
    return f"exploits '{title}'"


def _pivot_step(finding: dict[str, Any], findings: list[dict[str, Any]]) -> str | None:
    """The next objective — always another recorded finding, never an assumption
    about what might be behind it."""
    others = [
        f
        for f in findings
        if f.get("id") != finding.get("id")
        and SEVERITY_ORDER.get(str(f.get("severity")), 4) <= 1
    ]
    if not others:
        return None
    nxt = min(
        others,
        key=lambda f: (
            SEVERITY_ORDER.get(str(f.get("severity")), 4),
            str(f.get("title", "")),
        ),
    )
    return f"reaches '{nxt.get('title')}' ({nxt.get('severity')}) as the next objective"


def attack_path(finding: dict[str, Any], findings: list[dict[str, Any]]) -> str | None:
    """A short "attacker does X -> gets Y -> reaches Z" chain, or None when
    there is not enough recorded context for even two honest steps."""
    steps = [
        s
        for s in (
            _entry_step(finding, findings),
            _gain_step(finding),
            _pivot_step(finding, findings),
        )
        if s
    ]
    if len(steps) < 2:
        return None
    return "ATTACK PATH: " + " -> ".join(steps)


class TriagePlugin(SaberPlugin):
    name = "triage"
    risk_level = "passive"

    def __init__(
        self,
        client: LlmProvider | None = None,
        known_cves: list[str] | None = None,
        http: HttpProvider | None = None,
    ) -> None:
        """`client` is normally built from config on first use; inject one for
        hermetic tests. `known_cves` extends KNOWN_EXPLOITED for this
        engagement (e.g. the CVEs your customer is being blackmailed over).
        `http` is only used by the opt-in KEV refresh, and injectable for the
        same reason."""
        self._client = client
        self.known_cves = tuple(
            c.strip().lower() for c in (known_cves or []) if c.strip()
        )
        self._http: HttpProvider = http if http is not None else RealHttp()

    # ---------- CISA KEV cache ----------

    def _load_kev(self, ctx: ModuleContext) -> tuple[str, ...]:
        """The local KEV cache's CVE ids, or () — scoring then degrades to the
        seed list. The refresh that fills the cache is opt-in (default off),
        never happens during scoring, and is audited either way.
        """
        path = Path(getattr(ctx.config, "kev_cache_path", DEFAULT_KEV_CACHE_PATH))
        url = getattr(ctx.config, "kev_url", KEV_URL)
        enabled = bool(getattr(ctx.config, "kev_refresh_enabled", False))

        if enabled and not path.is_file():
            if ctx.dry_run:
                ctx.evidence.audit(
                    actor=self.name,
                    action="kev.refresh",
                    target="*",
                    detail={
                        "url": url,
                        "path": str(path),
                        "count": 0,
                        "skipped": "dry-run",
                    },
                )
            else:
                count = refresh_kev_cache(self._http, url, path)
                ctx.evidence.audit(
                    actor=self.name,
                    action="kev.refresh",
                    target="*",
                    detail={"url": url, "path": str(path), "count": count},
                )

        cves = load_kev_cves(path)
        if cves:
            ctx.evidence.audit(
                actor=self.name,
                action="kev.loaded",
                target="*",
                detail={"count": len(cves), "path": str(path)},
            )
        else:
            ctx.evidence.audit(
                actor=self.name,
                action="kev.skipped",
                target="*",
                detail={
                    "path": str(path),
                    "reason": "cache missing or unreadable; seed list only",
                },
            )
        return cves

    # ---------- client wiring ----------

    def _ensure_client(self, cfg: GuardrailConfig) -> LlmProvider:
        if self._client is None:
            self._client = HttpLlmClient(
                base_url=cfg.llm_base_url,
                # Egress policy follows the engagement config: loopback is
                # free, remote needs an explicit opt-in (and is redacted
                # unless the operator turned that off).
                allow_remote=bool(getattr(cfg, "llm_allow_remote", False)),
                redact_remote=bool(getattr(cfg, "llm_redact_remote", True)),
                model=cfg.llm_model,
                api_key_env=cfg.llm_api_key_env,
                timeout_sec=cfg.llm_timeout_sec,
                max_tokens=cfg.llm_max_tokens,
            )
        return self._client

    # ---------- exploitability scoring ----------

    def _score_all(
        self, findings: list[dict[str, Any]], kev_cves: tuple[str, ...] = ()
    ) -> dict[int, Exploitability]:
        """Score every finding once: the model path needs the signals in its
        prompt, the fallback path needs them for ordering."""
        return {
            f["id"]: score_exploitability(f, findings, self.known_cves, kev_cves)
            for f in findings
        }

    # ---------- prompt building ----------

    @staticmethod
    def _summarize(
        finding: dict[str, Any], scored: dict[int, Exploitability] | None = None
    ) -> dict[str, Any]:
        """What the model sees. Raw evidence blobs are trimmed — the model needs
        the nature of the finding, not the full response body. The deterministic
        exploitability score is included so the model reasons from the same
        evidence the fallback uses."""
        ev = finding.get("evidence") or {}
        expl = (scored or {}).get(finding["id"])
        return {
            "id": finding["id"],
            "target": finding["target"],
            "severity": finding["severity"],
            "title": finding["title"],
            "module": finding["module"],
            "matched_at": ev.get("matched_at", ""),
            "description": str(ev.get("description", ""))[:300],
            "exploitability": expl.to_dict() if expl is not None else None,
        }

    def _build_prompt(
        self,
        findings: list[dict[str, Any]],
        scored: dict[int, Exploitability] | None = None,
    ) -> str:
        return "Findings to triage:\n" + json.dumps(
            [self._summarize(f, scored) for f in findings], indent=1
        )

    # ---------- response parsing ----------

    @staticmethod
    def _parse_response(
        raw: str, findings: list[dict[str, Any]]
    ) -> list[dict[str, Any]] | None:
        """Return ranked rows aligned to findings, or None if untrustworthy.

        Requirements: valid JSON object, "ranked" array, and every submitted id
        present exactly once. Anything less is treated as a model failure."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            # Models sometimes wrap JSON in ```fences``` despite instructions.
            m = re.search(r"\{.*\}", raw, re.DOTALL)
            if m is None:
                return None
            try:
                data = json.loads(m.group(0))
            except json.JSONDecodeError:
                return None

        ranked = data.get("ranked") if isinstance(data, dict) else None
        if not isinstance(ranked, list) or not ranked:
            return None

        by_id = {f["id"]: f for f in findings}
        rows: list[dict[str, Any]] = []
        seen: set[int] = set()
        for item in ranked:
            if not isinstance(item, dict):
                return None
            fid = item.get("id")
            if not isinstance(fid, int) or fid not in by_id or fid in seen:
                return None
            seen.add(fid)
            priority = item.get("priority", by_id[fid]["severity"])
            if priority not in SEVERITY_ORDER:
                priority = by_id[fid]["severity"]
            rows.append(
                {
                    "finding_id": fid,
                    "priority": priority,
                    "rationale": str(item.get("rationale", ""))[:400],
                }
            )
        if len(rows) != len(findings):
            return None
        return rows

    # ---------- deterministic fallback ----------

    @staticmethod
    def _fallback_rationale(severity: str, expl: Exploitability) -> str:
        base = "deterministic ranking (model unavailable)"
        if not expl.reasons:
            return base
        reasons = "; ".join(expl.reasons[:3])
        return f"{base}: exploitability {expl.score:.2f} ({severity}) — {reasons}"[
            :MAX_RATIONALE
        ]

    @staticmethod
    def _fallback(
        findings: list[dict[str, Any]], scored: dict[int, Exploitability]
    ) -> list[dict[str, Any]]:
        """Exploitability-first ordering, used when the model is down or
        untrustworthy so an engagement never loses its prioritized output.
        Ties fall back to severity, then title — the result is deterministic."""
        ordered = sorted(
            findings,
            key=lambda f: (
                -scored[f["id"]].score,
                SEVERITY_ORDER.get(f["severity"], 4),
                str(f["title"]),
            ),
        )
        return [
            {
                "finding_id": f["id"],
                "priority": f["severity"],
                "rationale": TriagePlugin._fallback_rationale(
                    f["severity"], scored[f["id"]]
                ),
            }
            for f in ordered
        ]

    # ---------- narrative ----------

    @staticmethod
    def _annotate(
        row: dict[str, Any],
        finding: dict[str, Any],
        findings: list[dict[str, Any]],
        expl: Exploitability,
    ) -> dict[str, Any]:
        """Attach the exploitability score and, for high-priority findings, the
        attack path. A model that already wrote a chain is left alone."""
        out = dict(row)
        out["rationale"] = str(row.get("rationale", ""))
        if (
            row["priority"] in ANNOTATED_PRIORITIES or expl.score >= UNPROVEN_CAP
        ) and "ATTACK PATH" not in out["rationale"].upper():
            path = attack_path(finding, findings)
            if path:
                out["rationale"] = f"{out['rationale']} | {path}"
        out["rationale"] = out["rationale"][:MAX_RATIONALE]
        out["exploitability"] = expl.to_dict()
        return out

    # ---------- persistence ----------

    @staticmethod
    def _persist(
        store: EvidenceStore,
        target: str,
        rows: list[dict[str, Any]],
        findings: list[dict[str, Any]],
        rank_from: int = 1,
    ) -> None:
        """Record triage rows, numbered from `rank_from`. Downgraded
        candidates are persisted after the reportable rows, so rank ordering
        keeps reportable output first and one priority filter separates the
        two."""
        by_id = {f["id"]: f for f in findings}
        for i, row in enumerate(rows, start=rank_from):
            f = by_id[row["finding_id"]]
            store.record_triage(
                finding_id=row["finding_id"],
                target=target,
                rank=i,
                priority=row["priority"],
                rationale=row["rationale"],
                evidence_hash=f.get("hash", ""),
            )

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        # The KEV cache extends the known-exploited ids (never the banner
        # tokens) from a local file. It is loaded once per run — outside the
        # scoring loop, which stays offline and deterministic.
        kev_cves = self._load_kev(ctx)
        for target in targets:
            findings = ctx.evidence.findings_for(target)
            if not findings:
                results.append(
                    {
                        "target": target,
                        "ranked": [],
                        "candidates": [],
                        "note": "no findings recorded",
                    }
                )
                continue

            # Gate 1 (Doktrin 3-Gate): partition before anything else. A
            # class the vendor already receives as intended can never be
            # reportable, and the gate is offline and deterministic, so it
            # runs before the model is ever prompted or a score spent.
            verdicts = {f["id"]: policy_class(f, findings) for f in findings}
            candidates = [f for f in findings if verdicts[f["id"]] is not None]
            reportable = [f for f in findings if verdicts[f["id"]] is None]
            cand_rows = [
                {
                    "finding_id": f["id"],
                    "priority": "candidate",
                    "policy_class": verdicts[f["id"]][0],
                    "rationale": "[{}] {}".format(
                        verdicts[f["id"]][0], verdicts[f["id"]][1]
                    ),
                }
                for f in candidates
            ]
            if candidates:
                ctx.evidence.audit(
                    actor="triage",
                    action="triage.policy_class",
                    target=target,
                    detail={
                        "downgraded": [
                            {
                                "id": f["id"],
                                "class": verdicts[f["id"]][0],
                                "reason": verdicts[f["id"]][1],
                            }
                            for f in candidates
                        ],
                        "kept": len(reportable),
                    },
                )

            ctx.evidence.audit(
                actor="triage",
                action="triage.start",
                target=target,
                detail={
                    "findings": len(findings),
                    "reportable": len(reportable),
                    "downgraded": len(candidates),
                    "llm_endpoint": ctx.config.llm_base_url,
                },
            )

            if not reportable:
                # Every finding failed the gate: nothing to rank. Candidates
                # are still persisted — they are research material, and the
                # store must show the class was assessed, not skipped.
                self._persist(ctx.evidence, target, cand_rows, findings)
                ctx.evidence.audit(
                    actor="triage",
                    action="triage.done",
                    target=target,
                    detail={
                        "source": "policy-class gate",
                        "ranked": 0,
                        "candidates": len(cand_rows),
                    },
                )
                results.append(
                    {
                        "target": target,
                        "ranked": [],
                        "candidates": cand_rows,
                        "source": "policy-class gate",
                        "note": "all findings failed the policy-class gate",
                    }
                )
                continue

            # Scoring is offline and deterministic, so it happens in every mode
            # — including dry_run, where the model is never prompted. Only
            # reportable findings are scored: candidates never reach the model.
            scored = self._score_all(reportable, kev_cves)
            ctx.evidence.audit(
                actor="triage",
                action="triage.scored",
                target=target,
                detail={str(fid): round(e.score, 2) for fid, e in scored.items()},
            )

            rows: list[dict[str, Any]]
            if ctx.dry_run:
                ctx.evidence.audit(
                    actor="triage",
                    action="triage.dry_run",
                    target=target,
                    detail={
                        "would_prompt": self._build_prompt(reportable, scored)[:500]
                    },
                )
                rows = self._fallback(reportable, scored)
                source = "dry-run (deterministic fallback)"
            else:
                try:
                    client = self._ensure_client(ctx.config)
                    raw = client.complete(
                        self._build_prompt(reportable, scored), system=SYSTEM_PROMPT
                    )
                    parsed = self._parse_response(raw, reportable)
                except LlmError as exc:
                    parsed = None
                    ctx.evidence.audit(
                        actor="triage",
                        action="triage.llm_failed",
                        target=target,
                        detail={"error": str(exc)},
                    )
                if parsed is None:
                    rows = self._fallback(reportable, scored)
                    source = "fallback (model unavailable or untrustworthy)"
                    ctx.evidence.audit(
                        actor="triage",
                        action="triage.fallback",
                        target=target,
                        detail={"source": source},
                    )
                else:
                    rows = parsed
                    source = f"model:{ctx.config.llm_model}"

            by_id = {f["id"]: f for f in reportable}
            ranked = [
                dict(
                    self._annotate(
                        row,
                        by_id[row["finding_id"]],
                        reportable,
                        scored[row["finding_id"]],
                    ),
                    rank=i,
                )
                for i, row in enumerate(rows, start=1)
            ]
            self._persist(ctx.evidence, target, ranked, reportable)
            if cand_rows:
                self._persist(
                    ctx.evidence,
                    target,
                    cand_rows,
                    findings,
                    rank_from=len(ranked) + 1,
                )
            ctx.evidence.audit(
                actor="triage",
                action="triage.done",
                target=target,
                detail={
                    "source": source,
                    "ranked": len(ranked),
                    "candidates": len(cand_rows),
                },
            )
            results.append(
                {
                    "target": target,
                    "ranked": ranked,
                    "candidates": cand_rows,
                    "source": source,
                }
            )
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(TriagePlugin())
