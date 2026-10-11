"""Triage plugin — prioritize findings via an LLM, with a deterministic fallback.

The model ranks findings by real exploitability (context-aware: an exposed
development panel on a production box is worse than the raw severity says; a
"critical" CVE behind a firewall may be less urgent). It answers in strict JSON.

Design rules that make this safe to actually run:
  - the model NEVER decides what gets exploited. It produces a ranked list with
    rationale. An operator reads it and decides.
  - model output is untrusted: malformed / partial / hallucinated responses are
    detected and the run degrades to severity ordering, never crashes.
  - an unreachable model is not a hard stop. Triage still produces a usable
    (deterministic) ranking; the audit log records that the model was skipped.
  - passive risk level: triage reads recorded findings and sends them to the
    configured LLM endpoint only. No target is ever touched.

Send-to-LLM data note: findings describe the target's actual weaknesses. Point
llm_base_url at a server you control unless the engagement allows exfiltrating
findings to a third party. This is recorded in the audit log on every run.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from ..core.config import GuardrailConfig
from ..core.evidence import EvidenceStore
from ..core.llm import HttpLlmClient, LlmError, LlmProvider
from ..core.plugin import ModuleContext, SaberPlugin

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

SYSTEM_PROMPT = """\
You are a penetration-test triage assistant for an AUTHORIZED engagement.
Rank the findings by real-world exploitability and business impact, not raw
severity alone. Consider exposure, exploit prerequisites, and chained value.
Reply with ONLY a JSON object, no prose, matching exactly:
{"ranked": [{"id": <finding id int>, "priority": <one of critical|high|medium|low|info>, "rationale": "<one short sentence>"}]}
Every submitted finding id MUST appear exactly once."""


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


class TriagePlugin(SaberPlugin):
    name = "triage"
    risk_level = "passive"

    def __init__(self, client: LlmProvider | None = None) -> None:
        """`client` is normally built from config on first use; inject one for
        hermetic tests."""
        self._client = client

    # ---------- client wiring ----------

    def _ensure_client(self, cfg: GuardrailConfig) -> LlmProvider:
        if self._client is None:
            self._client = HttpLlmClient(
                base_url=cfg.llm_base_url,
                model=cfg.llm_model,
                api_key_env=cfg.llm_api_key_env,
                timeout_sec=cfg.llm_timeout_sec,
                max_tokens=cfg.llm_max_tokens,
            )
        return self._client

    # ---------- prompt building ----------

    @staticmethod
    def _summarize(finding: dict[str, Any]) -> dict[str, Any]:
        """What the model sees. Raw evidence blobs are trimmed — the model needs
        the nature of the finding, not the full response body."""
        ev = finding.get("evidence") or {}
        return {
            "id": finding["id"],
            "target": finding["target"],
            "severity": finding["severity"],
            "title": finding["title"],
            "module": finding["module"],
            "matched_at": ev.get("matched_at", ""),
            "description": str(ev.get("description", ""))[:300],
        }

    def _build_prompt(self, findings: list[dict[str, Any]]) -> str:
        return "Findings to triage:\n" + json.dumps(
            [self._summarize(f) for f in findings], indent=1
        )

    # ---------- response parsing ----------

    @staticmethod
    def _parse_response(raw: str, findings: list[dict[str, Any]]) -> list[dict[str, Any]] | None:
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
            rows.append({
                "finding_id": fid,
                "priority": priority,
                "rationale": str(item.get("rationale", ""))[:400],
            })
        if len(rows) != len(findings):
            return None
        return rows

    # ---------- deterministic fallback ----------

    @staticmethod
    def _fallback(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Severity ordering. Used when the model is down or untrustworthy so an
        engagement never loses its prioritized output."""
        ordered = sorted(
            findings,
            key=lambda f: (SEVERITY_ORDER.get(f["severity"], 4), f["title"]),
        )
        return [
            {"finding_id": f["id"], "priority": f["severity"],
             "rationale": "severity-based ranking (model unavailable)"}
            for f in ordered
        ]

    # ---------- persistence ----------

    @staticmethod
    def _persist(store: EvidenceStore, target: str,
                 rows: list[dict[str, Any]], findings: list[dict[str, Any]]) -> None:
        by_id = {f["id"]: f for f in findings}
        for i, row in enumerate(rows, start=1):
            f = by_id[row["finding_id"]]
            store.record_triage(
                finding_id=row["finding_id"], target=target, rank=i,
                priority=row["priority"], rationale=row["rationale"],
                evidence_hash=f.get("hash", ""),
            )

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        results: list[dict[str, Any]] = []
        for target in targets:
            findings = ctx.evidence.findings_for(target)
            if not findings:
                results.append({"target": target, "ranked": [], "note": "no findings recorded"})
                continue

            ctx.evidence.audit(actor="triage", action="triage.start", target=target,
                               detail={"findings": len(findings),
                                       "llm_endpoint": ctx.config.llm_base_url})

            rows: list[dict[str, Any]]
            if ctx.dry_run:
                ctx.evidence.audit(actor="triage", action="triage.dry_run", target=target,
                                   detail={"would_prompt": self._build_prompt(findings)[:500]})
                rows = self._fallback(findings)
                source = "dry-run (severity fallback)"
            else:
                try:
                    client = self._ensure_client(ctx.config)
                    raw = client.complete(self._build_prompt(findings), system=SYSTEM_PROMPT)
                    parsed = self._parse_response(raw, findings)
                except LlmError as exc:
                    parsed = None
                    ctx.evidence.audit(actor="triage", action="triage.llm_failed",
                                       target=target, detail={"error": str(exc)})
                if parsed is None:
                    rows = self._fallback(findings)
                    source = "fallback (model unavailable or untrustworthy)"
                    ctx.evidence.audit(actor="triage", action="triage.fallback",
                                       target=target, detail={"source": source})
                else:
                    rows = parsed
                    source = f"model:{ctx.config.llm_model}"

            ranked_out = [dict(row, rank=i) for i, row in enumerate(rows, start=1)]
            self._persist(ctx.evidence, target, rows, findings)
            ctx.evidence.audit(actor="triage", action="triage.done", target=target,
                               detail={"source": source, "ranked": len(rows)})
            results.append({"target": target, "ranked": ranked_out, "source": source})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(TriagePlugin())
