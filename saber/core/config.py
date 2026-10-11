"""Configuration loading for Saber.

Guardrail policy (by operator decision): all guardrails are SOFT — they warn,
never block, and every one can be disabled here. Saber records this decision in
the run log at startup so it is never silent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_CONFIG = {
    "guardrails": {
        "blast_radius": {
            "enabled": True,        # warn when leaving defaults
            "whitelisted_cves": [],  # empty = no restriction
            "max_sessions": 5,
            "session_timeout_sec": 1800,
        },
        "exploit": {
            "require_confirm": True,    # prompt per exploit session
            "yes_mode": False,           # auto-confirm the whole session
            "dry_run_default": True,
        },
        "audit_log": {
            "enabled": True,             # evidence + audit logging (SOFT per operator)
            "hash_artifacts": True,
        },
    },
    "modules": {
        "recon": {"rate_limit_per_sec": 10},
        "scan": {"nuclei_templates": "default"},
        "triage": {
            "llm_base_url": "http://127.0.0.1:1234/v1",
            "llm_model": "local",
            "llm_api_key_env": "SABER_LLM_API_KEY",
            "llm_timeout_sec": 60,
            "llm_max_tokens": 2048,
        },
        "exploit": {"msfrpc_host": "127.0.0.1", "msfrpc_port": 55552,
                    "msfrpc_ssl": True, "msfrpc_password": "msf",
                    "exploit_specs": [], "post_commands": []},
    },
}

@dataclass
class GuardrailConfig:
    enabled: bool = True
    whitelisted_cves: list[str] = field(default_factory=list)
    max_sessions: int = 5
    session_timeout_sec: int = 1800
    require_confirm: bool = True
    yes_mode: bool = False
    dry_run_default: bool = True
    audit_enabled: bool = True
    hash_artifacts: bool = True
    msfrpc_host: str = "127.0.0.1"
    msfrpc_port: int = 55552
    msfrpc_ssl: bool = True
    msfrpc_password: str = "msf"
    llm_base_url: str = "http://127.0.0.1:1234/v1"
    llm_model: str = "local"
    llm_api_key_env: str = "SABER_LLM_API_KEY"
    llm_timeout_sec: int = 60
    llm_max_tokens: int = 2048
    exploit_specs: list = field(default_factory=list)
    post_commands: list = field(default_factory=list)

    def warnings(self) -> list[str]:
        """Soft warnings shown at startup. Empty when all defaults are kept."""
        out: list[str] = []
        if not self.enabled:
            out.append("blast-radius guardrail DISABLED")
        if self.whitelisted_cves == []:
            out.append("blast-radius CVE whitelist is EMPTY — every module may run")
        if not self.require_confirm:
            out.append("exploit human-confirm DISABLED")
        if self.yes_mode:
            out.append("--yes mode active: entire session auto-confirmed")
        if not self.audit_enabled:
            out.append("AUDIT LOG DISABLED — no evidence trail will be kept")
        return out


def load_config(path: str | Path | None = None) -> GuardrailConfig:
    """Load config, deep-merged over defaults. None → defaults only."""
    data = {}
    if path is not None:
        p = Path(path)
        if p.exists():
            data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        else:
            raise FileNotFoundError(f"config file not found: {p}")

    g = (data or {}).get("guardrails") or {}
    br = g.get("blast_radius") or {}
    ex = g.get("exploit") or {}
    al = g.get("audit_log") or {}
    mods = (data or {}).get("modules") or {}
    triage_mod = mods.get("triage") or {}
    exploit_mod = mods.get("exploit") or {}

    return GuardrailConfig(
        enabled=bool(br.get("enabled", DEFAULT_CONFIG["guardrails"]["blast_radius"]["enabled"])),
        whitelisted_cves=list(br.get("whitelisted_cves", DEFAULT_CONFIG["guardrails"]["blast_radius"]["whitelisted_cves"])),
        max_sessions=int(br.get("max_sessions", DEFAULT_CONFIG["guardrails"]["blast_radius"]["max_sessions"])),
        session_timeout_sec=int(br.get("session_timeout_sec", DEFAULT_CONFIG["guardrails"]["blast_radius"]["session_timeout_sec"])),
        require_confirm=bool(ex.get("require_confirm", DEFAULT_CONFIG["guardrails"]["exploit"]["require_confirm"])),
        yes_mode=bool(ex.get("yes_mode", DEFAULT_CONFIG["guardrails"]["exploit"]["yes_mode"])),
        dry_run_default=bool(ex.get("dry_run_default", DEFAULT_CONFIG["guardrails"]["exploit"]["dry_run_default"])),
        audit_enabled=bool(al.get("enabled", DEFAULT_CONFIG["guardrails"]["audit_log"]["enabled"])),
        hash_artifacts=bool(al.get("hash_artifacts", DEFAULT_CONFIG["guardrails"]["audit_log"]["hash_artifacts"])),
        llm_base_url=str(triage_mod.get("llm_base_url", DEFAULT_CONFIG["modules"]["triage"]["llm_base_url"])),
        llm_model=str(triage_mod.get("llm_model", DEFAULT_CONFIG["modules"]["triage"]["llm_model"])),
        llm_api_key_env=str(triage_mod.get("llm_api_key_env", DEFAULT_CONFIG["modules"]["triage"]["llm_api_key_env"])),
        llm_timeout_sec=int(triage_mod.get("llm_timeout_sec", DEFAULT_CONFIG["modules"]["triage"]["llm_timeout_sec"])),
        llm_max_tokens=int(triage_mod.get("llm_max_tokens", DEFAULT_CONFIG["modules"]["triage"]["llm_max_tokens"])),
        msfrpc_host=str(exploit_mod.get("msfrpc_host", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_host"])),
        msfrpc_port=int(exploit_mod.get("msfrpc_port", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_port"])),
        msfrpc_ssl=bool(exploit_mod.get("msfrpc_ssl", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_ssl"])),
        msfrpc_password=str(exploit_mod.get("msfrpc_password", DEFAULT_CONFIG["modules"]["exploit"]["msfrpc_password"])),
        exploit_specs=list(exploit_mod.get("exploit_specs", DEFAULT_CONFIG["modules"]["exploit"]["exploit_specs"])),
        post_commands=list(exploit_mod.get("post_commands", DEFAULT_CONFIG["modules"]["exploit"]["post_commands"])),
    )
