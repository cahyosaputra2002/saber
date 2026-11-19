"""Plugin contract. Every Saber module (recon/scan/exploit/audit) implements this."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from .config import GuardrailConfig
from .evidence import EvidenceStore
from .scope import ScopeGate


@dataclass
class ModuleContext:
    """Passed into every plugin run. Plugins must never touch targets directly —
    they route network actions through `scope.check()` first."""

    scope: ScopeGate
    evidence: EvidenceStore
    config: GuardrailConfig
    dry_run: bool = False
    yes_mode: bool = False


class SaberPlugin(ABC):
    """A Saber active-security module.

    risk_level controls the guardrail path: 'passive' modules run freely,
    'active' modules respect dry_run, 'exploit' modules additionally require
    confirmation (unless yes_mode).
    """

    name: str = "base"
    risk_level: str = "active"  # passive | active | exploit

    # True for modules whose target is a FILESYSTEM artifact (a capture file or
    # a directory of captures) rather than a network host. The CLI then passes
    # such a target through without a host scope check, because the only
    # meaningful boundary for it is the URL inside the capture — which the
    # module gates itself, per capture. Host targets are never affected.
    accepts_capture_paths: bool = False

    @abstractmethod
    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        """Execute against `targets`. Returns a JSON-serializable result dict.

        Contract:
        - check ctx.scope.check(target) before every network action on a target
        - honor ctx.dry_run: report what WOULD be sent, send nothing
        - record findings via ctx.evidence.record_finding(...)
        - return {"module": self.name, "results": [...]}
        """
        raise NotImplementedError
