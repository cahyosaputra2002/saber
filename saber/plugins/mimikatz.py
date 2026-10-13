"""Mimikatz plugin — Windows credential extraction (post-exploitation).

Mimikatz pulls plaintext passwords, NTLM/SHA1 hashes and Kerberos tickets out of
LSASS memory. Saber drives it two ways:

  - "direct": run the mimikatz binary on the local box (needs an admin shell)
  - "msf":    run mimikatz commands inside a Metasploit session that the
              exploit module has already opened

NTLM/SHA1 hashes and plaintext passwords are secrets, so they never reach the
evidence store: every credential finding records only its *shape*
(provider/username/domain/type list) with `redacted: true`, and the audit log
gets the same reduced detail. Raw mimikatz stdout is parsed and then dropped —
it is not carried in the result dict either, since results feed the report.

Binary resolution, scope checks, dry_run and evidence recording follow the same
rules as nmap/vulnscan; the msfrpcd interaction follows exploit.py.
"""

from __future__ import annotations

import re
import subprocess
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.msf import MsfClient, MsfError, MsfProvider
from ..core.plugin import ModuleContext, SaberPlugin

_DEFAULT_MODE = "msf"
_DEFAULT_COMMANDS = ("sekurlsa::logonPasswords",)
_TIMEOUT_SEC = 300

# ./tools/ candidates — the mimikatz archive unpacks into a subfolder.
_BUNDLED = ("x64/mimikatz.exe", "mimikatz.exe",
            "mimikatz/x64/mimikatz.exe", "mimikatz/mimikatz.exe")

_MODES = ("direct", "msf")

# sekurlsa::logonPasswords prints one block per credential provider:
#   msv : / tspkg : / wdigest : / kerberos : / ssp : / credman : / cloudap :
_PROVIDER_RE = re.compile(
    r"^\s*(msv|tspkg|wdigest|kerberos|ssp|credman|cloudap)\s*:\s*$")

# Inside a block the fields are tab-indented with a leading star:
#   * Username : Administrator   * NTLM : 31d6cfe0d16ae931b73c59d7e0c089c0
_FIELD_RE = re.compile(
    r"^\s*\*\s*(Username|Domain|NTLM|SHA1|Password(?:\s*\(raw\))?)\s*:\s*(.*?)\s*$")

# "ERROR kuhl_m_sekurlsa_acquireLSA ; Logon list" / "Opening process : ERROR"
_ERROR_RE = re.compile(r"^\s*(?:Opening process\s*:\s*ERROR|ERROR\b.*)$")

# mimikatz prints "(null)" where a secret was not cached — that is not a
# credential, so a block yielding only absent values is dropped.
_ABSENT = {"", "(null)"}

_TYPE_OF = {"NTLM": "NTLM", "SHA1": "SHA1",
            "Password": "password", "Password (raw)": "password"}


def _parse_credentials(stdout: str) -> list[dict[str, Any]]:
    """Reduce mimikatz stdout to redacted credential descriptors.

    One entry per (provider, username, domain) that yielded at least one
    extractable secret type. Secret values are discarded HERE, not later: the
    evidence store and the returned result dict only ever see the shape of a
    credential.
    """
    creds: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()
    provider = ""
    current: dict[str, str] | None = None

    def _flush() -> None:
        nonlocal current
        if current is None:
            return
        types = sorted({_TYPE_OF[k] for k, v in current.items()
                        if k in _TYPE_OF and v.strip() not in _ABSENT})
        if types:
            key = (provider, current.get("Username", ""),
                   current.get("Domain", ""))
            if key not in seen:
                seen.add(key)
                creds.append({
                    "provider": provider,
                    "username": current.get("Username", ""),
                    "domain": current.get("Domain", ""),
                    "credential_type": types,
                    "redacted": True,
                })
        current = None

    for line in stdout.splitlines():
        match = _PROVIDER_RE.match(line)
        if match:
            _flush()
            provider = match.group(1)
            current = {}
            continue
        if current is not None:
            field = _FIELD_RE.match(line)
            if field:
                current[field.group(1)] = field.group(2)
    _flush()
    return creds


def _parse_errors(stdout: str) -> list[str]:
    """Collect mimikatz's own error lines, de-duplicated, short."""
    seen: set[str] = set()
    out: list[str] = []
    for line in stdout.splitlines():
        if _ERROR_RE.match(line):
            text = line.strip()[:160]
            if text not in seen:
                seen.add(text)
                out.append(text)
    return out


def _summarize(credentials: list[dict[str, Any]],
               errors: list[str]) -> list[dict[str, str]]:
    """Finding summaries safe to return in the result dict (no secrets)."""
    out = [{"severity": "critical",
            "title": f"credential extracted: {c['username']}@{c['domain']} "
                     f"({c['provider']})"}
           for c in credentials]
    out += [{"severity": "medium", "title": f"mimikatz error: {e}"}
            for e in errors]
    return out


class MimikatzPlugin(SaberPlugin):
    name = "mimikatz"
    risk_level = "exploit"   # post-exploitation: needs confirmation, honors dry_run

    def __init__(self, binary: str | None = None,
                 mode: str = "msf",
                 commands: tuple[str, ...] = _DEFAULT_COMMANDS,
                 timeout_sec: int = _TIMEOUT_SEC,
                 runner: Any = None,
                 msf_client: MsfProvider | None = None) -> None:
        """`runner` injects the subprocess call (mode "direct") and
        `msf_client` injects the Metasploit RPC surface (mode "msf"), so tests
        never spawn a binary or talk to msfrpcd."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.mode = mode
        self._explicit_mode = mode != _DEFAULT_MODE
        self.commands = tuple(commands)
        self._explicit_commands = tuple(commands) != _DEFAULT_COMMANDS
        self.timeout_sec = timeout_sec
        self._runner = runner or run_binary
        self._explicit_client = msf_client is not None
        self._client: MsfProvider | None = msf_client

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset parameters from saber.yaml at run time (see exploit.py).

        Explicit constructor arguments always win; the rest are read fresh on
        every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_binary and cfg.mimikatz_binary:
            self._binary = cfg.mimikatz_binary
        if not self._explicit_mode:
            self.mode = cfg.mimikatz_mode
        if not self._explicit_commands:
            self.commands = tuple(cfg.mimikatz_commands or ())
        if not self._explicit_client:
            self._client = MsfClient(server=cfg.msfrpc_host,
                                     port=cfg.msfrpc_port,
                                     ssl=cfg.msfrpc_ssl,
                                     password=cfg.msfrpc_password)

    # ---------- direct mode ----------

    def _run_direct(self, targets: list[str],
                    ctx: ModuleContext) -> dict[str, Any]:
        exe = find_binary("mimikatz", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "mimikatz binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target,
                                   detail={"reason": decision.reason})
                continue

            # mimikatz CLI takes commands as argv and terminates on "exit".
            argv = [exe, *self.commands, "exit"]

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name, action="mimikatz.dry_run",
                                   target=target,
                                   detail={"mode": "direct", "would_run": argv})
                results.append({"target": target, "mode": "direct",
                                "credentials": [], "findings": [],
                                "dry_run": True})
                continue

            ctx.evidence.audit(actor=self.name, action="mimikatz.start",
                               target=target, detail={"argv": argv})
            try:
                proc = self._runner(argv, self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="mimikatz.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec})
                results.append({"target": target, "mode": "direct",
                                "credentials": [], "findings": [],
                                "error": "timeout"})
                continue
            except PermissionError as exc:
                # Not elevated: mimikatz cannot even open LSASS.
                ctx.evidence.audit(actor=self.name, action="mimikatz.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "mode": "direct",
                                "credentials": [], "findings": [],
                                "error": "mimikatz requires administrator privileges"})
                continue
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="mimikatz.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "mode": "direct",
                                "credentials": [], "findings": [],
                                "error": str(exc)})
                continue

            stdout = proc.stdout or ""
            credentials = _parse_credentials(stdout)
            errors = _parse_errors(stdout)
            self._record(ctx, target, credentials, errors)
            ctx.evidence.audit(actor=self.name, action="mimikatz.done",
                               target=target,
                               detail={"credentials": len(credentials),
                                       "errors": len(errors),
                                       "returncode": proc.returncode})
            results.append({"target": target, "mode": "direct",
                            "credentials": credentials,
                            "findings": _summarize(credentials, errors),
                            "returncode": proc.returncode})
        return {"module": self.name, "results": results}

    # ---------- msf mode ----------

    def _run_msf(self, targets: list[str],
                 ctx: ModuleContext) -> dict[str, Any]:
        # Fail fast if the daemon is unreachable — nothing else can work.
        # Skipped in dry_run: reporting intent must never open a connection.
        assert self._client is not None
        if not ctx.dry_run:
            try:
                self._client.connect()
            except MsfError as exc:
                return {"module": self.name, "results": [], "error": str(exc)}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target,
                                   detail={"reason": decision.reason})
                continue

            if ctx.dry_run:
                ctx.evidence.audit(actor=self.name, action="mimikatz.dry_run",
                                   target=target,
                                   detail={"mode": "msf",
                                           "would_run": list(self.commands)})
                results.append({"target": target, "mode": "msf",
                                "credentials": [], "findings": [],
                                "dry_run": True})
                continue

            try:
                sessions = self._client.list_sessions()
            except MsfError as exc:
                ctx.evidence.audit(actor=self.name, action="sessions.list_failed",
                                   target=target, detail={"error": str(exc)})
                sessions = {}

            if not sessions:
                ctx.evidence.audit(actor=self.name, action="mimikatz.no_session",
                                   target=target, detail={})
                results.append({
                    "target": target, "mode": "msf",
                    "credentials": [], "findings": [],
                    "error": "no open metasploit sessions — "
                             "run the exploit module first",
                })
                continue

            credentials, errors = self._run_in_sessions(ctx, target, sessions)
            self._record(ctx, target, credentials, errors)
            ctx.evidence.audit(actor=self.name, action="mimikatz.done",
                               target=target,
                               detail={"sessions": list(sessions),
                                       "credentials": len(credentials),
                                       "errors": len(errors)})
            results.append({"target": target, "mode": "msf",
                            "sessions": list(sessions),
                            "credentials": credentials,
                            "findings": _summarize(credentials, errors)})
        return {"module": self.name, "results": results}

    def _run_in_sessions(self, ctx: ModuleContext, target: str,
                         sessions: dict[int, dict[str, Any]]
                         ) -> tuple[list[dict[str, Any]], list[str]]:
        """Run every mimikatz command in every open session, reducing the
        combined output to redacted credentials."""
        assert self._client is not None
        credentials: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        errors: list[str] = []

        for sid in sessions:
            for cmd in self.commands:
                try:
                    out = self._client.session_run(sid, cmd)
                except MsfError as exc:
                    ctx.evidence.audit(actor=self.name,
                                       action="session.command_failed",
                                       target=target,
                                       detail={"session": sid, "command": cmd,
                                               "error": str(exc)})
                    continue
                # Output is logged by length only: it carries hashes/passwords.
                ctx.evidence.audit(actor=self.name, action="session.command",
                                   target=target,
                                   detail={"session": sid, "command": cmd,
                                           "output_chars": len(out or "")})
                for cred in _parse_credentials(out or ""):
                    key = (cred["provider"], cred["username"], cred["domain"])
                    if key not in seen:
                        seen.add(key)
                        credentials.append(cred)
                for err in _parse_errors(out or ""):
                    if err not in errors:
                        errors.append(err)
        return credentials, errors

    # ---------- findings ----------

    def _record(self, ctx: ModuleContext, target: str,
                credentials: list[dict[str, Any]],
                errors: list[str]) -> None:
        for cred in credentials:
            ctx.evidence.record_finding(Finding(
                module=self.name, target=target, severity="critical",
                title=f"credential extracted: {cred['username']}@"
                      f"{cred['domain']} ({cred['provider']})",
                evidence=cred,
            ))
            # Reduced shape only — never the hash or the password value.
            ctx.evidence.audit(actor=self.name, action="credential.extracted",
                               target=target,
                               detail={"provider": cred["provider"],
                                       "username": cred["username"],
                                       "domain": cred["domain"],
                                       "types": list(cred["credential_type"])})
        for err in errors:
            ctx.evidence.record_finding(Finding(
                module=self.name, target=target, severity="medium",
                title=f"mimikatz error: {err}",
                evidence={"error": err},
            ))
            ctx.evidence.audit(actor=self.name, action="credential.error",
                               target=target,
                               detail={"error": err})

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)
        if self.mode not in _MODES:
            ctx.evidence.audit(actor=self.name, action="mode.invalid",
                               target="*", detail={"mode": self.mode})
            return {"module": self.name, "results": [],
                    "error": f"unknown mimikatz mode: {self.mode!r} "
                             f"(expected one of: {', '.join(_MODES)})"}
        if self.mode == "direct":
            return self._run_direct(targets, ctx)
        return self._run_msf(targets, ctx)


from ..core.registry import registry  # noqa: E402

registry.register(MimikatzPlugin())
