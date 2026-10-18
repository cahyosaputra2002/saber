"""THC-Hydra online credential brute force.

Exploit-level capability: the module guesses credentials on a live service.
Three deliberate limits keep it from wrecking the accounts it audits:

  * `-e nsr` first — three near-silent guesses per login (empty password,
    same as login, reversed login) that catch weak-but-real misconfigurations
    without a wordlist. A wordlist stage only runs when that finds nothing.
  * `-f` stop-on-first-hit, so a found credential ends the run instead of
    hammering the rest of the list.
  * `max_attempts` truncates the wordlist: the cap is enforced on disk, so a
    configured limit is a real limit and not just a reported estimate.

Recovered passwords are never printed or logged: the evidence store gets a
truncated hash of the password (credential identity without the secret), the
same treatment mimikatz gives extracted secrets.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.plugin import ModuleContext, SaberPlugin
from ..core.evidence import Finding

# tools/ candidates. Windows archives unpack into subfolders. hydra has no
# native Windows build: the last entries are the WSL bridge (see
# tools/hydra/hydra_wsl.py) — hydra itself is installed once inside WSL.
_BUNDLED = ("hydra.exe", "hydra/hydra.exe", "hydra/hydra",
            "hydra/hydra_wsl.py")

_DEFAULT_TIMEOUT_SEC = 600
_DEFAULT_WORDLIST = ""          # empty = wordlist stage disabled
_DEFAULT_MAX_ATTEMPTS = 0       # 0 = no cap beyond the wordlist itself

# hydra: [22][ssh] host: 10.0.0.1 login: root password: hunter2
_HIT_RE = re.compile(
    r"\[+\d*\]\[(?P<svc>[^\]]+)\]\s+host:\s*(?P<host>\S+)\s+"
    r"login:\s*(?P<login>\S+)\s+password:\s*(?P<password>.+?)\s*$")

# hydra marks a refused guess this way; such a line is not a credential.
_FAIL_MARKERS = ("[AUTHENTICATION FAILED]", "[ATTEMPT]")

# Ports that lock accounts aggressively (domain controllers, RDP, LDAP) — the
# wordlist stage is refused there unless the operator asks for it explicitly.
_LOCKOUT_PORTS = {"445", "3389", "389"}


def _hash_pw(password: str) -> str:
    """Password identity without the secret — same treatment as mimikatz."""
    return hashlib.sha256(password.encode("utf-8", "replace")).hexdigest()[:16]


def _count_lines(path: str) -> int:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return sum(1 for _ in fh)


class HydraPlugin(SaberPlugin):
    name = "hydra"
    risk_level = "exploit"   # guesses live credentials; --yes or prompt gate

    def __init__(self, binary: str | None = None,
                 service: str | None = None,
                 timeout_sec: int = _DEFAULT_TIMEOUT_SEC,
                 wordlist: str = _DEFAULT_WORDLIST,
                 max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
                 login: str = "",
                 login_file: str = "",
                 runner: Any = None) -> None:
        """`runner` injects the subprocess call so tests never spawn hydra."""
        self._binary = binary
        self._explicit_binary = binary is not None
        self.service = service or ""
        self.timeout_sec = timeout_sec
        self.wordlist = wordlist
        self.max_attempts = max_attempts
        self.login = login
        self.login_file = login_file
        self._runner = runner or run_binary

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        cfg = ctx.config
        if not self._explicit_binary and cfg.hydra_binary:
            self._binary = cfg.hydra_binary
        if self.timeout_sec == _DEFAULT_TIMEOUT_SEC:
            self.timeout_sec = cfg.hydra_timeout_sec
        if self.wordlist == _DEFAULT_WORDLIST:
            self.wordlist = cfg.hydra_wordlist
        if self.max_attempts == _DEFAULT_MAX_ATTEMPTS:
            self.max_attempts = cfg.hydra_max_attempts

    # ---------- argv ----------

    def _build_argv(self, exe: str, host: str, service: str,
                    port: str, use_wordlist: bool) -> list[str]:
        # The WSL bridge is a Python script, so run it with the current
        # interpreter — same trick the sqlmap plugin uses for sqlmap.py.
        if exe.lower().endswith("_wsl.py"):
            argv = [sys.executable or "python", exe]
        else:
            argv = [exe]
        if port:
            argv.append(f"{host}:{port}")
        else:
            argv.append(host)
        argv.append(service)
        argv.extend(["-e", "nsr"])              # empty / same-as-login / reversed
        argv.append("-f")                     # stop on first valid credential
        argv.append("-t")                # one task: stay polite
        argv.append("1")
        if use_wordlist and self._wordlist_path():
            argv += ["-P", self._wordlist_path()]
            if self.login_file and Path(self.login_file).exists():
                argv += ["-L", self.login_file]
            elif self.login:
                argv += ["-l", self.login]
        elif self.login_file and Path(self.login_file).exists():
            argv += ["-L", self.login_file]
        elif self.login:
            argv += ["-l", self.login]
        return argv

    def _wordlist_path(self) -> str | None:
        """The wordlist, truncated to `max_attempts` lines when that cap is set.

        hydra has no per-login attempt-count flag, so the cap is enforced by
        feeding it a file that is already the right size; the truncation also
        makes the dry-run budget an honest number.
        """
        if not self.wordlist or not Path(self.wordlist).exists():
            return None
        if not self.max_attempts or _count_lines(self.wordlist) <= self.max_attempts:
            return self.wordlist
        fd, tmp = tempfile.mkstemp(prefix="saber-hydra-wl-", suffix=".txt")
        try:
            with open(self.wordlist, encoding="utf-8", errors="replace") as src, \
                    open(fd, "w", encoding="utf-8") as dst:
                for i, line in enumerate(src):
                    if i >= self.max_attempts:
                        break
                    dst.write(line)
        except OSError:
            os.unlink(tmp)
            return self.wordlist
        return tmp

    # ---------- parsing ----------

    @staticmethod
    def _parse_hits(stdout: str) -> list[dict[str, Any]]:
        """Reduce hydra output to redacted credential descriptors.

        A hit line carries the real password; we keep login + service + a
        password hash and drop the plaintext here, not later. Failed-guess
        lines reuse the login:/password: shape and are filtered by marker.
        """
        hits: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for line in stdout.splitlines():
            hit = _HIT_RE.search(line)
            if not hit:
                continue
            password = hit.group("password").strip()
            if password.startswith(_FAIL_MARKERS):
                continue
            svc, host, login = hit.group("svc"), hit.group("host"), hit.group("login")
            key = (svc, host, login)
            if key in seen:
                continue
            seen.add(key)
            hits.append({
                "service": svc,
                "host": host,
                "login": login,
                "password_sha256": _hash_pw(password),
                "redacted": True,
            })
        return hits

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        exe = find_binary("hydra", self._binary, bundled=_BUNDLED)
        if exe is None:
            ctx.evidence.audit(actor=self.name, action="binary.missing",
                               target="*", detail={})
            return {"module": self.name, "results": [],
                    "error": "hydra binary not found"}

        results: list[dict[str, Any]] = []
        for target in targets:
            decision = ctx.scope.check(target)
            if not decision:
                ctx.evidence.audit(actor=self.name, action="target.skipped",
                                   target=target, detail={"reason": decision.reason})
                continue

            service, port, host = self._service_for(target)
            if not service:
                ctx.evidence.audit(actor=self.name, action="service.unknown",
                                   target=target)
                results.append({"target": target, "findings": [],
                                "error": "service could not be inferred "
                                         "(use hydra://service:port@host)"})
                continue

            wl_size = self._wordlist_size()
            budget = self._guess_budget(wl_size)

            if ctx.dry_run:
                argv = self._build_argv(exe, host, service, port,
                                        use_wordlist=bool(wl_size))
                ctx.evidence.audit(actor=self.name, action="hydra.dry_run",
                                   target=target,
                                   detail={"would_run": argv,
                                           "stage": "wordlist" if wl_size else "nsr",
                                           "wordlist": self.wordlist or None,
                                           "wordlist_size": wl_size,
                                           "max_attempts": budget})
                results.append({"target": target, "findings": [],
                                "dry_run": True,
                                "stage": "wordlist" if wl_size else "nsr",
                                "max_attempts": budget})
                continue

            # Stage 1: three pattern guesses per login, no wordlist noise.
            argv = self._build_argv(exe, host, service, port,
                                    use_wordlist=False)
            ctx.evidence.audit(actor=self.name, action="hydra.start",
                               target=target,
                               detail={"stage": "nsr", "max_attempts": 3})
            hits, err = self._run_once(argv, target, ctx)

            # Stage 2: wordlist, only when stage 1 found nothing and the
            # service is not one that locks accounts on a burst of failures.
            if not hits and wl_size:
                if port in _LOCKOUT_PORTS:
                    ctx.evidence.audit(actor=self.name, action="hydra.lockout_skip",
                                       target=target,
                                       detail={"port": port,
                                               "reason": "lockout-sensitive port"})
                else:
                    argv2 = self._build_argv(exe, host, service,
                                             port, use_wordlist=True)
                    ctx.evidence.audit(actor=self.name, action="hydra.start",
                                       target=target,
                                       detail={"stage": "wordlist",
                                               "wordlist_size": wl_size,
                                               "max_attempts": budget})
                    hits2, err2 = self._run_once(argv2, target, ctx)
                    hits.extend(hits2)
                    err = err2 or err

            findings: list[dict[str, Any]] = []
            for hit in hits:
                ctx.evidence.record_finding(Finding(
                    module=self.name, target=target, severity="critical",
                    title=f"valid credential: {hit['service']} {hit['login']}",
                    evidence=hit,
                ))
                findings.append(hit)

            ctx.evidence.audit(actor=self.name, action="hydra.done",
                               target=target, detail={"hits": len(findings)})
            results.append({"target": target, "findings": findings,
                            **({"error": err} if err else {})})
        return {"module": self.name, "results": results}

    def _run_once(self, argv: list[str], target: str,
                  ctx: ModuleContext) -> tuple[list[dict[str, Any]], str]:
        """Run one hydra invocation, return (hits, error_string)."""
        try:
            proc = self._runner(argv, self.timeout_sec)
        except subprocess.TimeoutExpired:
            ctx.evidence.audit(actor=self.name, action="hydra.timeout",
                               target=target,
                               detail={"timeout": self.timeout_sec})
            return [], "timeout"
        except OSError as exc:
            ctx.evidence.audit(actor=self.name, action="hydra.error",
                               target=target, detail={"error": str(exc)})
            return [], str(exc)

        hits = self._parse_hits(proc.stdout or "")
        err = ""
        if proc.returncode != 0 and not hits:
            stderr = (proc.stderr or "").strip().splitlines()
            err = stderr[-1] if stderr else f"exit {proc.returncode}"
        return hits, err

    # ---------- helpers ----------

    def _wordlist_size(self) -> int:
        if self.wordlist and Path(self.wordlist).exists():
            size = _count_lines(self.wordlist)
            if self.max_attempts and size > self.max_attempts:
                return self.max_attempts
            return size
        return 0

    def _guess_budget(self, wl_size: int) -> int:
        """Upper bound on guesses, for the dry-run report only."""
        users = 1
        if self.login_file and Path(self.login_file).exists():
            users = _count_lines(self.login_file)
        return 3 * users + (users * wl_size if wl_size else 0)

    def _service_for(self, target: str) -> tuple[str, str, str]:
        """`hydra://ssh:22@host` -> ('ssh', '22', 'host').

        hydra wants a bare host on its command line, so the scheme form is
        stripped here rather than handed to the binary.
        """
        service, port = self.service, ""
        host = target
        if "://" in target:
            _, rest = target.split("://", 1)
            if "@" in rest:
                cred, host = rest.rsplit("@", 1)
            else:
                cred, host = "", rest
            m = re.match(r"^(?P<svc>[a-zA-Z0-9_-]+)(?::(?P<port>\d+))?$", cred)
            if m:
                service = m.group("svc")
                port = m.group("port") or ""
        elif ":" in target and not _looks_like_ipv6(target):
            maybe_host, _, maybe_port = target.rpartition(":")
            if maybe_port.isdigit():
                host, port = maybe_host, maybe_port
        return service.lower(), port, host


def _looks_like_ipv6(host: str) -> bool:
    return host.count(":") > 1


from ..core.registry import registry  # noqa: E402

registry.register(HydraPlugin())
