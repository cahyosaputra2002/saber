"""Hashcrack plugin — offline password recovery for hashes and ZIP archives.

Ported to the saber contract from tooltest/modules/crack.py (the operator's
own toolkit), offline half only: hash identification by hex length, a flat
dictionary attack over md5/sha1/sha224/sha256/sha384/sha512 plus NTLM (via a
pure-Python MD4, because OpenSSL 3 removed MD4), and ZIP password recovery
through stdlib zipfile. The online brute force of the original module (HTTP
Basic Auth, form login) is deliberately NOT ported — guessing credentials on
a live service is the hydra plugin's job in saber.

risk_level is "active" rather than "passive" because a dictionary attack is
real work against recovered material: it honors ctx.dry_run (which records
the plan — mode, algorithms, wordlist, candidate budget — without testing a
single candidate) and refuses to run without an operator-configured
wordlist. Recovered plaintexts are never written down: the evidence store
and the returned results carry only sha256-16 of the secret, the same
treatment the hydra plugin gives recovered passwords.

Targets are offline artifacts, not hosts: a bare hex hash, a file with one
hash per line, or an encrypted .zip. Nothing here touches the network, so
the scope gate — which resolves hostnames to addresses before allowing an
action — does not apply: a hash string is not a resolvable host, and there
is no network action to gate. The guardrails that matter here are dry_run
plus the wordlist requirement.

When a hashcat binary resolves (find_binary: constructor/config argument ->
HASHCAT_BINARY env -> ./tools/... -> PATH) the hash attack runs on GPU once
per algorithm and the cracked pot is mapped back by hash string; without it
the same attack runs on the CPU. ZIP recovery is always stdlib zipfile,
because the bridge is for raw hashes only.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
import threading
import time
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from ..core.binary import find_binary, run_binary
from ..core.evidence import Finding
from ..core.plugin import ModuleContext, SaberPlugin

# Hex length -> candidate algorithms (tooltest's table). A 32-hex digest is
# ambiguous between md5 and ntlm, so both are tried; every other length maps
# to exactly one algorithm.
HASH_BY_LEN: dict[int, tuple[str, ...]] = {
    32: ("md5", "ntlm"),
    40: ("sha1",),
    56: ("sha224",),
    64: ("sha256",),
    96: ("sha384",),
    128: ("sha512",),
}

# hashcat hash-mode per algorithm, checked against the hashcat 7.1.2
# example-hashes table shipped in the operator's toolkit.
HASHCAT_MODES: dict[str, int] = {
    "md5": 0, "ntlm": 1000, "sha1": 100, "sha224": 1300,
    "sha256": 1400, "sha384": 10800, "sha512": 1700,
}

# tools/ candidates for the optional GPU bridge. Windows archives unpack
# into subfolders, so more than one candidate is normal.
_BUNDLED = ("hashcat.exe", "hashcat/hashcat.exe", "hashcat/hashcat64.exe")

# WinZip AES compression method: stdlib zipfile cannot decrypt it, so such
# archives are reported honestly instead of silently failing.
_AES = 99

# ZIP flag bit 0: the entry is encrypted with traditional ZipCrypto.
_MASK_ENCRYPTED = 0x1

_DEFAULT_TIMEOUT_SEC = 3600


def _md4(data: bytes) -> bytes:
    """Pure-Python MD4 (OpenSSL 3.x no longer exposes it via hashlib)."""
    def f(x: int, y: int, z: int) -> int:
        return (x & y) | (~x & z)

    def g(x: int, y: int, z: int) -> int:
        return (x & y) | (x & z) | (y & z)

    def h(x: int, y: int, z: int) -> int:
        return x ^ y ^ z

    def rot(n: int, b: int) -> int:
        return ((n << b) | (n >> (32 - b))) & 0xFFFFFFFF

    msg = bytearray(data)
    msg.append(0x80)
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += (len(data) * 8).to_bytes(8, "little")

    rounds = (
        (list(range(16)), (3, 7, 11, 19), f, 0),
        ([0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15],
         (3, 5, 9, 13), g, 0x5A827999),
        ([0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15],
         (3, 9, 11, 15), h, 0x6ED9EBA1),
    )
    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for off in range(0, len(msg), 64):
        x = [int.from_bytes(msg[off + i * 4: off + i * 4 + 4], "little")
             for i in range(16)]
        a, b, c, d = a0, b0, c0, d0
        for idxs, shifts, fn, const in rounds:
            for i in range(16):
                v = (a + fn(b, c, d) + x[idxs[i]] + const) & 0xFFFFFFFF
                v = rot(v, shifts[i % 4])
                a, b, c, d = d, v, b, c
        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF
    return b"".join(n.to_bytes(4, "little") for n in (a0, b0, c0, d0))


def _digest(algo: str, word: str) -> str | None:
    """Hex digest of `word` under `algo`; ntlm is MD4 over UTF-16LE.

    Returns None for an algorithm hashlib cannot build (never an exception
    in the caller's hot loop).
    """
    try:
        if algo == "ntlm":
            return _md4(word.encode("utf-16le")).hex()
        return hashlib.new(algo, word.encode("utf-8", "ignore")).hexdigest()
    except Exception:
        return None


def _secret_id(secret: str) -> str:
    """Secret identity without the secret — the hydra plugin's treatment."""
    return hashlib.sha256(secret.encode("utf-8", "replace")).hexdigest()[:16]


def identify_hash(h: str) -> list[str]:
    """Candidate algorithms for a hex digest, keyed on length.

    A digest is a candidate only when it is pure lowercase-able hex and of a
    known length; anything else yields [] and the caller reports it as
    unrecognized instead of guessing.
    """
    h = (h or "").strip().lower()
    if not h or any(c not in "0123456789abcdef" for c in h):
        return []
    return list(HASH_BY_LEN.get(len(h), ()))


class HashcrackPlugin(SaberPlugin):
    name = "hashcrack"
    risk_level = "active"   # offline, but real cracking work: respects dry_run

    _UNSET: Any = object()

    def __init__(self, wordlist: Any = _UNSET, max_attempts: Any = _UNSET,
                 threads: Any = _UNSET, timeout_sec: Any = _UNSET,
                 binary: str | None = None,
                 runner: Any = None) -> None:
        """`wordlist` is required (constructor or config) and `runner`
        injects the hashcat subprocess call so tests never spawn anything.

        Sentinel defaults (_UNSET) mean "not pinned by the caller": those
        fields are read from GuardrailConfig at run time, and an explicit
        constructor argument always wins over config.
        """
        self._explicit_wordlist = wordlist is not self._UNSET
        self.wordlist = "" if wordlist is self._UNSET else str(wordlist)
        self._explicit_max_attempts = max_attempts is not self._UNSET
        self.max_attempts = (0 if max_attempts is self._UNSET
                             else int(max_attempts))
        self._explicit_threads = threads is not self._UNSET
        self.threads = 0 if threads is self._UNSET else int(threads)
        self._explicit_timeout = timeout_sec is not self._UNSET
        self.timeout_sec = (_DEFAULT_TIMEOUT_SEC if timeout_sec is self._UNSET
                            else int(timeout_sec))
        self._binary = binary
        self._explicit_binary = binary is not None
        self._runner = runner or run_binary

    # ---------- config ----------

    def _apply_config(self, ctx: ModuleContext) -> None:
        """Fill unset fields from saber.yaml at run time (see wpauth/sqlmap).

        Explicit constructor arguments always win; the rest are read fresh
        on every run so a config reload takes effect without re-instantiating.
        """
        cfg = ctx.config
        if not self._explicit_wordlist:
            self.wordlist = cfg.hashcrack_wordlist
        if not self._explicit_max_attempts:
            self.max_attempts = cfg.hashcrack_max_attempts
        if not self._explicit_threads:
            self.threads = cfg.hashcrack_threads
        if not self._explicit_timeout:
            self.timeout_sec = cfg.hashcrack_timeout_sec
        if not self._explicit_binary and cfg.hashcrack_binary:
            self._binary = cfg.hashcrack_binary

    # ---------- helpers ----------

    def _workers(self) -> int:
        """Thread count for the CPU engine: explicit, or auto from cpu_count."""
        if self.threads > 0:
            return max(1, self.threads)
        return max(1, os.cpu_count() or 2)

    def _budget(self, words: list[str]) -> int:
        """Candidate count after the max_attempts cap (0 = uncapped)."""
        if self.max_attempts > 0:
            return min(len(words), self.max_attempts)
        return len(words)

    def _load_words(self) -> tuple[list[str], str | None]:
        """Read the wordlist. Returns (words, error); error set = no attack."""
        if not self.wordlist:
            return [], "no wordlist configured (set modules.hashcrack.wordlist)"
        path = Path(self.wordlist)
        if not path.is_file():
            return [], f"wordlist not found: {self.wordlist}"
        words: list[str] = []
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                w = line.rstrip("\r\n")
                if w:
                    words.append(w)
        return words, None

    @staticmethod
    def _classify(target: str) -> str:
        """'zip' | 'hashfile' | 'hash' — an existing .zip is an archive, an
        existing other file is a hash list, anything else is a single hash
        string (a missing path is not a file target)."""
        p = Path(target)
        if p.is_file():
            return "zip" if p.suffix.lower() == ".zip" else "hashfile"
        return "hash"

    @staticmethod
    def _read_hash_file(path: str) -> list[str]:
        """Hashes from a file, one per line, deduped in first-seen order."""
        seen: set[str] = set()
        out: list[str] = []
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                h = line.strip().lower()
                if h and h not in seen:
                    seen.add(h)
                    out.append(h)
        return out

    @staticmethod
    def _open_zip(target: str) -> tuple[zipfile.ZipFile | None, str | None]:
        """Open the archive and pick the probe entry (the first, like
        tooltest). Returns (zf, error)."""
        try:
            zf = zipfile.ZipFile(target)
        except Exception as exc:
            return None, f"could not open zip: {exc}"
        if not zf.namelist():
            zf.close()
            return None, "zip archive is empty"
        return zf, None

    # ---------- CPU engine ----------

    def _scan_chunk(self, chunk: list[str], h: str, algos: list[str],
                    deadline: float, found: threading.Event
                    ) -> tuple[str, str] | None:
        """One chunk of the wordlist against one hash. Returns (algo, word)
        on a hit; watches `found` and `deadline` so the other chunks stop."""
        for word in chunk:
            if found.is_set() or time.monotonic() > deadline:
                return None
            for algo in algos:
                if _digest(algo, word) == h:
                    found.set()
                    return (algo, word)
        return None

    def _crack_cpu(self, h: str, algos: list[str], words: list[str],
                   deadline: float) -> tuple[str, str] | None:
        """Dictionary attack on one hash with the candidate algorithms,
        strided over the thread pool. Every algorithm is tested per word, so
        an ambiguous 32-hex digest needs only one pass."""
        candidates = words[:self._budget(words)]
        workers = max(1, min(self._workers(), max(1, len(candidates))))
        chunks = [candidates[i::workers] for i in range(workers)]
        found = threading.Event()
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [ex.submit(self._scan_chunk, chunk, h, algos,
                                 deadline, found) for chunk in chunks]
            for fut in as_completed(futures):
                hit = fut.result()
                if hit is not None:
                    return hit
        return None

    def _crack_zip(self, zf: zipfile.ZipFile, name: str, words: list[str],
                   deadline: float) -> tuple[str, str | None, int]:
        """ZIP password recovery: try each candidate against the probe entry.

        Returns (status, password, attempts); the password stays inside this
        module and is redacted by the caller. A bad password raises, a
        corrupt entry raises — both are a miss, never a crash.
        """
        candidates = words[:self._budget(words)]
        attempts = 0
        for word in candidates:
            if time.monotonic() > deadline:
                return "timeout", None, attempts
            attempts += 1
            try:
                zf.read(name, pwd=word.encode("utf-8"))
                return "cracked", word, attempts
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError,
                    zlib.error):
                continue
        return "exhausted", None, attempts

    # ---------- hashcat bridge ----------

    def _hashcat_run(self, exe: str, algo: str, hashes: list[str],
                     target: str, ctx: ModuleContext
                     ) -> tuple[dict[str, str], str | None]:
        """One hashcat invocation per (algorithm, hash-set).

        Step 1 attacks the temp hash file in dictionary mode (-a 0) with a
        private potfile; step 2 asks hashcat --show to dump the recovered
        pairs for that same file. Only pairs whose left side is one of our
        hashes count — everything else on stdout is status noise.
        """
        mode = HASHCAT_MODES[algo]
        fd, hashfile = tempfile.mkstemp(prefix="saber-hashcrack-h-",
                                        suffix=".txt")
        os.close(fd)
        fd, potfile = tempfile.mkstemp(prefix="saber-hashcrack-pot-",
                                       suffix=".pot")
        os.close(fd)
        try:
            Path(hashfile).write_text("\n".join(hashes) + "\n",
                                      encoding="utf-8")
            argv = [exe, "-m", str(mode), "-a", "0", hashfile,
                    self.wordlist, "--potfile-path", potfile, "--quiet"]
            if self.max_attempts > 0:
                argv += ["--limit", str(self.max_attempts)]
            try:
                proc = self._runner(argv, self.timeout_sec)
                if proc.returncode != 0:
                    detail = {"algo": algo, "mode": mode,
                              "returncode": proc.returncode,
                              "stderr": (proc.stderr or "").strip()[:200]}
                    ctx.evidence.audit(actor=self.name,
                                       action="hashcrack.error",
                                       target=target, detail=detail)
                    return {}, f"hashcat exit {proc.returncode}"
                show = self._runner([exe, "-m", str(mode), "--show",
                                     "--potfile-path", potfile, hashfile],
                                    self.timeout_sec)
            except subprocess.TimeoutExpired:
                ctx.evidence.audit(actor=self.name, action="hashcrack.timeout",
                                   target=target,
                                   detail={"timeout": self.timeout_sec,
                                           "mode": mode})
                return {}, "timeout"
            except OSError as exc:
                ctx.evidence.audit(actor=self.name, action="hashcrack.error",
                                   target=target,
                                   detail={"error": str(exc), "mode": mode})
                return {}, str(exc)

            wanted = set(hashes)
            hits: dict[str, str] = {}
            for line in (show.stdout or "").splitlines():
                digest, _, plain = line.partition(":")
                digest = digest.strip().lower()
                if digest in wanted and plain:
                    hits[digest] = plain
            return hits, None
        finally:
            for p in (hashfile, potfile):
                try:
                    os.unlink(p)
                except OSError:
                    pass

    def _hashcat_crack_all(self, exe: str, hashes: list[str],
                           target: str, ctx: ModuleContext
                           ) -> tuple[dict[str, tuple[str, str]],
                                      dict[str, str]]:
        """Every hash through the bridge, grouped by algorithm.

        A 32-hex digest is a candidate for md5 and ntlm, so both modes run;
        a hash recovered by any mode is credited to that mode (the first
        mode that recovers it wins, matching the CPU engine's order). Hashes
        whose group errored carry that error into the result.
        """
        by_algo: dict[str, list[str]] = {}
        for h in hashes:
            for algo in identify_hash(h):
                by_algo.setdefault(algo, []).append(h)
        recovered: dict[str, tuple[str, str]] = {}
        failures: dict[str, str] = {}
        for algo, group in by_algo.items():
            hits, err = self._hashcat_run(exe, algo, group, target, ctx)
            if err:
                for h in group:
                    failures.setdefault(h, err)
            for h, plain in hits.items():
                # first group that recovers it wins, matching the CPU
                # engine's per-word algorithm order (md5 before ntlm)
                recovered.setdefault(h, (algo, plain))
        return recovered, failures

    # ---------- entry points per mode ----------

    def _record(self, ctx: ModuleContext, target: str, severity: str,
                title: str, evidence: dict[str, Any]) -> dict[str, Any]:
        ctx.evidence.record_finding(Finding(
            module=self.name, target=target, severity=severity,
            title=title, evidence=evidence))
        return evidence

    def _run_zip(self, target: str, words: list[str],
                 ctx: ModuleContext) -> dict[str, Any]:
        """ZIP recovery is always the stdlib engine (the bridge is raw
        hashes only). AES archives are reported as unsupported, unencrypted
        ones have nothing to recover."""
        zf, err = self._open_zip(target)
        if err is not None:
            ctx.evidence.audit(actor=self.name, action="hashcrack.error",
                               target=target, detail={"error": err})
            return {"target": target, "mode": "zip", "engine": "cpu",
                    "status": "error", "findings": [], "error": err}
        assert zf is not None   # err is None => zf opened
        deadline = time.monotonic() + self.timeout_sec
        ctx.evidence.audit(actor=self.name, action="hashcrack.start",
                           target=target,
                           detail={"mode": "zip", "engine": "cpu",
                                   "candidates": self._budget(words),
                                   "wordlist": self.wordlist})
        findings: list[dict[str, Any]] = []
        try:
            entry = zf.getinfo(zf.namelist()[0])
            if entry.compress_type == _AES:
                evidence = self._record(
                    ctx, target, "info",
                    "hashcrack: AES-encrypted ZIP unsupported by stdlib zipfile",
                    {"archive": target, "entry": entry.filename,
                     "compress_type": entry.compress_type,
                     "reason": "WinZip AES needs a tool with AES support; "
                               "the stdlib only reads traditional ZipCrypto"})
                findings.append(evidence)
                ctx.evidence.audit(actor=self.name, action="hashcrack.done",
                                   target=target,
                                   detail={"status": "unsupported",
                                           "entry": entry.filename})
                return {"target": target, "mode": "zip", "engine": "cpu",
                        "status": "unsupported", "entry": entry.filename,
                        "findings": findings}
            if not entry.flag_bits & _MASK_ENCRYPTED:
                ctx.evidence.audit(actor=self.name, action="hashcrack.done",
                                   target=target,
                                   detail={"status": "unencrypted",
                                           "entry": entry.filename})
                return {"target": target, "mode": "zip", "engine": "cpu",
                        "status": "unencrypted", "entry": entry.filename,
                        "findings": []}
            status, password, attempts = self._crack_zip(
                zf, entry.filename, words, deadline)
        finally:
            zf.close()

        if status == "cracked":
            evidence = self._record(
                ctx, target, "critical",
                "hashcrack: ZIP archive password recovered",
                {"archive": target, "entry": entry.filename, "engine": "cpu",
                 "redacted": True,
                 "password_sha256_16": _secret_id(password or ""),
                 "attempts": attempts, "wordlist": self.wordlist})
            findings.append(evidence)
            result = {"password_sha256_16": evidence["password_sha256_16"],
                      "attempts": attempts}
        elif status == "timeout":
            result = {"error": "timeout", "attempts": attempts}
        else:
            result = {"attempts": attempts}
        if status == "timeout":
            ctx.evidence.audit(actor=self.name, action="hashcrack.timeout",
                               target=target,
                               detail={"timeout": self.timeout_sec})
        ctx.evidence.audit(actor=self.name, action="hashcrack.done",
                           target=target,
                           detail={"status": status,
                                   "cracked": status == "cracked",
                                   "attempts": attempts})
        out: dict[str, Any] = {"target": target, "mode": "zip",
                               "engine": "cpu", "status": status,
                               "entry": entry.filename,
                               "candidates": self._budget(words),
                               "findings": findings}
        out.update(result)
        return out

    def _cracked(self, ctx: ModuleContext, target: str, h: str,
                 algos: list[str], algo: str, plain: str, engine: str,
                 budget: int) -> tuple[dict[str, Any], dict[str, Any]]:
        """Record one recovered hash. Returns (evidence, result entry).

        The plaintext stays in this frame; both the finding and the entry
        carry only its sha256-16.
        """
        evidence = self._record(
            ctx, target, "critical",
            f"hashcrack: {algo} hash cracked (offline dictionary attack)",
            {"hash": h, "algo": algo, "algos": list(algos),
             "redacted": True,
             "plaintext_sha256_16": _secret_id(plain),
             "engine": engine, "wordlist": self.wordlist,
             "candidates": budget})
        entry = {"hash": h, "algos": list(algos), "cracked": True,
                 "algo": algo,
                 "plaintext_sha256_16": evidence["plaintext_sha256_16"]}
        return evidence, entry

    def _run_hashes(self, target: str, mode: str, words: list[str],
                    engine: str, exe: str | None,
                    ctx: ModuleContext) -> dict[str, Any]:
        """Hash identification + dictionary attack over one target's hashes.

        `mode` is 'hash' (bare digest) or 'hashfile' (one per line). The
        engine is 'hashcat' when the bridge resolved and 'cpu' otherwise —
        and the bridge owns the hashes entirely when it did: no silent CPU
        fallback behind a reported GPU run. Every hash gets its own result
        entry, so a partially cracked hash file stays a partially cracked
        result.
        """
        hashes = ([target.strip().lower()] if mode == "hash"
                  else self._read_hash_file(target))
        deadline = time.monotonic() + self.timeout_sec
        budget = self._budget(words)
        ctx.evidence.audit(actor=self.name, action="hashcrack.start",
                           target=target,
                           detail={"mode": mode, "engine": engine,
                                   "hashes": len(hashes),
                                   "candidates": budget,
                                   "wordlist": self.wordlist,
                                   "max_attempts": (self.max_attempts
                                                    or None)})
        entries: list[dict[str, Any]] = []
        findings: list[dict[str, Any]] = []
        recovered: dict[str, tuple[str, str]] = {}
        failures: dict[str, str] = {}
        if engine == "hashcat" and exe is not None:
            recovered, failures = self._hashcat_crack_all(exe, hashes,
                                                          target, ctx)
        cracked = timed_out = errored = recognized = False
        for h in hashes:
            algos = identify_hash(h)
            if not algos:
                entries.append({"hash": h, "algos": [], "cracked": False,
                                "error": "unrecognized: not hex "
                                         "or unknown length"})
                continue
            recognized = True
            if engine == "hashcat":
                if h in recovered:
                    algo, plain = recovered[h]
                    evidence, entry = self._cracked(ctx, target, h,
                                                    list(algos), algo, plain,
                                                    engine, budget)
                    findings.append(evidence)
                    entries.append(entry)
                    cracked = True
                elif h in failures:
                    err = failures[h]
                    entries.append({"hash": h, "algos": list(algos),
                                    "cracked": False, "error": err})
                    if err == "timeout":
                        timed_out = True
                    else:
                        errored = True
                else:
                    entries.append({"hash": h, "algos": list(algos),
                                    "cracked": False})
                continue
            if time.monotonic() > deadline:
                entries.append({"hash": h, "algos": list(algos),
                                "cracked": False, "error": "timeout"})
                timed_out = True
                continue
            hit = self._crack_cpu(h, list(algos), words, deadline)
            if hit is None:
                entries.append({"hash": h, "algos": list(algos),
                                "cracked": False})
                continue
            algo, plain = hit
            evidence, entry = self._cracked(ctx, target, h, list(algos),
                                            algo, plain, engine, budget)
            findings.append(evidence)
            entries.append(entry)
            cracked = True

        if cracked:
            status = "cracked"
        elif timed_out:
            status = "timeout"
        elif errored:
            status = "error"
        elif not recognized:
            status = "unrecognized" if hashes else "exhausted"
        else:
            status = "exhausted"
        if timed_out:
            ctx.evidence.audit(actor=self.name, action="hashcrack.timeout",
                               target=target,
                               detail={"timeout": self.timeout_sec})
        ctx.evidence.audit(actor=self.name, action="hashcrack.done",
                           target=target,
                           detail={"status": status,
                                   "cracked": sum(1 for e in entries
                                                  if e["cracked"]),
                                   "hashes": len(entries)})
        out: dict[str, Any] = {"target": target, "mode": mode,
                               "engine": engine, "status": status,
                               "hashes": entries, "candidates": budget,
                               "findings": findings}
        if status == "timeout":
            out["error"] = "timeout"
        elif errored:
            errs = [e["error"] for e in entries
                    if e.get("error") and e["error"] != "timeout"]
            out["error"] = errs[0] if errs else "error"
        return out

    def _dry_run(self, target: str, mode: str, words: list[str],
                 engine: str, ctx: ModuleContext) -> dict[str, Any]:
        """Report the attack plan without testing a single candidate.

        Identification and archive listing are read-only, so the intent is
        honest: which mode, which engine, which algorithms, which wordlist
        and how many candidates.
        """
        hashes = 0
        algos: list[str] = []
        zip_entries: int | None = None
        if mode == "hash":
            algos = identify_hash(target)
            hashes = 1 if algos else 0
        elif mode == "hashfile":
            hs = self._read_hash_file(target)
            hashes = len(hs)
            algos = sorted({a for h in hs for a in identify_hash(h)})
        else:
            zf, err = self._open_zip(target)
            if err is None:
                assert zf is not None   # err is None => zf opened
                zip_entries = len(zf.namelist())
                zf.close()
        budget = self._budget(words)
        detail: dict[str, Any] = {
            "mode": mode, "engine": engine, "wordlist": self.wordlist,
            "wordlist_size": len(words), "max_attempts": budget,
            "hashes": hashes, "algos": algos, "zip_entries": zip_entries,
        }
        ctx.evidence.audit(actor=self.name, action="hashcrack.dry_run",
                           target=target, detail=detail)
        return {"target": target, "mode": mode, "engine": engine,
                "status": "dry_run", "findings": [], "dry_run": True,
                "wordlist": self.wordlist, "wordlist_size": len(words),
                "max_attempts": budget}

    # ---------- main ----------

    def run(self, targets: list[str], ctx: ModuleContext) -> dict[str, Any]:
        self._apply_config(ctx)

        words, wl_err = self._load_words()
        if wl_err is not None:
            ctx.evidence.audit(actor=self.name,
                               action="hashcrack.wordlist_missing",
                               target="*",
                               detail={"wordlist": self.wordlist or None})
            return {"module": self.name, "results": [], "error": wl_err}

        exe = find_binary("hashcat", self._binary, bundled=_BUNDLED)
        engine = "hashcat" if exe is not None else "cpu"

        results: list[dict[str, Any]] = []
        for target in targets:
            mode = self._classify(target)
            if ctx.dry_run:
                results.append(self._dry_run(target, mode, words, engine,
                                             ctx))
                continue
            try:
                if mode == "zip":
                    results.append(self._run_zip(target, words, ctx))
                else:
                    results.append(self._run_hashes(target, mode, words,
                                                    engine, exe, ctx))
            except Exception as exc:  # no target error escapes to the caller
                ctx.evidence.audit(actor=self.name, action="hashcrack.error",
                                   target=target, detail={"error": str(exc)})
                results.append({"target": target, "mode": mode,
                                "engine": engine, "status": "error",
                                "findings": [], "error": str(exc)})
        return {"module": self.name, "results": results}


from ..core.registry import registry  # noqa: E402

registry.register(HashcrackPlugin())
