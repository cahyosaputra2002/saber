"""Hashcrack plugin tests — hermetic: nothing leaves the process.

The CPU engine is pure stdlib hashing, so dictionary attacks run against
small wordlists written to tmp_path. The optional hashcat bridge is driven
by a stub runner that answers the two hashcat invocations (attack, then
--show) from canned stdout, so no GPU, no subprocess, and no network.

The ZIP happy path needs a real encrypted archive and the stdlib cannot
WRITE one (ZipCrypto write support never existed), so these tests build one
by hand with a minimal PKWARE cipher — the plugin's stdlib zipfile reader
then truly decrypts it: the correct password succeeds, every wrong one
raises. That is the one path in this module that cannot be faked with a
stub.
"""

from __future__ import annotations

import hashlib
import json
import random
import struct
import subprocess
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

import pytest

from saber.core import EvidenceStore, ModuleContext, Scope, ScopeGate
from saber.core.config import GuardrailConfig
from saber.plugins.hashcrack import HashcrackPlugin, _md4, identify_hash

# Known digests of "password" (md5/sha1/sha256 are published vectors; the
# NTLM one proves the pure-Python MD4 below against a real test vector).
MD5_PASSWORD = "5f4dcc3b5aa765d61d8327deb882cf99"
SHA1_PASSWORD = "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
SHA256_PASSWORD = ("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11"
                   "ef721d1542d8")
NTLM_PASSWORD = "8846f7eaee8fb117ad06bdd830b7586c"
SHA224_PASSWORD = hashlib.sha224(b"password").hexdigest()
SHA384_PASSWORD = hashlib.sha384(b"password").hexdigest()
SHA512_PASSWORD = hashlib.sha512(b"password").hexdigest()

WORDS = ["letmein", "password", "hunter2", "123456", "correcthorse"]
ZIP_PASSWORD = "hunter2"


# ---------------------------------------------------------------- helpers

def _make_encrypted_zip(path: Path, name: str, data: bytes,
                        password: bytes) -> None:
    """Write a genuine ZipCrypto (traditional PKWARE) encrypted archive.

    The stdlib can only READ these, so the 12-byte check header, the
    keystream cipher and both zip directory records are assembled here.
    A wrong password then fails zipfile's check byte and raises, exactly
    like an archive WinZip produced.
    """
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
        table.append(c)

    def crc_byte(crc: int, b: int) -> int:
        return (crc >> 8) ^ table[(crc ^ b) & 0xFF]

    def update_keys(keys: tuple[int, int, int], b: int
                    ) -> tuple[int, int, int]:
        k0, k1, k2 = keys
        k0 = crc_byte(k0, b)
        k1 = (k1 + (k0 & 0xFF)) & 0xFFFFFFFF
        k1 = (k1 * 134775813 + 1) & 0xFFFFFFFF
        k2 = crc_byte(k2, (k1 >> 24) & 0xFF)
        return k0, k1, k2

    def key_byte(k2: int) -> int:
        temp = (k2 | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    def crypt(password_: bytes, data_: bytes) -> bytes:
        keys = (0x12345678, 0x23456789, 0x34567890)
        for b in password_:
            keys = update_keys(keys, b)
        out = bytearray()
        for b in data_:
            out.append(b ^ key_byte(keys[2]))
            keys = update_keys(keys, b)
        return bytes(out)

    crc = zlib.crc32(data) & 0xFFFFFFFF
    header = bytearray(random.randbytes(11))
    header.append((crc >> 24) & 0xFF)          # check byte zipfile verifies
    enc = crypt(password, bytes(header) + data)
    n = name.encode("utf-8")
    # local file header: sig, version, flags (0x1 = encrypted), method 0
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x1, 0, 0, 0,
                      crc, len(enc), len(data), len(n), 0) + n
    body = lfh + enc
    # central directory record for the same entry
    cdh = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x1, 0, 0, 0,
                      crc, len(enc), len(data), len(n), 0, 0, 0, 0, 0, 0) + n
    eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1,
                       len(cdh), len(body), 0)
    path.write_bytes(body + cdh + eocd)


def _flag_aes(path: Path) -> None:
    """Flip one entry's compression method to 99 (WinZip AES) in both the
    local header and the central directory: an archive stdlib zipfile
    honestly cannot decrypt."""
    data = bytearray(path.read_bytes())
    assert data[:4] == b"PK\x03\x04"
    data[8:10] = (99).to_bytes(2, "little")
    cd = data.find(b"PK\x01\x02")
    assert cd != -1
    data[cd + 10:cd + 12] = (99).to_bytes(2, "little")
    path.write_bytes(bytes(data))


class HashcatRunner:
    """Answers hashcat invocations from canned output.

    The bridge makes exactly two calls per algorithm group: the dictionary
    attack, then `--show` to read the potfile back. Cracked pairs surface
    only on the --show call, as `hash:plaintext` lines. `show_mode` answers
    with `show` only for that hash-mode — a 32-hex digest runs as mode 0 AND
    mode 1000, and in reality only the true algorithm's mode recovers it.
    """

    def __init__(self, show: str = "", returncode: int = 0,
                 show_mode: str | None = None) -> None:
        self.show = show
        self.returncode = returncode
        self.show_mode = show_mode
        self.calls: list[list[str]] = []
        # temp hash files handed to hashcat on the attack call, snapshotted
        # here because the plugin deletes them before run() returns
        self.hash_files: dict[str, str] = {}

    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        self.calls.append(argv)
        if "--show" not in argv:
            for arg in argv:
                try:
                    if "saber-hashcrack-h-" in arg and Path(arg).is_file():
                        self.hash_files[arg] = Path(arg).read_text(
                            encoding="utf-8")
                except OSError:
                    pass
        if "--show" in argv:
            mode = argv[argv.index("-m") + 1]
            if self.show_mode is not None and mode != self.show_mode:
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, self.show, "")
        return subprocess.CompletedProcess(argv, self.returncode, "", "")


class ExplodingRunner:
    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        raise AssertionError("hashcat must not be invoked in this test")


class TimeoutRunner:
    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(argv, timeout)


class OSErrorRunner:
    def __call__(self, argv: list[str],
                 timeout: int) -> subprocess.CompletedProcess:
        raise OSError("gpu device missing")


def _attack_calls(runner: HashcatRunner) -> list[list[str]]:
    return [c for c in runner.calls if "--show" not in c]


def _show_calls(runner: HashcatRunner) -> list[list[str]]:
    return [c for c in runner.calls if "--show" in c]


def _actions(ctx: ModuleContext) -> list[str]:
    rows = ctx.evidence._conn.execute("SELECT action FROM audit_log").fetchall()
    return [r[0] for r in rows]


def _db_text(ctx: ModuleContext) -> str:
    """Every string the evidence store holds — the leak assertions."""
    parts: list[str] = []
    rows = ctx.evidence._conn.execute("SELECT evidence FROM findings").fetchall()
    parts += [r[0] for r in rows]
    rows = ctx.evidence._conn.execute("SELECT detail FROM audit_log").fetchall()
    parts += [r[0] for r in rows]
    return " ".join(parts)


def _first(ctx: ModuleContext, out: dict[str, Any]) -> dict[str, Any]:
    assert out["module"] == "hashcrack"
    assert out["results"], "expected at least one result entry"
    return out["results"][0]


# ---------------------------------------------------------------- fixtures

@pytest.fixture
def ctx(tmp_path) -> ModuleContext:
    scope = Scope(allow=["in-scope.test", "10.10.14.0/24"], deny=[])
    gate = ScopeGate(scope, resolver=lambda h: ["10.10.14.10"]
                     if h == "in-scope.test" else [])
    store = EvidenceStore(tmp_path / "t.db")
    return ModuleContext(scope=gate, evidence=store,
                         config=GuardrailConfig())


@pytest.fixture
def wordlist(tmp_path) -> str:
    path = tmp_path / "words.txt"
    path.write_text("\n".join(WORDS) + "\n", encoding="utf-8")
    return str(path)


@pytest.fixture
def hashcat_bin(tmp_path) -> str:
    """A path that exists on disk — find_binary only trusts real paths."""
    exe = tmp_path / "hashcat.exe"
    exe.write_bytes(b"fake hashcat, never executed")
    return str(exe)


@pytest.fixture
def local_tmp(tmp_path, monkeypatch) -> Path:
    """Keep the bridge's temp hash/pot files inside the pytest tmp tree.

    The system temp is access-denied on this box, so TMPDIR/TEMP/TMP point
    at tmp_path for any test whose plugin code calls tempfile.mkstemp —
    including clearing tempfile's own cached tempdir (initialized on first
    use) and TMPDIR, which Python's candidate list tries before TEMP/TMP.
    """
    monkeypatch.setattr(tempfile, "tempdir", None)
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path))
    return tmp_path


# ------------------------------------------------------- hash identification

@pytest.mark.parametrize("digest,algos", [
    (MD5_PASSWORD, ["md5", "ntlm"]),
    (SHA1_PASSWORD, ["sha1"]),
    (SHA224_PASSWORD, ["sha224"]),
    (SHA256_PASSWORD, ["sha256"]),
    (SHA384_PASSWORD, ["sha384"]),
    (SHA512_PASSWORD, ["sha512"]),
])
def test_identify_hash_by_length(digest: str, algos: list[str]) -> None:
    assert identify_hash(digest) == algos


def test_identify_hash_normalizes_case() -> None:
    assert identify_hash(MD5_PASSWORD.upper()) == ["md5", "ntlm"]


def test_identify_hash_rejects_non_hex() -> None:
    assert identify_hash("zz" * 16) == []
    assert identify_hash("") == []


def test_identify_hash_rejects_unknown_length() -> None:
    assert identify_hash("a" * 30) == []
    assert identify_hash("a" * 64 + "g") == []


def test_md4_matches_published_ntlm_vector() -> None:
    """NTLM("password") is a published vector — the pure-Python MD4 is
    real, not a shape that merely round-trips through this plugin."""
    assert _md4("password".encode("utf-16le")).hex() == NTLM_PASSWORD


# ------------------------------------------------------------ CPU hash crack

def test_cpu_cracks_md5_hash_string(ctx: ModuleContext, wordlist: str) -> None:
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["mode"] == "hash"
    assert res["engine"] == "cpu"
    assert res["status"] == "cracked"
    entry = res["hashes"][0]
    assert entry["hash"] == MD5_PASSWORD
    assert entry["cracked"] is True
    assert entry["algo"] == "md5"
    assert (entry["plaintext_sha256_16"]
            == hashlib.sha256(b"password").hexdigest()[:16])
    assert res["candidates"] == len(WORDS)
    assert "hashcrack.start" in _actions(ctx)
    assert "hashcrack.done" in _actions(ctx)


def test_cpu_cracks_with_auto_threads(ctx: ModuleContext,
                                      wordlist: str) -> None:
    """threads unset (0 = auto) still cracks the digest."""
    out = HashcrackPlugin(wordlist=wordlist).run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "cracked"


def test_ntlm_cracked_via_pure_python_md4(ctx: ModuleContext,
                                          wordlist: str) -> None:
    """A 32-hex digest is tried as md5 AND ntlm; the NTLM form matches."""
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run([NTLM_PASSWORD],
                                                            ctx)
    entry = _first(ctx, out)["hashes"][0]
    assert entry["cracked"] is True
    assert entry["algo"] == "ntlm"


def test_exhausted_wordlist_leaves_no_findings(ctx: ModuleContext,
                                               tmp_path: Path) -> None:
    wl = tmp_path / "weak.txt"
    wl.write_text("nope1\nnope2\n", encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert res["hashes"][0]["cracked"] is False
    assert ctx.evidence.all_findings() == []


def test_unrecognized_hash_string(ctx: ModuleContext, wordlist: str) -> None:
    out = HashcrackPlugin(wordlist=wordlist).run(["not-a-hash"], ctx)
    res = _first(ctx, out)
    assert res["status"] == "unrecognized"
    entry = res["hashes"][0]
    assert entry["algos"] == []
    assert entry["cracked"] is False
    assert entry["error"]
    assert ctx.evidence.all_findings() == []


def test_cracked_hash_is_critical_finding(ctx: ModuleContext,
                                          wordlist: str) -> None:
    HashcrackPlugin(wordlist=wordlist, threads=1).run([MD5_PASSWORD], ctx)
    rows = ctx.evidence.findings_for(MD5_PASSWORD)
    assert rows
    assert all(r["severity"] == "critical" for r in rows)
    assert all(r["module"] == "hashcrack" for r in rows)
    assert rows[0]["evidence"]["algo"] == "md5"
    assert "cracked" in rows[0]["title"]


# ------------------------------------------------------------- hash file mode

def test_hash_file_cracks_every_line(ctx: ModuleContext,
                                     tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("letmein\npassword\nhunter2\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text("\n".join([MD5_PASSWORD, SHA256_PASSWORD, "", "garbage"])
                  + "\n", encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(hf)], ctx)
    res = _first(ctx, out)
    assert res["mode"] == "hashfile"
    assert res["status"] == "cracked"
    cracked = {e["hash"] for e in res["hashes"] if e["cracked"]}
    assert cracked == {MD5_PASSWORD, SHA256_PASSWORD}
    unrecognized = [e for e in res["hashes"] if not e["algos"]]
    assert [e["hash"] for e in unrecognized] == ["garbage"]


def test_hash_file_deduplicates(ctx: ModuleContext, tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text(MD5_PASSWORD + "\n" + MD5_PASSWORD.upper() + "\n",
                  encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(hf)], ctx)
    res = _first(ctx, out)
    assert [e["hash"] for e in res["hashes"]] == [MD5_PASSWORD]
    assert res["status"] == "cracked"


def test_empty_hash_file_exhausts_cleanly(ctx: ModuleContext,
                                          tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    hf = tmp_path / "empty.txt"
    hf.write_text("\n\n", encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(hf)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert res["hashes"] == []


def test_multiple_targets_in_one_run(ctx: ModuleContext,
                                     wordlist: str) -> None:
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run(
        [MD5_PASSWORD, SHA256_PASSWORD], ctx)
    assert [r["status"] for r in out["results"]] == ["cracked", "cracked"]
    assert out["module"] == "hashcrack"


# ------------------------------------------------------------- ZIP happy path

def test_zip_password_recovered_on_the_real_path(ctx: ModuleContext,
                                                 tmp_path: Path) -> None:
    """Genuine ZipCrypto archive: the stdlib reader must actually decrypt
    the probe entry with the recovered password."""
    wl = tmp_path / "w.txt"
    wl.write_text("letmein\npassword\nhunter2\n", encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        ZIP_PASSWORD.encode("utf-8"))
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["mode"] == "zip"
    assert res["engine"] == "cpu"
    assert res["status"] == "cracked"
    assert res["entry"] == "secret.txt"
    assert (res["password_sha256_16"]
            == hashlib.sha256(ZIP_PASSWORD.encode()).hexdigest()[:16])
    rows = ctx.evidence.findings_for(str(archive))
    assert rows and rows[0]["severity"] == "critical"
    assert "recovered" in rows[0]["title"].lower()


def test_zip_exhausted_reports_attempts(ctx: ModuleContext,
                                        tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("nope1\nnope2\nnope3\n", encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        b"not-in-list")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert res["attempts"] == 3
    assert ctx.evidence.all_findings() == []


def test_zip_unencrypted_archive_has_nothing_to_recover(
        ctx: ModuleContext, tmp_path: Path) -> None:
    """A plain entry would 'crack' on the first candidate (zipfile ignores
    the password when the entry is not encrypted) — the plugin must refuse
    that false positive."""
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    archive = tmp_path / "plain.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("open.txt", b"no password needed")
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "unencrypted"
    assert ctx.evidence.all_findings() == []


def test_zip_aes_archive_reported_unsupported(ctx: ModuleContext,
                                              tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    archive = tmp_path / "aes.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr(zipfile.ZipInfo("a.txt"), b"data")
    _flag_aes(archive)
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "unsupported"
    rows = ctx.evidence.findings_for(str(archive))
    assert rows and rows[0]["severity"] == "info"
    assert "AES" in rows[0]["title"]


def test_zip_that_cannot_open_is_an_error(ctx: ModuleContext,
                                          wordlist: str,
                                          tmp_path: Path) -> None:
    archive = tmp_path / "broken.zip"
    archive.write_bytes(b"this is not a zip file")
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "error"
    assert "zip" in res["error"]


def test_zip_never_uses_the_hashcat_bridge(ctx: ModuleContext, wordlist: str,
                                           hashcat_bin: str,
                                           tmp_path: Path) -> None:
    """ZIP recovery is always stdlib, even when hashcat resolved."""
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        ZIP_PASSWORD.encode("utf-8"))
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=ExplodingRunner()).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["engine"] == "cpu"
    assert res["status"] == "cracked"


# ------------------------------------------------------------- max_attempts

def test_max_attempts_cap_blocks_deep_password(ctx: ModuleContext,
                                               tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(["w1", "w2", "w3", "w4", "password"]) + "\n",
                  encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), max_attempts=3,
                          threads=1).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert res["candidates"] == 3


def test_max_attempts_zero_is_uncapped(ctx: ModuleContext,
                                       tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(["w1", "w2", "w3", "w4", "password"]) + "\n",
                  encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), max_attempts=0,
                          threads=1).run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "cracked"


def test_zip_max_attempts_cap(ctx: ModuleContext, tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(["w1", "w2", "w3", "hunter2"]) + "\n",
                  encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"x", ZIP_PASSWORD.encode())
    out = HashcrackPlugin(wordlist=str(wl), max_attempts=2,
                          threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert res["attempts"] == 2


# --------------------------------------------------------------- timeouts

def test_cpu_timeout_is_reported(ctx: ModuleContext, tmp_path: Path) -> None:
    """timeout_sec 0 = no budget: the deadline is past before any word is
    hashed, so nothing is cracked and the run says timeout."""
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(["w1", "w2", "w3", "password"]) + "\n",
                  encoding="utf-8")
    out = HashcrackPlugin(wordlist=str(wl), timeout_sec=0,
                          threads=1).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "timeout"
    assert res["error"] == "timeout"
    assert "hashcrack.timeout" in _actions(ctx)


def test_zip_timeout_is_reported(ctx: ModuleContext, tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("hunter2\n", encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"x", ZIP_PASSWORD.encode())
    out = HashcrackPlugin(wordlist=str(wl), timeout_sec=0,
                          threads=1).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["status"] == "timeout"
    assert res["attempts"] == 0
    assert "hashcrack.timeout" in _actions(ctx)


# ------------------------------------------------------------ hashcat bridge

def test_hashcat_engine_cracks_and_cleans_up(ctx: ModuleContext,
                                             wordlist: str,
                                             hashcat_bin: str,
                                             local_tmp: Path) -> None:
    runner = HashcatRunner(show=SHA256_PASSWORD + ":password\n")
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([SHA256_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["engine"] == "hashcat"
    assert res["status"] == "cracked"
    entry = res["hashes"][0]
    assert entry["algo"] == "sha256"
    assert (entry["plaintext_sha256_16"]
            == hashlib.sha256(b"password").hexdigest()[:16])

    # one algorithm group => exactly one attack call and one --show call
    assert len(_attack_calls(runner)) == 1
    attack = _attack_calls(runner)[0]
    assert attack[0] == hashcat_bin
    assert attack[attack.index("-m") + 1] == "1400"
    assert attack[attack.index("-a") + 1] == "0"
    assert wordlist in attack
    hashfile = attack[attack.index("-a") + 2]
    assert runner.hash_files[hashfile].strip() == SHA256_PASSWORD
    pot = attack[attack.index("--potfile-path") + 1]
    assert pot.endswith(".pot")
    assert "--quiet" in attack
    # temp files live in the test tmp tree, not the system temp
    assert Path(hashfile).is_relative_to(local_tmp)
    assert Path(pot).is_relative_to(local_tmp)

    show = _show_calls(runner)[0]
    assert "--show" in show
    assert show[show.index("-m") + 1] == "1400"
    assert show[show.index("--potfile-path") + 1] == pot

    for p in (hashfile, pot):   # no temp files leak past the run
        assert not Path(p).exists()


def test_hashcat_mode_per_algorithm(ctx: ModuleContext, wordlist: str,
                                    hashcat_bin: str,
                                    local_tmp: Path) -> None:
    """Each algorithm reaches hashcat under its documented hash-mode."""
    cases = [
        ("md5", MD5_PASSWORD, "0"),
        ("sha1", SHA1_PASSWORD, "100"),
        ("sha224", SHA224_PASSWORD, "1300"),
        ("sha256", SHA256_PASSWORD, "1400"),
        ("sha384", SHA384_PASSWORD, "10800"),
        ("sha512", SHA512_PASSWORD, "1700"),
    ]
    for algo, digest, mode in cases:
        runner = HashcatRunner(show=digest + ":password\n")
        HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                        runner=runner).run([digest], ctx)
        assert _attack_calls(runner)[0][_attack_calls(runner)[0]
                                        .index("-m") + 1] == mode, algo


def test_hashcat_runs_both_modes_for_32hex(ctx: ModuleContext, wordlist: str,
                                           hashcat_bin: str,
                                           local_tmp: Path) -> None:
    """32-hex is ambiguous md5/ntlm: both modes run, the recovering mode is
    credited — here ntlm via mode 1000 (mode 0's pot stays empty)."""
    runner = HashcatRunner(show=NTLM_PASSWORD + ":password\n", show_mode="1000")
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([NTLM_PASSWORD], ctx)
    modes = [c[c.index("-m") + 1] for c in _attack_calls(runner)]
    assert modes == ["0", "1000"]
    entry = _first(ctx, out)["hashes"][0]
    assert entry["cracked"] is True
    assert entry["algo"] == "ntlm"


def test_hashcat_no_hits_is_exhausted(ctx: ModuleContext, wordlist: str,
                                      hashcat_bin: str,
                                      local_tmp: Path) -> None:
    runner = HashcatRunner(show="")
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "exhausted"
    assert ctx.evidence.all_findings() == []


def test_hashcat_nonzero_returncode_is_an_error(ctx: ModuleContext,
                                                wordlist: str,
                                                hashcat_bin: str,
                                                local_tmp: Path) -> None:
    runner = HashcatRunner(show="", returncode=1)
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "error"
    assert "exit" in res["error"]
    assert "hashcrack.error" in _actions(ctx)
    assert ctx.evidence.all_findings() == []


def test_hashcat_timeout_is_reported(ctx: ModuleContext, wordlist: str,
                                     hashcat_bin: str,
                                     local_tmp: Path) -> None:
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=TimeoutRunner()).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "timeout"
    assert res["error"] == "timeout"
    assert "hashcrack.timeout" in _actions(ctx)


def test_hashcat_os_error_is_reported(ctx: ModuleContext, wordlist: str,
                                      hashcat_bin: str,
                                      local_tmp: Path) -> None:
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=OSErrorRunner()).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "error"
    assert "gpu device missing" in res["error"]
    assert "hashcrack.error" in _actions(ctx)


def test_hashcat_max_attempts_reaches_limit_flag(
        ctx: ModuleContext, wordlist: str, hashcat_bin: str,
        local_tmp: Path) -> None:
    runner = HashcatRunner(show="")
    HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin, max_attempts=17,
                    runner=runner).run([MD5_PASSWORD], ctx)
    attack = _attack_calls(runner)[0]
    assert attack[attack.index("--limit") + 1] == "17"


def test_hashcat_uncapped_sends_no_limit(ctx: ModuleContext, wordlist: str,
                                         hashcat_bin: str,
                                         local_tmp: Path) -> None:
    runner = HashcatRunner(show="")
    HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                    runner=runner).run([MD5_PASSWORD], ctx)
    assert "--limit" not in _attack_calls(runner)[0]


def test_no_hashcat_binary_falls_back_to_cpu(ctx: ModuleContext,
                                             wordlist: str,
                                             monkeypatch) -> None:
    monkeypatch.setattr("saber.plugins.hashcrack.find_binary",
                        lambda *a, **k: None)
    out = HashcrackPlugin(wordlist=wordlist, binary="nowhere/hashcat.exe"
                          ).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["engine"] == "cpu"
    assert res["status"] == "cracked"


# ------------------------------------------------------------ secret hygiene

def test_recovered_plaintext_never_recorded(ctx: ModuleContext,
                                            wordlist: str) -> None:
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run([MD5_PASSWORD], ctx)
    assert "password" not in json.dumps(out)
    assert "password" not in _db_text(ctx)


def test_zip_password_never_recorded(ctx: ModuleContext,
                                     tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("hunter2\n", encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        ZIP_PASSWORD.encode("utf-8"))
    out = HashcrackPlugin(wordlist=str(wl), threads=1).run([str(archive)], ctx)
    assert ZIP_PASSWORD not in json.dumps(out)
    assert ZIP_PASSWORD not in _db_text(ctx)


def test_hashcat_plaintext_never_recorded(ctx: ModuleContext, wordlist: str,
                                          hashcat_bin: str,
                                          local_tmp: Path) -> None:
    """The bridge sees the plaintext in hashcat's --show output; only the
    sha256-16 may survive into results or the store."""
    runner = HashcatRunner(show=MD5_PASSWORD + ":password\n")
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([MD5_PASSWORD], ctx)
    assert "password" not in json.dumps(out)
    assert "password" not in _db_text(ctx)


def test_dry_run_leaves_no_plaintext_anywhere(ctx: ModuleContext,
                                              wordlist: str) -> None:
    ctx.dry_run = True
    out = HashcrackPlugin(wordlist=wordlist).run([MD5_PASSWORD], ctx)
    assert "password" not in json.dumps(out)
    assert "password" not in _db_text(ctx)


# --------------------------------------------------------------- dry run

def test_dry_run_cracks_nothing(ctx: ModuleContext, wordlist: str,
                                hashcat_bin: str) -> None:
    """No hashcat invocation and no CPU work: the plan only."""
    ctx.dry_run = True
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=ExplodingRunner()).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["dry_run"] is True
    assert res["status"] == "dry_run"
    assert res["findings"] == []
    assert ctx.evidence.all_findings() == []
    assert "hashcrack.dry_run" in _actions(ctx)


def test_dry_run_details_the_plan_for_a_hash(ctx: ModuleContext,
                                             wordlist: str) -> None:
    ctx.dry_run = True
    HashcrackPlugin(wordlist=wordlist).run([MD5_PASSWORD], ctx)
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='hashcrack.dry_run'"
    ).fetchall()
    detail = json.loads(rows[0][0])
    assert detail["mode"] == "hash"
    assert detail["engine"] == "cpu"
    assert detail["hashes"] == 1
    assert detail["algos"] == ["md5", "ntlm"]
    assert detail["wordlist_size"] == len(WORDS)
    assert detail["max_attempts"] == len(WORDS)


def test_dry_run_details_the_plan_for_a_hash_file(ctx: ModuleContext,
                                                  tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    hf = tmp_path / "hashes.txt"
    hf.write_text(MD5_PASSWORD + "\n" + SHA256_PASSWORD + "\n",
                  encoding="utf-8")
    ctx.dry_run = True
    out = HashcrackPlugin(wordlist=str(wl)).run([str(hf)], ctx)
    res = _first(ctx, out)
    assert res["mode"] == "hashfile"
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='hashcrack.dry_run'"
    ).fetchall()
    detail = json.loads(rows[0][0])
    assert detail["hashes"] == 2
    assert detail["algos"] == ["md5", "ntlm", "sha256"]
    assert detail["wordlist_size"] == 1


def test_dry_run_details_the_plan_for_a_zip(ctx: ModuleContext,
                                            tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("hunter2\n", encoding="utf-8")
    archive = tmp_path / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        ZIP_PASSWORD.encode("utf-8"))
    ctx.dry_run = True
    out = HashcrackPlugin(wordlist=str(wl)).run([str(archive)], ctx)
    res = _first(ctx, out)
    assert res["mode"] == "zip"
    rows = ctx.evidence._conn.execute(
        "SELECT detail FROM audit_log WHERE action='hashcrack.dry_run'"
    ).fetchall()
    detail = json.loads(rows[0][0])
    assert detail["zip_entries"] == 1
    assert detail["engine"] == "cpu"


def test_dry_run_with_no_wordlist_is_still_refused(
        ctx: ModuleContext) -> None:
    ctx.dry_run = True
    out = HashcrackPlugin().run([MD5_PASSWORD], ctx)
    assert out["results"] == []
    assert "wordlist" in out["error"]
    assert "hashcrack.wordlist_missing" in _actions(ctx)


def test_no_target_leaves_results_empty(ctx: ModuleContext,
                                        wordlist: str) -> None:
    out = HashcrackPlugin(wordlist=wordlist).run([], ctx)
    assert out == {"module": "hashcrack", "results": []}


# -------------------------------------------------- scope + error containment

def test_offline_targets_do_not_hit_the_scope_gate(
        ctx: ModuleContext, wordlist: str) -> None:
    """Cracking is offline: a hash string is not a resolvable host, so the
    module never consults the network gate (there is nothing to gate)."""
    out = HashcrackPlugin(wordlist=wordlist, threads=1).run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "cracked"
    assert "target.skipped" not in _actions(ctx)


def test_exception_inside_a_crack_is_contained(ctx: ModuleContext,
                                                wordlist: str,
                                                monkeypatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> None:
        raise RuntimeError("scan exploded")

    monkeypatch.setattr(HashcrackPlugin, "_crack_cpu", boom)
    out = HashcrackPlugin(wordlist=wordlist).run([MD5_PASSWORD], ctx)
    res = _first(ctx, out)
    assert res["status"] == "error"
    assert "scan exploded" in res["error"]
    assert "hashcrack.error" in _actions(ctx)
    assert res["findings"] == []


# ------------------------------------------------------------------ config

def test_config_supplies_unset_options(ctx: ModuleContext,
                                       tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("password\n", encoding="utf-8")
    ctx.config = GuardrailConfig(hashcrack_wordlist=str(wl),
                                 hashcrack_threads=1,
                                 hashcrack_max_attempts=0,
                                 hashcrack_timeout_sec=60)
    plugin = HashcrackPlugin()
    out = plugin.run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "cracked"
    assert plugin.wordlist == str(wl)
    assert plugin.timeout_sec == 60


def test_ctor_arguments_win_over_config(ctx: ModuleContext,
                                        tmp_path: Path) -> None:
    good = tmp_path / "good.txt"
    good.write_text("password\n", encoding="utf-8")
    bad = tmp_path / "bad.txt"      # missing file: config must not win
    ctx.config = GuardrailConfig(hashcrack_wordlist=str(bad),
                                 hashcrack_threads=1)
    out = HashcrackPlugin(wordlist=str(good)).run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "cracked"


def test_config_timeout_applies_when_ctor_unset(ctx: ModuleContext,
                                                tmp_path: Path,
                                                monkeypatch) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(["w1", "w2", "password"]) + "\n", encoding="utf-8")
    ctx.config = GuardrailConfig(hashcrack_wordlist=str(wl),
                                 hashcrack_threads=1,
                                 hashcrack_timeout_sec=0)
    out = HashcrackPlugin().run([MD5_PASSWORD], ctx)
    assert _first(ctx, out)["status"] == "timeout"


def test_config_binary_drives_the_engine(ctx: ModuleContext, wordlist: str,
                                         hashcat_bin: str,
                                         local_tmp: Path) -> None:
    ctx.config = GuardrailConfig(hashcrack_wordlist=wordlist,
                                 hashcrack_binary=hashcat_bin)
    runner = HashcatRunner(show=SHA256_PASSWORD + ":password\n")
    plugin = HashcrackPlugin(runner=runner)
    out = plugin.run([SHA256_PASSWORD], ctx)
    assert _first(ctx, out)["engine"] == "hashcat"
    assert len(runner.calls) == 2      # attack + show, no CPU fallback


def test_prefixed_yaml_keys_load_into_config(tmp_path: Path) -> None:
    """modules.hashcrack.hashcrack_* is the documented (prefixed) form."""
    from saber.core.config import load_config

    path = tmp_path / "prefixed.yaml"
    path.write_text(
        "modules:\n"
        "  hashcrack:\n"
        "    hashcrack_wordlist: /tmp/wl.txt\n"
        "    hashcrack_max_attempts: 7\n"
        "    hashcrack_threads: 3\n"
        "    hashcrack_timeout_sec: 99\n",
        encoding="utf-8")
    cfg = load_config(path)
    assert cfg.hashcrack_wordlist == "/tmp/wl.txt"
    assert cfg.hashcrack_max_attempts == 7
    assert cfg.hashcrack_threads == 3
    assert cfg.hashcrack_timeout_sec == 99


# ------------------------------------------------------------ module contract

def test_result_is_json_serializable(ctx: ModuleContext, wordlist: str,
                                     hashcat_bin: str,
                                     local_tmp: Path) -> None:
    runner = HashcatRunner(show=MD5_PASSWORD + ":password\n")
    archive = local_tmp / "loot.zip"
    _make_encrypted_zip(archive, "secret.txt", b"classified",
                        ZIP_PASSWORD.encode("utf-8"))
    out = HashcrackPlugin(wordlist=wordlist, binary=hashcat_bin,
                          runner=runner).run([MD5_PASSWORD, str(archive)],
                                             ctx)
    json.dumps(out)      # raises if anything is not serializable
    assert [r["status"] for r in out["results"]] == ["cracked", "cracked"]


def test_plugin_identity_and_registration() -> None:
    from saber.core.registry import registry

    plugin = registry.get("hashcrack")
    assert isinstance(plugin, HashcrackPlugin)
    assert plugin.name == "hashcrack"
    assert plugin.risk_level == "active"
