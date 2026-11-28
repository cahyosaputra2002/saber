"""Filesystem helpers for artifacts that hold credentials or client data.

Capture files carry live session cookies, and the evidence DB carries every
finding. Neither was protected beyond "don't put it in the repo": on POSIX the
umask decided the mode, so a 0o644 capture in a synced or shared directory
leaked a client's session to anyone on the box.

Two guarantees, both cheap:

1. **Owner-only permissions.** Files 0o600, directories 0o700, set at creation
   time (not after the fact, which leaves a window). On Windows the default ACL
   is already per-user; `chmod` there only toggles the read-only flag, so we
   skip it rather than pretend.

2. **Optional encryption at rest.** Uses `cryptography` when it is installed.
   It is *not* a hard dependency: requesting encryption without the library is
   a loud error, never a silent plaintext fallback.
"""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

POSIX = os.name == "posix"

PRIVATE_FILE_MODE = 0o600
PRIVATE_DIR_MODE = 0o700

ENCRYPTED_SUFFIX = ".enc"


def harden_dir(path: str | Path) -> Path:
    """Create `path` (and parents) and restrict it to the owner where possible."""
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    if POSIX:
        try:
            os.chmod(p, PRIVATE_DIR_MODE)
        except OSError:
            pass
    return p


def harden_file(path: str | Path) -> None:
    """Best-effort tightening of an existing file to owner-only."""
    if not POSIX:
        return
    try:
        os.chmod(path, PRIVATE_FILE_MODE)
    except OSError:
        pass


def file_is_private(path: str | Path) -> bool:
    """True when only the owner can read the file (always True on Windows)."""
    if not POSIX:
        return True
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return False
    return not (mode & (stat.S_IRWXG | stat.S_IRWXO))


def write_secret_text(path: str | Path, text: str, *,
                      encrypt: bool = False, key_env: str = "SABER_CAPTURE_KEY"
                      ) -> dict[str, object]:
    """Write text with owner-only permissions; optionally encrypt it.

    Returns a small dict describing what happened so the caller can audit it
    (mode applied, encrypted or not, final path). The caller never has to guess
    whether the artifact ended up protected.
    """
    target = Path(path)
    harden_dir(target.parent)
    payload = text.encode("utf-8")
    encrypted = False

    if encrypt:
        payload = _encrypt(payload, key_env)
        target = target.with_suffix(target.suffix + ENCRYPTED_SUFFIX)
        encrypted = True

    # A symlink at `target` would redirect a plain open() to a file outside
    # the capture directory, so never open the target itself: write a fresh
    # temp file beside it (O_EXCL, so it cannot be pre-planted either), then
    # os.replace() the target. replace() swaps the directory entry -- a link
    # is removed, its destination untouched.
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        if POSIX:
            try:
                os.chmod(tmp_name, PRIVATE_FILE_MODE)  # defeats a permissive umask
            except OSError:
                pass
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    return {
        "path": str(target),
        "encrypted": encrypted,
        "private": file_is_private(target),
        "bytes": len(payload),
    }


def _encrypt(payload: bytes, key_env: str) -> bytes:
    """AES-128-CBC+HMAC (Fernet) with a key from the environment.

    The key must be a Fernet key (32 url-safe base64 bytes). It is deliberately
    *not* derived from a password: a weak passphrase silently protecting a
    session cookie is worse than an explicit failure.
    """
    try:
        from cryptography.fernet import Fernet, InvalidToken  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on install
        raise RuntimeError(
            "capture encryption requested but the 'cryptography' package is "
            "not installed; either `pip install cryptography` or turn "
            "modules.cdpcapture.encrypt off (plaintext is written 0600 instead)"
        ) from exc

    key = os.environ.get(key_env)
    if not key:
        raise RuntimeError(
            f"capture encryption requested but {key_env} is empty; set it to a "
            f"Fernet key (`python -c \"from cryptography.fernet import "
            f"Fernet;print(Fernet.generate_key().decode())\"`) or disable "
            f"modules.cdpcapture.encrypt"
        )
    return Fernet(key.encode()).encrypt(payload)


def is_encrypted_path(path: str | Path) -> bool:
    """True when this artifact is an encrypted capture (`<name>.sh.enc`)."""
    return Path(path).suffix.lower() == ENCRYPTED_SUFFIX


def read_secret_text(path: str | Path, *,
                     key_env: str = "SABER_CAPTURE_KEY") -> str:
    """Read a plaintext or encrypted artifact back as text.

    Decryption is decided by the suffix, so callers never have to know
    whether `modules.cdpcapture.encrypt` was on when the file was written.
    """
    raw = Path(path).read_bytes()
    if is_encrypted_path(path):
        raw = decrypt_bytes(raw, key_env)
    return raw.decode("utf-8", errors="replace")


def decrypt_bytes(payload: bytes, key_env: str = "SABER_CAPTURE_KEY") -> bytes:
    """Inverse of the encryption above, for the replay tooling."""
    try:
        from cryptography.fernet import Fernet, InvalidToken
    except ImportError as exc:  # pragma: no cover - depends on install
        raise RuntimeError(
            "capture is encrypted but the 'cryptography' package is not "
            "installed; `pip install cryptography` (or re-capture with "
            "modules.cdpcapture.encrypt off)"
        ) from exc

    key = os.environ.get(key_env)
    if not key:
        raise RuntimeError(f"{key_env} is empty; cannot decrypt capture")
    try:
        return Fernet(key.encode()).decrypt(payload)
    except InvalidToken as exc:
        raise ValueError("capture decryption failed; key is invalid or data is corrupt") from exc


__all__ = [
    "harden_dir", "harden_file", "file_is_private", "is_encrypted_path",
    "write_secret_text", "read_secret_text", "decrypt_bytes",
    "PRIVATE_FILE_MODE", "PRIVATE_DIR_MODE", "ENCRYPTED_SUFFIX",
]
