"""Ed25519 device keys, canonical manifest signatures and Git SSH commit signatures.

One OpenSSH-format Ed25519 key serves both purposes. Commit signatures are standard SSHSIG blobs: they are produced by
``git -c gpg.format=ssh commit-tree -S`` when available and by a byte-compatible Python implementation otherwise, and
are always verified in Python against the one registered device key (plus ``git verify-commit`` where supported).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from team_git.models import RevisionManifest, TeamMemberDevice, TeamRegistry

SSHSIG_NAMESPACE = "git"
_SSHSIG_MAGIC = b"SSHSIG"
_KEY_TYPE = b"ssh-ed25519"
_ARMOR_BEGIN = "-----BEGIN SSH SIGNATURE-----"
_ARMOR_END = "-----END SSH SIGNATURE-----"
# What signing adds to a pretty-printed manifest.json: one line with an 88-character base64 signature.
MANIFEST_SIGNATURE_LINE_BYTES = len('  "signature": "",\n') + 88


class SigningError(RuntimeError):
    """Key material or signature cannot be produced/parsed (messages never contain key material)."""


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------


def load_private_key(private_key_path: Path) -> Ed25519PrivateKey:
    """Load an unencrypted Ed25519 private key (OpenSSH or PEM/PKCS#8)."""
    try:
        data = Path(private_key_path).read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read signing key: {type(exc).__name__}") from exc
    for loader in (serialization.load_ssh_private_key, serialization.load_pem_private_key):
        try:
            key = loader(data, password=None)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            continue
        if isinstance(key, Ed25519PrivateKey):
            return key
        raise SigningError("signing key is not Ed25519")
    raise SigningError("signing key is not a readable unencrypted OpenSSH/PEM Ed25519 private key")


def load_public_key(public_key_str: str) -> Ed25519PublicKey:
    """Parse an OpenSSH line, a PEM public key or a raw base64 32-byte Ed25519 public key."""
    text = (public_key_str or "").strip()
    try:
        if text.startswith("ssh-"):
            fields = text.split()
            if len(fields) < 2 or fields[0] != "ssh-ed25519" or "\n" in text:
                raise SigningError("public key is not ssh-ed25519")
            key = serialization.load_ssh_public_key(" ".join(fields[:2]).encode("ascii"))
        elif text.startswith("-----BEGIN"):
            key = serialization.load_pem_public_key(text.encode("ascii"))
        else:
            raw = base64.b64decode(text, validate=True)
            key = Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError, UnicodeEncodeError, binascii.Error, UnsupportedAlgorithm) as exc:
        raise SigningError("malformed public key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise SigningError("public key is not Ed25519")
    return key


def openssh_public_key(key: Ed25519PublicKey) -> str:
    return key.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode("ascii")


def _raw_public(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_fingerprint(public_key_str: str) -> str:
    """``SHA256:...`` fingerprint identical to ``ssh-keygen -lf``."""
    digest = _public_key_digest(public_key_str)
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


CROCKFORD_BASE32_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SHORT_FINGERPRINT_BITS = 100
_SHORT_FINGERPRINT_CHARS = SHORT_FINGERPRINT_BITS // 5
# Crockford's decoding aliases: letters that are read aloud or typed as the digit they resemble.
_CROCKFORD_ALIASES = str.maketrans({"O": "0", "I": "1", "L": "1"})


def _public_key_digest(public_key_str: str) -> bytes:
    """SHA-256 of the SSH wire-format public key blob: the one digest both fingerprint formats are derived from."""
    return hashlib.sha256(_public_blob(load_public_key(public_key_str))).digest()


def public_key_short_fingerprint(public_key_str: str) -> str:
    """First 100 bits of the :func:`public_key_fingerprint` digest as ``XXXX-XXXX-XXXX-XXXX-XXXX`` (Crockford Base32)."""
    digest = _public_key_digest(public_key_str)
    value = int.from_bytes(digest, "big") >> (len(digest) * 8 - SHORT_FINGERPRINT_BITS)
    chars = "".join(
        CROCKFORD_BASE32_ALPHABET[(value >> shift) & 31] for shift in range(SHORT_FINGERPRINT_BITS - 5, -1, -5)
    )
    return "-".join(chars[i : i + 4] for i in range(0, _SHORT_FINGERPRINT_CHARS, 4))


def fingerprints_match(candidate: str, public_key_str: str) -> bool:
    """Whether ``candidate`` is this key's complete fingerprint, in either format.

    Accepted: the exact ``SHA256:...`` fingerprint, or all 20 characters of the short fingerprint in any letter case,
    with or without hyphens (``O`` reads as ``0``, ``I``/``L`` as ``1``). A prefix, a single group or an empty string
    never matches, and neither does anything when the key itself cannot be parsed.
    """
    if not isinstance(candidate, str) or not isinstance(public_key_str, str):
        return False
    text = candidate.strip()
    if not text:
        return False
    try:
        if text.startswith("SHA256:"):
            return hmac.compare_digest(text.encode("utf-8"), public_key_fingerprint(public_key_str).encode("ascii"))
        short = text.replace("-", "").upper().translate(_CROCKFORD_ALIASES)
        if len(short) != _SHORT_FINGERPRINT_CHARS or any(c not in CROCKFORD_BASE32_ALPHABET for c in short):
            return False
        expected = public_key_short_fingerprint(public_key_str).replace("-", "")
    except SigningError:
        return False
    return hmac.compare_digest(short.encode("ascii"), expected.encode("ascii"))


def _openssh_private_bytes(key: Ed25519PrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
    )


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _write_replacing(path: Path, text: str) -> None:
    """Atomic replace: a link planted at ``path`` is replaced itself, never written through."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def generate_ed25519_keypair(private_key_path: Path, key_id: str) -> tuple[Path, str]:
    """Create (or reuse) the device key in OpenSSH format; returns ``(private_path, "ssh-ed25519 AAAA... key_id")``.

    An existing key is never overwritten: it is loaded and its public half returned.
    """
    if not re.fullmatch(r"[^\s\x00-\x1f\x7f]{1,128}", key_id or ""):
        raise SigningError("key_id must be a single token without whitespace")
    path = Path(private_key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not os.path.lexists(path):
        try:
            _write_private(path, _openssh_private_bytes(Ed25519PrivateKey.generate()))
        except FileExistsError:
            pass  # lost a race with another process; fall through and reuse its key
    public = f"{openssh_public_key(load_private_key(path).public_key())} {key_id}"
    _write_replacing(path.with_name(path.name + ".pub"), public + "\n")
    return path, public


# ---------------------------------------------------------------------------
# Manifest signatures
# ---------------------------------------------------------------------------


def canonical_json_bytes(data: Any) -> bytes:
    """Sorted keys, no whitespace, UTF-8, no NaN/Infinity."""
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def manifest_signing_bytes(manifest: RevisionManifest) -> bytes:
    return canonical_json_bytes(manifest.to_canonical_dict(include_signature=False))


def sign_manifest(manifest: RevisionManifest, private_key_path: Path) -> str:
    """Return the base64 Ed25519 signature over the canonical manifest without ``signature`` (no mutation)."""
    sig = load_private_key(private_key_path).sign(manifest_signing_bytes(manifest))
    return base64.b64encode(sig).decode("ascii")


def _verify_detached(payload: bytes, signature_b64: Any, public_key_str: str) -> bool:
    if not isinstance(signature_b64, str) or not signature_b64:
        return False
    try:
        sig = base64.b64decode(signature_b64, validate=True)
        load_public_key(public_key_str).verify(sig, payload)
    except (InvalidSignature, SigningError, ValueError, binascii.Error):
        return False
    return True


def verify_manifest_signature(manifest: RevisionManifest, public_key_str: str) -> bool:
    try:
        payload = manifest_signing_bytes(manifest)
    except (ValueError, TypeError, UnicodeEncodeError, AttributeError):
        return False
    return _verify_detached(payload, manifest.signature, public_key_str)


def verify_manifest_dict(raw: dict[str, Any], public_key_str: str) -> bool:
    """Verify the manifest exactly as received, so fields this version does not know stay covered by the signature."""
    try:
        payload = canonical_json_bytes({k: v for k, v in raw.items() if k != "signature"})
    except (ValueError, TypeError, UnicodeEncodeError):
        return False
    return _verify_detached(payload, raw.get("signature"), public_key_str)


# ---------------------------------------------------------------------------
# SSHSIG (OpenSSH PROTOCOL.sshsig)
# ---------------------------------------------------------------------------


def _pack(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _public_blob(key: Ed25519PublicKey) -> bytes:
    return _pack(_KEY_TYPE) + _pack(_raw_public(key))


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.pos = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > len(self.data):
            raise SigningError("truncated SSH signature")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def string(self) -> bytes:
        return self.take(self.u32())

    def done(self) -> None:
        if self.pos != len(self.data):
            raise SigningError("trailing data in SSH signature")


def _sshsig_tbs(payload: bytes, namespace: str, hash_alg: bytes) -> bytes:
    digest = hashlib.new(hash_alg.decode("ascii"), payload).digest()
    return _SSHSIG_MAGIC + _pack(namespace.encode()) + _pack(b"") + _pack(hash_alg) + _pack(digest)


def sshsig_sign(payload: bytes, key: Ed25519PrivateKey, namespace: str = SSHSIG_NAMESPACE) -> str:
    """Armored SSH signature, byte-compatible with ``ssh-keygen -Y sign``."""
    inner = _pack(_KEY_TYPE) + _pack(key.sign(_sshsig_tbs(payload, namespace, b"sha512")))
    blob = (
        _SSHSIG_MAGIC
        + struct.pack(">I", 1)
        + _pack(_public_blob(key.public_key()))
        + _pack(namespace.encode())
        + _pack(b"")
        + _pack(b"sha512")
        + _pack(inner)
    )
    b64 = base64.b64encode(blob).decode("ascii")
    return "\n".join([_ARMOR_BEGIN, *(b64[i : i + 70] for i in range(0, len(b64), 70)), _ARMOR_END])


def sshsig_verify(payload: bytes, armored: str, public_key_str: str, namespace: str = SSHSIG_NAMESPACE) -> bool:
    """Verify an armored SSH signature made by exactly ``public_key_str`` in ``namespace``."""
    try:
        lines = [ln.strip() for ln in armored.strip().splitlines()]
        if len(lines) < 3 or lines[0] != _ARMOR_BEGIN or lines[-1] != _ARMOR_END:
            return False
        r = _Reader(base64.b64decode("".join(lines[1:-1]), validate=True))
        if r.take(6) != _SSHSIG_MAGIC or r.u32() != 1:
            return False
        signer_blob, ns, _reserved, hash_alg, inner = r.string(), r.string(), r.string(), r.string(), r.string()
        r.done()
        key = load_public_key(public_key_str)
        if signer_blob != _public_blob(key) or ns != namespace.encode() or hash_alg not in (b"sha256", b"sha512"):
            return False
        if _reserved != b"":
            return False  # the signed bytes always carry an empty reserved field: anything else was not signed
        s = _Reader(inner)
        if s.string() != _KEY_TYPE:
            return False
        signature = s.string()
        s.done()
        key.verify(signature, _sshsig_tbs(payload, namespace, hash_alg))
    except (InvalidSignature, SigningError, ValueError, binascii.Error):
        return False
    return True


# ---------------------------------------------------------------------------
# Git commit signatures
# ---------------------------------------------------------------------------


def split_commit_signature(raw_commit: bytes, object_id: str | None = None) -> tuple[bytes, str | None]:
    """Split a raw commit object into ``(signed payload, armored signature)``.

    ``object_id`` (the commit's id) tells the hash family: a SHA-1 commit is signed in ``gpgsig`` only. Git treats
    ``gpgsig-sha256`` there as an ordinary header, so a signature offered in it is no signature of that commit.
    """
    head, sep, body = raw_commit.partition(b"\n\n")
    kept: list[bytes] = []
    sig: list[bytes] = []
    in_sig = False
    count = 0
    names: tuple[bytes, ...] = (b"gpgsig ", b"gpgsig-sha256 ")
    if object_id is not None and len(object_id) == 40:
        names = (b"gpgsig ",)
    for line in head.split(b"\n"):
        if line.startswith(names):
            count += 1
            in_sig = True
            sig.append(line.split(b" ", 1)[1])
        elif in_sig and line.startswith(b" "):
            sig.append(line[1:])
        else:
            in_sig = False
            kept.append(line)
    if count != 1:
        return raw_commit, None
    return b"\n".join(kept) + sep + body, b"\n".join(sig).decode("ascii", errors="replace")


def add_commit_signature(unsigned_commit: bytes, armored: str) -> bytes:
    head, _, body = unsigned_commit.partition(b"\n\n")
    return head + b"\ngpgsig " + armored.encode("ascii").replace(b"\n", b"\n ") + b"\n\n" + body


def signer_principal(device: TeamMemberDevice) -> str:
    return f"{device.uid}/{device.did}"


def _allowed_signers_line(device: TeamMemberDevice) -> str:
    principal = signer_principal(device)
    if not re.fullmatch(r"[^\s,*?!\"#\x00-\x1f]+", principal):
        raise SigningError("member uid/did cannot be used as a signer principal")
    return f'{principal} namespaces="{SSHSIG_NAMESPACE}" {openssh_public_key(load_public_key(device.public_key))}'


def build_allowed_signers_file(registry: TeamRegistry, out_path: Path) -> Path:
    """Write an OpenSSH ``allowed_signers`` file with every non-revoked device."""
    lines = [_allowed_signers_line(m) for m in registry.members if not m.revoked]
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    _write_replacing(out, "".join(line + "\n" for line in lines))
    return out


@contextmanager
def openssh_key_file(private_key_path: Path) -> Iterator[Path]:
    """Yield a path ``ssh-keygen`` accepts: the original when suitable, else a private 0600 OpenSSH copy."""
    path = Path(private_key_path)
    key = load_private_key(path)
    original_ok = path.read_bytes().lstrip().startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----")
    if os.name != "nt":
        original_ok = original_ok and not (stat.S_IMODE(path.stat().st_mode) & 0o077)
    if original_ok:
        yield path.resolve()
        return
    with tempfile.TemporaryDirectory(prefix="team-git-key-") as tmp:
        copy = Path(tmp) / "id"
        _write_private(copy, _openssh_private_bytes(key))
        yield copy


def isolated_git_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Environment for local plumbing: ignores user/system Git configuration and inherited ``GIT_*`` variables."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_NO_REPLACE_OBJECTS": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LC_ALL": "C",
        }
    )
    env.update(extra or {})
    return env


def git_verify_commit(bare_repo_path: Path, commit_oid: str, device: TeamMemberDevice) -> bool | None:
    """Second opinion from ``git verify-commit``; ``None`` when this machine's Git/OpenSSH cannot check SSH signatures."""
    if shutil.which("ssh-keygen") is None:
        return None
    with tempfile.TemporaryDirectory(prefix="team-git-signers-") as tmp:
        signers = Path(tmp) / "allowed_signers"
        signers.write_text(_allowed_signers_line(device) + "\n", encoding="utf-8", newline="\n")
        try:
            proc = subprocess.run(
                [
                    "git",
                    f"--git-dir={bare_repo_path}",
                    "-c",
                    "gpg.format=ssh",
                    "-c",
                    "gpg.ssh.program=ssh-keygen",
                    "-c",
                    f"gpg.ssh.allowedSignersFile={signers.as_posix()}",
                    "verify-commit",
                    "--raw",
                    commit_oid,
                ],
                capture_output=True,
                env=isolated_git_env(),
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return None
    if proc.returncode == 0:
        return True
    err = (proc.stderr + proc.stdout).decode("utf-8", errors="replace").lower()
    unsupported = (
        "unknown option",
        "illegal option",
        "unsupported value for gpg.format",
        "cannot run ssh-keygen",
        "ssh-keygen -y find-principals/verify is needed",
        "allowedsignersfile needs to be configured",
    )
    return None if any(x in err for x in unsupported) else False


def verify_commit_signature(bare_repo_path: Path, commit_oid: str, raw_commit: bytes, device: TeamMemberDevice) -> bool:
    """Strict check that ``raw_commit`` was signed by exactly this device's registered key."""
    payload, armored = split_commit_signature(raw_commit, commit_oid)
    if armored is None or not sshsig_verify(payload, armored, device.public_key):
        return False
    return git_verify_commit(bare_repo_path, commit_oid, device) is not False


__all__ = [
    "CROCKFORD_BASE32_ALPHABET",
    "MANIFEST_SIGNATURE_LINE_BYTES",
    "SSHSIG_NAMESPACE",
    "SigningError",
    "add_commit_signature",
    "build_allowed_signers_file",
    "canonical_json_bytes",
    "fingerprints_match",
    "generate_ed25519_keypair",
    "git_verify_commit",
    "isolated_git_env",
    "load_private_key",
    "load_public_key",
    "manifest_signing_bytes",
    "openssh_key_file",
    "openssh_public_key",
    "public_key_fingerprint",
    "public_key_short_fingerprint",
    "sign_manifest",
    "signer_principal",
    "split_commit_signature",
    "sshsig_sign",
    "sshsig_verify",
    "verify_commit_signature",
    "verify_manifest_dict",
    "verify_manifest_signature",
]
