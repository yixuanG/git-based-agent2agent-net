"""Join v1: the dual-signed request a new device makes to be added to ``TEAM.toml``.

A request is one orphan Git commit whose tree holds exactly ``join.json``. Two signatures by the *same* Ed25519 device
key cover it: a detached signature inside ``join.json`` over its canonical form, and the SSHSIG signature of the commit.
Together they prove possession of the key and nothing else: a valid request is never trusted by itself, an admin has to
compare its fingerprint out of band before approving it.

Everything here works on bytes. The same checks therefore run on a request fetched from ``refs/heads/join/<uid>/<did>``
and on an offline ``.team-git-join.json`` bundle, which carries the raw commit, tree and ``join.json`` so that the Git
object ids and both signatures can be recomputed without any repository.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

from team_git.git_sync.plumbing import (
    GitSyncError,
    _require_repo,
    cat_objects,
    resolve_ref,
    run_git,
    safe_id,
    strict_json_loads,
)
from team_git.security.signing import (
    SigningError,
    canonical_json_bytes,
    load_private_key,
    load_public_key,
    openssh_public_key,
    public_key_fingerprint,
    public_key_short_fingerprint,
    split_commit_signature,
    sshsig_verify,
)

JOIN_SCHEMA_VERSION = 1
JOIN_KIND = "join_request"
JOIN_FILENAME = "join.json"
JOIN_SIGNATURE_PREFIX = b"team-git/join/v1\x00"
JOIN_REPO_BINDING_ALGORITHM = "team-main-genesis-v1"
MAX_JOIN_JSON_BYTES = 16384
MAX_JOIN_COMMIT_BYTES = 32768
JOIN_MAX_AGE_SECONDS = 7 * 86400
JOIN_MAX_FUTURE_SKEW_SECONDS = 300

JOIN_BUNDLE_SCHEMA_VERSION = 1
JOIN_BUNDLE_KIND = "join_bundle"
JOIN_BUNDLE_FILENAME = ".team-git-join.json"
MAX_JOIN_BUNDLE_BYTES = 131072

_PAYLOAD_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "uid",
        "did",
        "key_id",
        "public_key",
        "fingerprint",
        "repo_binding",
        "created_at",
        "nonce",
        "signature",
    }
)
_BINDING_KEYS = frozenset({"algorithm", "oid"})
_BUNDLE_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "uid",
        "did",
        "commit_oid",
        "commit",
        "tree",
        "join_json",
        "fingerprint",
        "fingerprint_short",
    }
)
# A request states who asks and with which key. It can never state what the team should grant.
_FORBIDDEN_KEYS = frozenset({"role", "roles", "admin", "is_admin", "revoked", "policy", "policies", "permissions"})
_OID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_KEY_ID_RE = re.compile(r"[^\s\x00-\x1f\x7f]{1,128}")
_PUBLIC_KEY_RE = re.compile(r"ssh-ed25519 [A-Za-z0-9+/]+={0,2}")
_NONCE_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_SIGNATURE_RE = re.compile(r"[A-Za-z0-9+/]{86}==")
_CREATED_AT_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_TREE_ENTRY_PREFIX = b"100644 " + JOIN_FILENAME.encode("ascii") + b"\x00"


@dataclass(frozen=True)
class JoinValidationResult:
    """Outcome of validating one join request.

    ``state`` is ``valid``, ``expired`` (everything including the signatures is right, but it is older than seven days)
    or ``invalid``. ``payload`` and both fingerprints are only set for ``valid`` and ``expired``: nothing from an invalid
    request is handed on. ``ok`` is true for ``valid`` alone.
    """

    ok: bool
    state: str
    code: str | None = None
    payload: dict[str, Any] | None = None
    fingerprint: str | None = None
    fingerprint_short: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "state": self.state,
            "code": self.code,
            "payload": self.payload,
            "fingerprint": self.fingerprint,
            "fingerprint_short": self.fingerprint_short,
            "detail": self.detail,
        }


def _invalid(code: str, detail: str) -> JoinValidationResult:
    return JoinValidationResult(False, "invalid", code, detail=detail)


def _signing_bytes(payload: dict[str, Any]) -> bytes:
    return JOIN_SIGNATURE_PREFIX + canonical_json_bytes({k: v for k, v in payload.items() if k != "signature"})


def _timestamp(value: datetime | float | int | None) -> float:
    if value is None:
        return datetime.now(UTC).timestamp()
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp()
    return float(value)


def _format_created_at(value: datetime | str | None) -> str:
    if isinstance(value, str):
        if not _CREATED_AT_RE.fullmatch(value):
            raise SigningError("created_at must be UTC RFC 3339 with whole seconds, like 2026-12-18T14:00:00Z")
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
        return value
    moment = value or datetime.now(UTC)
    moment = moment if moment.tzinfo else moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _git_oid(kind: str, data: bytes, *, like: str) -> str:
    """Object id Git gives ``data``, in the hash (SHA-1 or SHA-256) that produced an id as long as ``like``."""
    digest = hashlib.sha256() if len(like) == 64 else hashlib.sha1(usedforsecurity=False)
    digest.update(f"{kind} {len(data)}".encode("ascii") + b"\x00" + data)
    return digest.hexdigest()


# ---------------------------------------------------------------------------
# Creating
# ---------------------------------------------------------------------------


def build_and_sign_join_payload(
    *,
    uid: str,
    did: str,
    key_id: str,
    public_key: str,
    private_key_path: Path,
    genesis_oid: str,
    created_at: datetime | str | None = None,
    nonce: bytes | None = None,
) -> dict[str, Any]:
    """The signed ``join.json`` content for this device, bound to the team whose ``main`` genesis is ``genesis_oid``.

    ``public_key`` may carry a comment; the payload holds the canonical two-field form. Raises ``SigningError`` when the
    private key is not the one ``public_key`` belongs to, or when an argument could not pass validation later.
    """
    try:
        safe_id(uid, "uid")
        safe_id(did, "did")
    except GitSyncError as exc:
        raise SigningError(str(exc)) from exc
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise SigningError("key_id must be a single token without whitespace")
    if not isinstance(genesis_oid, str) or not _OID_RE.fullmatch(genesis_oid):
        raise SigningError("genesis_oid must be a full lowercase commit id")
    canonical = openssh_public_key(load_public_key(public_key))
    key = load_private_key(private_key_path)
    if openssh_public_key(key.public_key()) != canonical:
        raise SigningError("private key does not belong to the given public key")
    raw_nonce = os.urandom(32) if nonce is None else bytes(nonce)
    if len(raw_nonce) != 32:
        raise SigningError("nonce must be exactly 32 bytes")
    payload: dict[str, Any] = {
        "schema_version": JOIN_SCHEMA_VERSION,
        "kind": JOIN_KIND,
        "uid": uid,
        "did": did,
        "key_id": key_id,
        "public_key": canonical,
        "fingerprint": public_key_fingerprint(canonical),
        "repo_binding": {"algorithm": JOIN_REPO_BINDING_ALGORITHM, "oid": genesis_oid},
        "created_at": _format_created_at(created_at),
        "nonce": base64.urlsafe_b64encode(raw_nonce).decode("ascii").rstrip("="),
    }
    payload["signature"] = base64.b64encode(key.sign(_signing_bytes(payload))).decode("ascii")
    return payload


def serialize_join_payload(payload: dict[str, Any]) -> bytes:
    """Bytes of ``join.json`` as committed (the signature covers the canonical form, not this layout)."""
    return (json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Validating join.json (rules 1-9 and 11; rule 10 needs the commit, see verify_join_objects)
# ---------------------------------------------------------------------------


def _forbidden_key(value: Any) -> str | None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key.casefold() in _FORBIDDEN_KEYS:
                return key
            if found := _forbidden_key(item):
                return found
    elif isinstance(value, list):
        for item in value:
            if found := _forbidden_key(item):
                return found
    return None


def _check_keys(raw: dict[str, Any], allowed: frozenset[str], where: str) -> JoinValidationResult | None:
    if unknown := sorted(set(raw) - allowed):
        return _invalid("unknown_field", f"{where} has a field this version does not allow: {unknown[0][:64]!r}")
    if missing := sorted(allowed - set(raw)):
        return _invalid("missing_field", f"{where} lacks the field {missing[0]!r}")
    return None


def validate_join_payload(
    raw_bytes: bytes,
    *,
    expected_uid: str,
    expected_did: str,
    expected_genesis_oid: str,
    now: datetime | float | int | None = None,
) -> JoinValidationResult:
    """Check the bytes of a ``join.json`` against every rule that does not need the commit.

    ``expected_uid``/``expected_did`` come from the ref the request was found under, ``expected_genesis_oid`` from this
    device's own verified ``main``. The age limit is judged last, so ``expired`` always means "otherwise valid".
    """
    if not isinstance(raw_bytes, bytes | bytearray):
        return _invalid("join_invalid", "join.json is not bytes")
    if len(raw_bytes) > MAX_JOIN_JSON_BYTES:
        return _invalid("join_too_large", f"join.json has more than {MAX_JOIN_JSON_BYTES} bytes")
    # 1. strict JSON, exact key set.
    try:
        raw = strict_json_loads(bytes(raw_bytes))
    except (ValueError, UnicodeDecodeError):
        return _invalid("join_not_strict_json", "join.json is not strict JSON (malformed or duplicate keys)")
    if not isinstance(raw, dict):
        return _invalid("join_not_object", "join.json is not an object")
    # 11. no role/admin/revoked/policy anywhere; reported before the generic unknown-field error.
    if forbidden := _forbidden_key(raw):
        return _invalid("forbidden_field", f"a join request must not contain {forbidden[:64]!r}")
    if error := _check_keys(raw, _PAYLOAD_KEYS, "join.json"):
        return error
    # 2. version and kind.
    if type(raw["schema_version"]) is not int or raw["schema_version"] != JOIN_SCHEMA_VERSION:
        return _invalid("schema_unsupported", "unsupported schema_version")
    if raw["kind"] != JOIN_KIND:
        return _invalid("kind_invalid", "kind is not join_request")
    for key in ("uid", "did", "key_id", "public_key", "fingerprint", "created_at", "nonce", "signature"):
        if not isinstance(raw[key], str):
            return _invalid("field_invalid", f"field {key} is not a string")
    # 3. identity equals the ref it was found under, byte for byte.
    try:
        safe_id(raw["uid"], "uid")
        safe_id(raw["did"], "did")
    except GitSyncError:
        return _invalid("invalid_id", "uid or did is not a valid identifier")
    if (raw["uid"], raw["did"]) != (expected_uid, expected_did):
        return _invalid("identity_mismatch", "uid/did does not match the join branch")
    if not _KEY_ID_RE.fullmatch(raw["key_id"]):
        return _invalid("key_id_invalid", "key_id is not a single token")
    # 4. canonical OpenSSH Ed25519 public key, no comment.
    try:
        if not _PUBLIC_KEY_RE.fullmatch(raw["public_key"]):
            raise SigningError("not canonical")
        key = load_public_key(raw["public_key"])
        if openssh_public_key(key) != raw["public_key"]:
            raise SigningError("not canonical")
        fingerprint = public_key_fingerprint(raw["public_key"])
        fingerprint_short = public_key_short_fingerprint(raw["public_key"])
    except SigningError:
        return _invalid("public_key_invalid", "public_key is not a canonical ssh-ed25519 key without comment")
    # 5. fingerprint is the recomputed one.
    if raw["fingerprint"] != fingerprint:
        return _invalid("fingerprint_mismatch", "fingerprint does not belong to public_key")
    # 6. nonce is 32 bytes, signature 64 bytes, each in its one canonical encoding.
    try:
        nonce = base64.urlsafe_b64decode(raw["nonce"] + "=") if _NONCE_RE.fullmatch(raw["nonce"]) else b""
    except (ValueError, binascii.Error):
        nonce = b""
    if len(nonce) != 32 or base64.urlsafe_b64encode(nonce).decode("ascii").rstrip("=") != raw["nonce"]:
        return _invalid("nonce_invalid", "nonce is not 32 bytes of unpadded base64url")
    try:
        signature = (
            base64.b64decode(raw["signature"], validate=True) if _SIGNATURE_RE.fullmatch(raw["signature"]) else b""
        )
    except (ValueError, binascii.Error):
        signature = b""
    if len(signature) != 64 or base64.b64encode(signature).decode("ascii") != raw["signature"]:
        return _invalid("signature_malformed", "signature is not 64 bytes of base64")
    # 7. created_at: UTC RFC 3339, not from the future (its age is judged at the very end).
    try:
        if not _CREATED_AT_RE.fullmatch(raw["created_at"]):
            raise ValueError("format")
        created = datetime.strptime(raw["created_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
    except (ValueError, OverflowError):
        return _invalid("created_at_invalid", "created_at is not UTC RFC 3339 (YYYY-MM-DDTHH:MM:SSZ)")
    current = _timestamp(now)
    if created - current > JOIN_MAX_FUTURE_SKEW_SECONDS:
        return _invalid("created_at_in_future", "created_at lies more than five minutes in the future")
    # 8. bound to this team's main genesis.
    binding = raw["repo_binding"]
    if not isinstance(binding, dict):
        return _invalid("repo_binding_invalid", "repo_binding is not an object")
    if error := _check_keys(binding, _BINDING_KEYS, "repo_binding"):
        return error
    if binding["algorithm"] != JOIN_REPO_BINDING_ALGORITHM:
        return _invalid("repo_binding_invalid", "unsupported repo_binding algorithm")
    if not isinstance(binding["oid"], str) or not _OID_RE.fullmatch(binding["oid"]):
        return _invalid("repo_binding_invalid", "repo_binding oid is not a full commit id")
    if not isinstance(expected_genesis_oid, str) or not _OID_RE.fullmatch(expected_genesis_oid):
        return _invalid("genesis_unknown", "this device has no verified main genesis to compare with")
    if binding["oid"] != expected_genesis_oid:
        return _invalid("repo_binding_mismatch", "request was made for another team repository")
    # 9. detached Ed25519 signature over the canonical unsigned payload.
    try:
        key.verify(signature, _signing_bytes(raw))
    except (InvalidSignature, ValueError, TypeError, UnicodeEncodeError):
        return _invalid("signature_invalid", "payload signature was not made by public_key")
    if current - created > JOIN_MAX_AGE_SECONDS:
        return JoinValidationResult(
            False, "expired", "join_expired", raw, fingerprint, fingerprint_short, "request is older than seven days"
        )
    return JoinValidationResult(True, "valid", None, raw, fingerprint, fingerprint_short)


# ---------------------------------------------------------------------------
# Validating the whole request: commit + tree + join.json
# ---------------------------------------------------------------------------


def verify_join_objects(
    *,
    commit_oid: str,
    raw_commit: bytes,
    raw_tree: bytes,
    join_json: bytes,
    expected_uid: str,
    expected_did: str,
    expected_genesis_oid: str,
    now: datetime | float | int | None = None,
) -> JoinValidationResult:
    """All eleven rules on the raw Git objects of one request, without a repository.

    The object ids are recomputed, so the three byte strings are proven to be exactly the commit ``commit_oid``, its
    tree and its only file. The commit must have no parent and a tree of one regular ``join.json``, and its SSHSIG
    signature must come from the very key that signed ``join.json`` (rule 10).
    """
    if not isinstance(commit_oid, str) or not _OID_RE.fullmatch(commit_oid):
        return _invalid("commit_oid_invalid", "commit id is not a full object id")
    if len(raw_commit) > MAX_JOIN_COMMIT_BYTES:
        return _invalid("commit_too_large", f"commit object has more than {MAX_JOIN_COMMIT_BYTES} bytes")
    if len(join_json) > MAX_JOIN_JSON_BYTES:
        return _invalid("join_too_large", f"join.json has more than {MAX_JOIN_JSON_BYTES} bytes")
    if _git_oid("commit", raw_commit, like=commit_oid) != commit_oid:
        return _invalid("commit_oid_mismatch", "commit bytes do not hash to the commit id")
    if isinstance(expected_genesis_oid, str) and _OID_RE.fullmatch(expected_genesis_oid):
        if len(commit_oid) != len(expected_genesis_oid):
            # One repository has one hash: a SHA-256 commit cannot be a request for a SHA-1 team (or the reverse).
            return _invalid("object_format_mismatch", "commit id is not in the hash format of this team repository")
    header, separator, _message = raw_commit.partition(b"\n\n")
    if not separator:
        return _invalid("commit_malformed", "commit has no header block")
    head = header.split(b"\n")
    if any(line.startswith(b"parent ") for line in head):
        return _invalid("commit_has_parents", "a join request must be a single root commit")
    trees = [line[5:] for line in head if line.startswith(b"tree ")]
    if len(trees) != 1 or not head[0].startswith(b"tree "):
        return _invalid("commit_malformed", "commit does not name exactly one tree")
    tree_oid = trees[0].decode("ascii", errors="replace")
    if not _OID_RE.fullmatch(tree_oid) or len(tree_oid) != len(commit_oid):
        return _invalid("commit_malformed", "commit does not name a tree in its own hash format")
    # Exactly the headers a signed root commit has. Git itself (``fsck``, ``verify-commit``) never sees an offline
    # file, so what it would refuse is refused here: no author or committer, a repeated or unknown header, a
    # signature in the header of the other hash family.
    signature_headers = (b"gpgsig",) if len(commit_oid) == 40 else (b"gpgsig", b"gpgsig-sha256")
    seen: list[bytes] = []
    for line in head:
        if line.startswith(b" "):
            if not seen or seen[-1] not in signature_headers:
                return _invalid("commit_malformed", "commit has a continuation line outside its signature")
            continue
        name, space, value = line.partition(b" ")
        if not space or not value or name not in (b"tree", b"author", b"committer", *signature_headers):
            return _invalid("commit_malformed", "commit has a header a join request never has")
        seen.append(name)
    if seen[:3] != [b"tree", b"author", b"committer"] or len(seen) > 4:
        return _invalid(
            "commit_malformed", "commit is not exactly tree, author, committer and one signature, in that order"
        )
    if len(seen) != 4:
        return _invalid("commit_signature_invalid", "commit was not signed by the key in join.json")
    if _git_oid("tree", raw_tree, like=commit_oid) != tree_oid:
        return _invalid("tree_oid_mismatch", "tree bytes do not hash to the tree the commit names")
    blob_oid = raw_tree[len(_TREE_ENTRY_PREFIX) :].hex()
    if not raw_tree.startswith(_TREE_ENTRY_PREFIX) or len(blob_oid) != len(commit_oid):
        return _invalid("tree_invalid", "tree must hold exactly one regular file named join.json")
    if _git_oid("blob", join_json, like=commit_oid) != blob_oid:
        return _invalid("blob_oid_mismatch", "join.json bytes do not hash to the file in the tree")
    result = validate_join_payload(
        join_json,
        expected_uid=expected_uid,
        expected_did=expected_did,
        expected_genesis_oid=expected_genesis_oid,
        now=now,
    )
    if result.payload is None:
        return result
    signed, armored = split_commit_signature(raw_commit, commit_oid)
    if armored is None or not sshsig_verify(signed, armored, result.payload["public_key"]):
        return _invalid("commit_signature_invalid", "commit was not signed by the key in join.json")
    return result


# ---------------------------------------------------------------------------
# Offline bundle (.team-git-join.json)
# ---------------------------------------------------------------------------


def read_join_objects(bare_repo_path: Path, commit_oid: str) -> tuple[bytes, bytes, bytes]:
    """``(raw commit, raw tree, join.json)`` of a join commit in a local repository, refusing oversized objects."""
    bare = _require_repo(bare_repo_path)
    oid = resolve_ref(bare, commit_oid) if _OID_RE.fullmatch(commit_oid or "") else None
    if oid is None:
        raise GitSyncError("commit_missing", "join commit not found")
    raw_commit = _read_object(bare, oid, "commit", MAX_JOIN_COMMIT_BYTES)
    if any(line.startswith(b"parent ") for line in raw_commit.partition(b"\n\n")[0].split(b"\n")):
        raise GitSyncError("commit_has_parents", "a join request must be a single root commit")
    first = raw_commit.split(b"\n", 1)[0]
    tree_oid = first[5:].decode("ascii", errors="replace") if first.startswith(b"tree ") else ""
    if not _OID_RE.fullmatch(tree_oid):
        raise GitSyncError("commit_malformed", "commit does not name a tree")
    raw_tree = _read_object(bare, tree_oid, "tree", len(_TREE_ENTRY_PREFIX) + 32)
    blob_oid = raw_tree[len(_TREE_ENTRY_PREFIX) :].hex()
    if not raw_tree.startswith(_TREE_ENTRY_PREFIX) or len(blob_oid) != len(oid):
        raise GitSyncError("tree_invalid", "tree must hold exactly one regular file named join.json")
    return raw_commit, raw_tree, _read_object(bare, blob_oid, "blob", MAX_JOIN_JSON_BYTES)


def _read_object(bare: Path, oid: str, kind: str, limit: int) -> bytes:
    """Read one object after asking for its type and size first: an oversized one is never loaded."""
    proc = run_git(bare, ["cat-file", "--batch-check"], input_bytes=(oid + "\n").encode("ascii"))
    header = proc.stdout.decode("ascii", errors="replace").split()
    if len(header) != 3 or header[1] != kind:
        raise GitSyncError(f"{kind}_missing" if kind != "tree" else "tree_invalid", f"{kind} object is not available")
    if int(header[2]) > limit:
        raise GitSyncError(
            {"commit": "commit_too_large", "tree": "tree_invalid", "blob": "join_too_large"}[kind],
            f"{kind} object is larger than a join request allows",
        )
    got = cat_objects(bare, [oid]).get(oid)
    if got is None or got[0] != kind:
        raise GitSyncError(f"{kind}_missing", f"{kind} object is not available")
    return got[1]


def export_join_bundle(bare_repo_path: Path, commit_oid: str) -> dict[str, Any]:
    """Self-contained copy of a local join commit for a device that cannot push: the ``.team-git-join.json`` content.

    It carries the raw signed commit, its tree and ``join.json`` so the receiving admin can recompute every object id
    and verify both signatures. The fingerprints in it are for the human who forwards the file; verification
    recomputes them and never reads these fields.
    """
    raw_commit, raw_tree, join_json = read_join_objects(bare_repo_path, commit_oid)
    try:
        text = join_json.decode("utf-8")
        payload = strict_json_loads(join_json)
        uid, did, public_key = safe_id(payload["uid"], "uid"), safe_id(payload["did"], "did"), payload["public_key"]
        fingerprint, short = public_key_fingerprint(public_key), public_key_short_fingerprint(public_key)
    except (ValueError, KeyError, TypeError, SigningError) as exc:
        raise GitSyncError("join_invalid", "commit does not hold a readable join request") from exc
    return {
        "schema_version": JOIN_BUNDLE_SCHEMA_VERSION,
        "kind": JOIN_BUNDLE_KIND,
        "uid": uid,
        "did": did,
        "commit_oid": resolve_ref(Path(bare_repo_path), commit_oid),
        "commit": base64.b64encode(raw_commit).decode("ascii"),
        "tree": base64.b64encode(raw_tree).decode("ascii"),
        "join_json": text,
        "fingerprint": fingerprint,
        "fingerprint_short": short,
    }


def dump_join_bundle(bundle: dict[str, Any]) -> bytes:
    """Bytes to write to ``.team-git-join.json``."""
    return (json.dumps(bundle, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def verify_join_bundle(
    bundle_data: dict[str, Any] | bytes | str,
    *,
    expected_genesis_oid: str,
    now: datetime | float | int | None = None,
) -> JoinValidationResult:
    """Verify an offline bundle exactly as strictly as a request fetched from the remote.

    A bundle without the signed commit, or whose commit, tree and ``join.json`` do not hash into each other, is
    refused: a bare ``join.json`` proves nothing about the commit signature and is never accepted on its own.
    The device identity is the one in the signed ``join.json``; the bundle's own ``uid``/``did`` must repeat it.
    """
    data: Any = bundle_data
    if isinstance(data, str):
        data = data.encode("utf-8")
    if isinstance(data, bytes | bytearray):
        if len(data) > MAX_JOIN_BUNDLE_BYTES:
            return _invalid("bundle_too_large", f"join file has more than {MAX_JOIN_BUNDLE_BYTES} bytes")
        try:
            data = strict_json_loads(bytes(data))
        except (ValueError, UnicodeDecodeError):
            return _invalid("bundle_invalid", "join file is not strict JSON")
    if not isinstance(data, dict):
        return _invalid("bundle_invalid", "join file is not an object")
    if data.get("kind") == JOIN_KIND or ("signature" in data and "commit" not in data):
        return _invalid("bundle_commit_missing", "a bare join.json without its signed commit is not accepted")
    if forbidden := _forbidden_key(data):
        return _invalid("forbidden_field", f"a join file must not contain {forbidden[:64]!r}")
    if any(k not in data for k in ("commit_oid", "commit", "tree")):
        return _invalid("bundle_commit_missing", "join file does not carry the signed commit and its tree")
    if error := _check_keys(data, _BUNDLE_KEYS, "join file"):
        return error
    if type(data["schema_version"]) is not int or data["schema_version"] != JOIN_BUNDLE_SCHEMA_VERSION:
        return _invalid("schema_unsupported", "unsupported join file schema_version")
    if data["kind"] != JOIN_BUNDLE_KIND:
        return _invalid("kind_invalid", "kind is not join_bundle")
    if any(not isinstance(data[k], str) for k in _BUNDLE_KEYS - {"schema_version"}):
        return _invalid("bundle_invalid", "join file has a field that is not a string")
    try:
        raw_commit = base64.b64decode(data["commit"], validate=True)
        raw_tree = base64.b64decode(data["tree"], validate=True)
        join_json = data["join_json"].encode("utf-8")
    except (ValueError, binascii.Error, UnicodeEncodeError):
        return _invalid("bundle_invalid", "join file objects are not valid base64")
    if (
        base64.b64encode(raw_commit).decode("ascii") != data["commit"]
        or base64.b64encode(raw_tree).decode("ascii") != data["tree"]
    ):
        return _invalid("bundle_invalid", "join file objects are not canonical base64")
    if not raw_commit or not raw_tree:
        return _invalid("bundle_commit_missing", "join file does not carry the signed commit and its tree")
    try:
        uid, did = safe_id(data["uid"], "uid"), safe_id(data["did"], "did")
    except GitSyncError:
        return _invalid("invalid_id", "uid or did is not a valid identifier")
    result = verify_join_objects(
        commit_oid=data["commit_oid"],
        raw_commit=raw_commit,
        raw_tree=raw_tree,
        join_json=join_json,
        expected_uid=uid,
        expected_did=did,
        expected_genesis_oid=expected_genesis_oid,
        now=now,
    )
    if result.fingerprint is not None and (
        data["fingerprint"] != result.fingerprint or data["fingerprint_short"] != result.fingerprint_short
    ):
        # Trust never comes from these two fields, but a human reads them off the file: a file that shows another
        # fingerprint than the key inside it is an attempt to have the wrong one confirmed.
        return _invalid("bundle_fingerprint_mismatch", "fingerprint shown in the join file is not that of its key")
    return result


__all__ = [
    "JOIN_BUNDLE_FILENAME",
    "JOIN_BUNDLE_KIND",
    "JOIN_BUNDLE_SCHEMA_VERSION",
    "JOIN_FILENAME",
    "JOIN_KIND",
    "JOIN_MAX_AGE_SECONDS",
    "JOIN_MAX_FUTURE_SKEW_SECONDS",
    "JOIN_REPO_BINDING_ALGORITHM",
    "JOIN_SCHEMA_VERSION",
    "JOIN_SIGNATURE_PREFIX",
    "MAX_JOIN_BUNDLE_BYTES",
    "MAX_JOIN_COMMIT_BYTES",
    "MAX_JOIN_JSON_BYTES",
    "JoinValidationResult",
    "build_and_sign_join_payload",
    "dump_join_bundle",
    "export_join_bundle",
    "read_join_objects",
    "serialize_join_payload",
    "validate_join_payload",
    "verify_join_objects",
    "verify_join_bundle",
]
