"""Receiver-side triple verification: identity, lineage, content.

Nothing fetched from the team remote may be indexed, shown or forked before it passes here. Verification is strict and
ordered: the first commit that fails stops the walk, so ``verified_tip`` always ends a fully verified history.

Errors are strings of the form ``"<code>: <detail>"``; codes are stable.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from team_git.git_sync.plumbing import (
    INDEX_PATH_RE,
    MANIFEST_PATH_RE,
    OBJECT_PATH_RE,
    REMOTE_PREFIX,
    TEAM_TOML,
    WHOLE_SHARE,
    WITHDRAWAL_PATH_RE,
    GitSyncError,
    _introducing_commit,
    _latest_share_revision,
    _parse_team_toml,
    _require_repo,
    cat_objects,
    commit_parents,
    is_ancestor,
    list_branch_revisions,
    list_withdrawals,
    member_branch_ref,
    read_raw_commit,
    remote_member_ref,
    resolve_entry_path,
    resolve_ref,
    run_git,
    safe_id,
    strict_json_loads,
    tree_entries,
)
from team_git.models import Origin, RevisionManifest, TeamMemberDevice, TeamRegistry
from team_git.security.paths import (
    PathPolicyError,
    case_key,
    check_case_collisions,
    is_blacklisted_path,
    normalize_logical_path,
)
from team_git.security.signing import verify_commit_signature, verify_manifest_dict

SUPPORTED_SCHEMA_VERSION = 1
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_SHA_RE = re.compile(r"[0-9a-f]{64}")
_REVISION_FILE_RE = re.compile(
    r"(?:manifest\.json|HANDOFF\.md|messages\.jsonl|transcript\.md"
    r"|(?:subagents|sidechat)/[^/]+/(?:messages\.jsonl|transcript\.md)|files/.+)"
)


@dataclass
class _Context:
    bare: Path
    uid: str
    did: str
    registry: TeamRegistry
    device: TeamMemberDevice
    known_verified: set[str] = field(default_factory=set)
    signature_cache: dict[str, bool] = field(default_factory=dict)


def _identity(registry: TeamRegistry, uid: str, did: str) -> tuple[TeamMemberDevice | None, list[str]]:
    matches = [m for m in registry.members if m.uid == uid and m.did == did]
    if len(matches) != 1:
        return None, ["device_unregistered: branch does not belong to exactly one registered device"]
    if matches[0].revoked:
        return None, ["device_revoked: this device key has been revoked"]
    return matches[0], []


def _signed_by(ctx: _Context, oid: str, raw: bytes, device: TeamMemberDevice) -> bool:
    key = f"{oid}:{device.uid}/{device.did}"
    if key not in ctx.signature_cache:
        ctx.signature_cache[key] = verify_commit_signature(ctx.bare, oid, raw, device)
    return ctx.signature_cache[key]


def _canonical_path(path: Any) -> str | None:
    """Return an error detail when ``path`` is not already in canonical safe form."""
    if not isinstance(path, str):
        return "path is not a string"
    try:
        return None if normalize_logical_path(path) == path else "path is not canonical"
    except PathPolicyError as exc:
        return f"unsafe path ({exc.code})"


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def _parse_manifest(data: bytes) -> tuple[dict[str, Any] | None, RevisionManifest | None, list[str]]:
    if len(data) > MAX_MANIFEST_BYTES:
        return None, None, ["manifest_invalid: manifest is too large"]
    try:
        raw = strict_json_loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        return None, None, [f"manifest_invalid: {exc if 'duplicate' in str(exc) else 'not strict JSON'}"]
    if not isinstance(raw, dict):
        return None, None, ["manifest_invalid: manifest is not an object"]
    if raw.get("schema_version") != SUPPORTED_SCHEMA_VERSION or isinstance(raw.get("schema_version"), bool):
        return None, None, ["schema_unsupported: unsupported schema_version"]
    for key in ("project", "share_id", "revision_id", "author", "device_id", "signer_key_id", "created_at"):
        if not isinstance(raw.get(key), str) or not raw[key]:
            return None, None, [f"manifest_invalid: field {key} is missing"]
    for key in ("entries", "attachments", "streams"):
        items = raw.get(key)
        if not isinstance(items, list) or not all(isinstance(x, dict) for x in items):
            return None, None, [f"manifest_invalid: field {key} is malformed"]
    if raw.get("forked_from") is not None and not isinstance(raw["forked_from"], dict):
        return None, None, ["manifest_invalid: field forked_from is malformed"]
    parent = raw.get("parent_revision_id")
    if parent is not None and not isinstance(parent, str):
        return None, None, ["manifest_invalid: field parent_revision_id is malformed"]
    for item in [*raw["entries"], *raw["attachments"]]:
        if type(item.get("bytes")) is not int or item["bytes"] < 0 or not isinstance(item.get("sha256"), str):
            return None, None, ["manifest_invalid: file entry has malformed size or hash"]
    try:
        return raw, RevisionManifest.from_dict(raw), []
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return None, None, [f"manifest_invalid: {type(exc).__name__}"]


def _verify_origin(ctx: _Context, origin: Origin) -> list[str]:
    """``forked_from`` must name a real revision, at the commit that published it, signed by its claimed author."""
    err = "forked_from_unverified"
    try:
        for value in (origin.author, origin.device_id, origin.share_id, origin.revision_id):
            safe_id(value)
    except GitSyncError:
        return [f"{err}: malformed origin identifiers"]
    source = next((m for m in ctx.registry.members if (m.uid, m.did) == (origin.author, origin.device_id)), None)
    if source is None:
        return [f"{err}: origin device is not registered"]
    if not re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", origin.git_commit):
        return [f"{err}: malformed origin commit"]
    commit = resolve_ref(ctx.bare, origin.git_commit)
    if commit is None:
        return [f"{err}: origin commit is not available"]
    if commit not in ctx.known_verified:
        refs = (member_branch_ref(source.uid, source.did), remote_member_ref(source.uid, source.did))
        tips = [t for t in (resolve_ref(ctx.bare, r) for r in refs) if t]
        if not any(is_ancestor(ctx.bare, commit, t) for t in tips):
            return [f"{err}: origin commit is not on its author's branch"]
        # A since-revoked key still proves authorship of what it signed before; it cannot add new branch commits here.
        if not _signed_by(ctx, commit, read_raw_commit(ctx.bare, commit), source):
            return [f"{err}: origin commit signature is invalid"]
    tail = f"/shares/{origin.share_id}/{origin.revision_id}/manifest.json"
    paths = [
        p for p in tree_entries(ctx.bare, commit, ["projects"]) if MANIFEST_PATH_RE.fullmatch(p) and p.endswith(tail)
    ]
    if len(paths) != 1:
        return [f"{err}: origin revision does not exist at that commit"]
    if _introducing_commit(ctx.bare, commit, paths[0]) != commit:
        return [f"{err}: origin commit did not publish that revision"]
    entry = tree_entries(ctx.bare, commit, paths)[paths[0]]
    blob = cat_objects(ctx.bare, [entry[2]]).get(entry[2])
    raw, manifest, errors = _parse_manifest(blob[1]) if blob else (None, None, ["missing"])
    if errors or raw is None or manifest is None:
        return [f"{err}: origin manifest is invalid"]
    claimed = (manifest.author, manifest.device_id, manifest.share_id, manifest.revision_id)
    if claimed != (origin.author, origin.device_id, origin.share_id, origin.revision_id) or not verify_manifest_dict(
        raw, source.public_key
    ):
        return [f"{err}: origin manifest does not match its claimed author"]
    return []


def _verify_content(ctx: _Context, commit: str, prefix: str, manifest: RevisionManifest) -> list[str]:
    errors: list[str] = []
    manifest_path = prefix + "manifest.json"
    tree = tree_entries(ctx.bare, commit, [prefix.rstrip("/")])
    expected: dict[str, tuple[int, str]] = {}

    for entry in manifest.entries:
        detail = _canonical_path(entry.path)
        path = resolve_entry_path(prefix, entry.path)
        if detail is None and path == entry.path and not OBJECT_PATH_RE.fullmatch(path) and not path.startswith(prefix):
            detail = "entry points outside its revision"
        if detail is None and path == manifest_path:
            detail = "manifest cannot list itself"
        if detail is None and path in expected:
            detail = "duplicate entry"
        if detail is None and not _SHA_RE.fullmatch(entry.sha256):
            detail = "malformed sha256"
        if detail:
            errors.append(f"entry_invalid: {detail}")
            continue
        expected[path] = (entry.bytes, entry.sha256)
    entry_paths = set(expected)

    logical: list[str] = []
    for att in manifest.attachments:
        detail = _canonical_path(att.logical_path)
        if detail is None and is_blacklisted_path(att.logical_path)[0]:
            detail = "forbidden path"
        if detail is None and (re.search(r"[\\/]", att.display_name) or is_blacklisted_path(att.display_name)[0]):
            detail = "forbidden display name"
        if detail is None and att.file_version < 1:
            detail = "invalid file_version"
        if detail is None and att.mode == "reference":
            if att.object_path is not None:
                detail = "reference must not carry an object"
            elif not (_SHA_RE.fullmatch(att.sha256) or (att.sha256 == "" and att.bytes == 0)):
                detail = "malformed sha256"
        elif detail is None and att.mode in ("original", "sanitized"):
            m = OBJECT_PATH_RE.fullmatch(att.object_path or "")
            if m is None or m.group(2) != att.sha256:
                detail = "object_path does not match sha256"
            elif expected.setdefault(att.object_path or "", (att.bytes, att.sha256)) != (att.bytes, att.sha256):
                detail = "conflicting size for one object"
        elif detail is None:
            detail = "unknown mode"
        if detail:
            errors.append(f"attachment_invalid: {detail}")
        else:
            logical.append(att.logical_path)
    if len(set(logical)) != len(logical) or check_case_collisions(logical):
        errors.append("attachment_invalid: logical paths collide")

    patch = manifest.code_ref.patch_object if manifest.code_ref is not None else None
    if patch is not None:
        m = OBJECT_PATH_RE.fullmatch(patch) if isinstance(patch, str) else None
        entry = tree_entries(ctx.bare, commit, [patch]).get(patch) if m else None
        blob = cat_objects(ctx.bare, [entry[2]]).get(entry[2]) if entry else None
        if m is None:
            errors.append("patch_object_invalid: not a content-addressed object path")
        elif entry is None or entry[:2] != ("100644", "blob") or blob is None:
            errors.append("patch_object_missing: declared object is not in the commit")
        elif hashlib.sha256(blob[1]).hexdigest() != m.group(2):
            errors.append("patch_object_hash_mismatch: object does not match its path")

    for stream in manifest.streams:
        if stream.messages_path is not None and resolve_entry_path(prefix, stream.messages_path) not in entry_paths:
            errors.append("entry_missing: stream messages_path is not covered by entries")

    for path, (mode, typ, _) in tree.items():
        if mode != "100644" or typ != "blob":
            errors.append(f"bad_mode: {mode} is not allowed")
        elif path != manifest_path and path not in entry_paths:
            errors.append("entry_undeclared: revision contains a file the manifest does not list")

    tree.update(tree_entries(ctx.bare, commit, [p for p in expected if not p.startswith(prefix)]))
    present = {p: tree[p] for p in expected if p in tree}
    blobs = cat_objects(ctx.bare, [e[2] for e in present.values()])
    for path, (size, sha) in expected.items():
        kind = "entry" if path in entry_paths else "attachment"
        if path not in present:
            errors.append(f"{kind}_missing: declared file is not in the commit")
            continue
        mode, typ, oid = present[path]
        if mode != "100644" or typ != "blob":
            errors.append(f"bad_mode: {mode} is not allowed")
            continue
        if oid not in blobs:
            errors.append(f"{kind}_missing: object is not available")
            continue
        data = blobs[oid][1]
        if len(data) != size:
            errors.append(f"{kind}_size_mismatch: byte length differs from the manifest")
        if hashlib.sha256(data).hexdigest() != sha:
            errors.append(f"{kind}_hash_mismatch: sha256 differs from the manifest")
        if path in entry_paths and path.endswith((".jsonl", ".json")) and not path.startswith("objects/"):
            try:
                for line in data.split(b"\n") if path.endswith(".jsonl") else [data]:
                    if line.strip():
                        strict_json_loads(line)
            except (ValueError, UnicodeDecodeError):
                errors.append("entry_invalid: not strict JSON (duplicate keys or malformed)")
    return errors


def _verify_revision(
    ctx: _Context,
    commit: str,
    manifest_path: str,
    *,
    expected_parent: str | None,
    tree: dict[str, tuple[str, str, str]],
) -> tuple[RevisionManifest | None, list[str]]:
    m = MANIFEST_PATH_RE.fullmatch(manifest_path)
    if m is None or _canonical_path(manifest_path):
        return None, ["bad_path: not a manifest path"]
    entry = tree.get(manifest_path)
    if entry is None:
        return None, ["manifest_missing: manifest is not in the commit"]
    if entry[0] != "100644" or entry[1] != "blob":
        return None, [f"bad_mode: {entry[0]} is not allowed"]
    blob = cat_objects(ctx.bare, [entry[2]]).get(entry[2])
    if blob is None:
        return None, ["manifest_missing: manifest object is not available"]
    raw, manifest, errors = _parse_manifest(blob[1])
    if raw is None or manifest is None:
        return None, errors
    if (manifest.project, manifest.share_id, manifest.revision_id) != m.groups():
        errors.append("identity_mismatch: manifest ids do not match its path")
    if (manifest.author, manifest.device_id) != (ctx.uid, ctx.did):
        errors.append("identity_mismatch: manifest author/device does not match the branch")
    if manifest.signer_key_id != ctx.device.key_id:
        errors.append("identity_mismatch: signer_key_id is not this device's registered key")
    if not verify_manifest_dict(raw, ctx.device.public_key):
        errors.append("manifest_signature_invalid: manifest was not signed by the registered device key")
    if errors:
        return None, errors
    if manifest.parent_revision_id != expected_parent:
        errors.append("lineage_mismatch: parent_revision_id does not match the branch history")
    if manifest.forked_from is not None:
        errors.extend(_verify_origin(ctx, manifest.forked_from))
        if (manifest.forked_from.author, manifest.forked_from.device_id, manifest.forked_from.share_id) == (
            ctx.uid,
            ctx.did,
            manifest.share_id,
        ):
            errors.append("lineage_mismatch: a share cannot be forked from itself")
    prefix = manifest_path[: -len("manifest.json")]
    errors.extend(_verify_content(ctx, commit, prefix, manifest))
    return (None, errors) if errors else (manifest, [])


def verify_revision_at_commit(
    bare_repo_path: Path,
    *,
    commit_oid: str,
    uid: str,
    did: str,
    manifest_rel_path: str,
    registry: TeamRegistry,
    known_verified_commits: set[str] | None = None,
) -> tuple[bool, RevisionManifest | None, list[str]]:
    """Verify one revision as seen at ``commit_oid`` (its own commit or any later one on the branch)."""
    try:
        bare = _require_repo(bare_repo_path)
        safe_id(uid, "uid")
        safe_id(did, "did")
        device, errors = _identity(registry, uid, did)
        if device is None:
            return False, None, errors
        ctx = _Context(bare, uid, did, registry, device, set(known_verified_commits or ()))
        commit = resolve_ref(bare, commit_oid)
        if commit is None:
            return False, None, ["commit_missing: commit not found"]
        tree = tree_entries(bare, commit, [manifest_rel_path]) if not _canonical_path(manifest_rel_path) else {}
        if manifest_rel_path not in tree:
            return False, None, ["manifest_missing: manifest is not in the commit"]
        origin = _introducing_commit(bare, commit, manifest_rel_path)
        if origin is None:
            return False, None, ["lineage_mismatch: cannot find the commit that published this revision"]
        for oid in dict.fromkeys((commit, origin)):
            raw = read_raw_commit(bare, oid)
            if len(commit_parents(raw)) > 1:
                return False, None, ["merge_commit: merge commits are not allowed"]
            if not _signed_by(ctx, oid, raw, device):
                return False, None, ["commit_signature_invalid: commit was not signed by the registered device key"]
        if (
            origin != commit
            and tree_entries(bare, origin, [manifest_rel_path]).get(manifest_rel_path) != tree[manifest_rel_path]
        ):
            return False, None, ["history_rewritten: published manifest was modified later"]
        share_id = manifest_rel_path.split("/")[3] if MANIFEST_PATH_RE.fullmatch(manifest_rel_path) else ""
        parents = commit_parents(read_raw_commit(bare, origin))
        previous = _latest_share_revision(bare, parents[0], safe_id(share_id, "share_id")) if parents else None
        manifest, errors = _verify_revision(ctx, commit, manifest_rel_path, expected_parent=previous, tree=tree)
        return manifest is not None, manifest, errors
    except GitSyncError as exc:
        return False, None, [str(exc)]


# ---------------------------------------------------------------------------
# Branch
# ---------------------------------------------------------------------------


def _verify_commit_changes(
    ctx: _Context, oid: str, parent: str | None, latest: dict[str, str], published: set[tuple[str, str]]
) -> tuple[list[tuple[str, RevisionManifest]], list[str]]:
    """Validate everything one commit adds. Commits may only add files."""
    args = ["diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", "--raw", "--abbrev=64"]
    args += [parent, oid] if parent else ["--root", oid]
    fields = run_git(ctx.bare, args).stdout.split(b"\0")
    added: dict[str, tuple[str, str, str]] = {}
    for meta, raw_path in zip(fields[0::2], fields[1::2], strict=False):
        _, new_mode, _, new_oid, status = meta.decode("ascii").lstrip(":").split(" ")
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            return [], ["bad_path: path is not UTF-8"]
        if status != "A":
            return [], ["history_rewritten: published files may not be modified or deleted"]
        if new_mode != "100644":
            return [], [f"bad_mode: {new_mode} is not allowed"]
        if detail := _canonical_path(path):
            return [], [f"bad_path: {detail}"]
        added[path] = (new_mode, "blob", new_oid)
    if not added:
        return [], ["empty_commit: commit adds nothing"]

    manifests = [p for p in added if MANIFEST_PATH_RE.fullmatch(p)]
    withdrawals = [p for p in added if WITHDRAWAL_PATH_RE.fullmatch(p)]
    indexes = [p for p in added if INDEX_PATH_RE.fullmatch(p)]
    objects = [p for p in added if OBJECT_PATH_RE.fullmatch(p)]
    if len(manifests) > 1:
        return [], ["multiple_revisions: one commit may publish one revision"]
    prefix = manifests[0][: -len("manifest.json")] if manifests else None
    for path in added:
        if path in withdrawals or path in indexes or path in objects:
            continue
        if prefix is None or not path.startswith(prefix) or not _REVISION_FILE_RE.fullmatch(path[len(prefix) :]):
            return [], ["control_file: commit adds a file outside the team-git layout"]
    if prefix is None and (indexes or objects):
        return [], ["control_file: index or object added without a revision"]

    revisions: list[tuple[str, RevisionManifest]] = []
    if prefix is not None:
        _, _, _, share_id, revision_id, _ = prefix.split("/")
        if (share_id, revision_id) in published:
            return [], ["revision_conflict: revision id was already published"]
        manifest, errors = _verify_revision(
            ctx, oid, manifests[0], expected_parent=latest.get(share_id), tree={manifests[0]: added[manifests[0]]}
        )
        if manifest is None:
            return [], errors
        if len(indexes) != 1 or INDEX_PATH_RE.fullmatch(indexes[0]).groups() != (share_id, revision_id):  # type: ignore[union-attr]
            return [], ["index_invalid: revision must add exactly its own index entry"]
        allowed = {a.object_path for a in manifest.attachments} | {e.path for e in manifest.entries}
        if manifest.code_ref is not None:
            allowed.add(manifest.code_ref.patch_object)
        if any(p not in allowed for p in objects):
            return [], ["object_undeclared: commit adds an object the manifest does not reference"]
        revisions.append((manifests[0], manifest))

    blobs = cat_objects(ctx.bare, [added[p][2] for p in (*indexes, *withdrawals)])
    for path in (*indexes, *withdrawals):
        kind = "index" if path in indexes else "withdrawal"
        try:
            raw = strict_json_loads(blobs[added[path][2]][1])
        except (KeyError, ValueError, UnicodeDecodeError):
            return [], [f"{kind}_invalid: not strict JSON (duplicate keys or malformed)"]
        if not isinstance(raw, dict):
            return [], [f"{kind}_invalid: not an object"]
        rx = INDEX_PATH_RE if kind == "index" else WITHDRAWAL_PATH_RE
        sid, rid = rx.fullmatch(path).groups()  # type: ignore[union-attr]
        rid = "*" if kind == "withdrawal" and rid == WHOLE_SHARE else rid
        claims = {"share_id": sid, "revision_id": rid, "author": ctx.uid, "device_id": ctx.did}
        if any(k in raw and raw[k] != v for k, v in claims.items()):
            return [], [f"{kind}_invalid: content does not match its path or branch"]
        if kind == "withdrawal" and (sid not in latest if rid == "*" else (sid, rid) not in published):
            return [], ["withdrawal_invalid: withdraws a revision this branch never published"]
    return revisions, []


def verify_member_branch(
    bare_repo_path: Path,
    *,
    uid: str,
    did: str,
    candidate_ref: str,
    trusted_tip_oid: str | None,
    registry: TeamRegistry,
) -> dict[str, Any]:
    """Verify every commit between ``trusted_tip_oid`` (exclusive) and ``candidate_ref``.

    Returns ``{ok, verified_tip, revisions, withdrawals, errors}``. ``revisions`` holds the newly verified revisions in
    the shape of ``list_branch_revisions``; ``withdrawals`` holds all markers visible at ``verified_tip`` so callers can
    re-apply them idempotently. On failure ``verified_tip`` stays at the last good commit.
    """
    result: dict[str, Any] = {
        "ok": False,
        "verified_tip": trusted_tip_oid,
        "revisions": [],
        "withdrawals": [],
        "errors": [],
    }

    def fail(*errors: str) -> dict[str, Any]:
        result["errors"].extend(errors)
        return result

    try:
        bare = _require_repo(bare_repo_path)
        branch = member_branch_ref(uid, did)[len("refs/heads/") :]
        if candidate_ref.startswith("refs/") and candidate_ref not in (
            f"refs/heads/{branch}",
            f"{REMOTE_PREFIX}{branch}",
        ):
            return fail("branch_mismatch: ref does not belong to this member device")
        device, errors = _identity(registry, uid, did)
        if device is None:
            return fail(*errors)
        tip = resolve_ref(bare, candidate_ref)
        if tip is None:
            return fail("ref_missing: branch was not fetched")
        trusted = None
        if trusted_tip_oid:
            trusted = resolve_ref(bare, trusted_tip_oid)
            if trusted is None:
                return fail("rollback: previously trusted commit is no longer available")
            if not is_ancestor(bare, trusted, tip):
                return fail("rollback: branch no longer contains the previously trusted commit")

        ctx = _Context(bare, uid, did, registry, device)
        latest: dict[str, str] = {}
        published: set[tuple[str, str]] = set()
        verified_revisions: dict[str, str] = {}
        if trusted:
            for rev in list_branch_revisions(bare, trusted):
                latest[rev["share_id"]] = rev["revision_id"]
                published.add((rev["share_id"], rev["revision_id"]))
                ctx.known_verified.add(rev["commit_oid"])
        walk = run_git(
            bare, ["rev-list", "--reverse", "--topo-order", "--parents", tip, *([f"^{trusted}"] if trusted else [])]
        )
        previous = trusted
        lines = walk.stdout.decode("ascii").splitlines()
        has_merge = any(line.count(" ") > 1 for line in lines)
        for line in lines:
            oid, *parents = line.split(" ")
            if len(parents) > 1 or (has_merge and (parents[0] if parents else None) != previous):
                errors = ["merge_commit: merge commits are not allowed"]
            elif (parents[0] if parents else None) != previous:
                errors = ["lineage_mismatch: branch history is not a single chain"]
            elif not _signed_by(ctx, oid, read_raw_commit(bare, oid), device):
                errors = ["commit_signature_invalid: commit was not signed by the registered device key"]
            else:
                found, errors = _verify_commit_changes(ctx, oid, previous, latest, published)
                if not errors:
                    for path, manifest in found:
                        latest[manifest.share_id] = manifest.revision_id
                        published.add((manifest.share_id, manifest.revision_id))
                        verified_revisions[path] = oid
                    ctx.known_verified.add(oid)
                    previous = oid
                    continue
            result["errors"].extend(f"{e} [commit {oid[:12]}]" for e in errors)
            break
        if previous is not None and check_case_collisions(tree_entries(bare, previous)):
            result["errors"].append("bad_path: branch tree contains case-colliding paths")
            previous, verified_revisions = trusted, {}
        result["verified_tip"] = previous
        if previous is not None:
            if verified_revisions:
                result["revisions"] = [
                    r for r in list_branch_revisions(bare, previous) if r["manifest_path"] in verified_revisions
                ]
            result["withdrawals"] = list_withdrawals(bare, previous)
        result["ok"] = not result["errors"]
    except GitSyncError as exc:
        result["ok"] = False
        result["errors"].append(str(exc))
    except (json.JSONDecodeError, ValueError, KeyError) as exc:
        result["ok"] = False
        result["errors"].append(f"internal: {type(exc).__name__}")
    return result


# ---------------------------------------------------------------------------
# Trust anchor: main:TEAM.toml
# ---------------------------------------------------------------------------


def active_admins(registry: TeamRegistry) -> list[TeamMemberDevice]:
    """Devices allowed to change ``TEAM.toml``.

    A registry that names no admin at all (teams created before roles were enforced) is administered by every active
    device. One whose admins are all revoked is administered by nobody.
    """
    if any(m.role == "admin" for m in registry.members):
        return [m for m in registry.members if m.role == "admin" and not m.revoked]
    return [m for m in registry.members if not m.revoked]


def explicit_active_admins(registry: TeamRegistry) -> list[TeamMemberDevice]:
    """Devices that are named ``admin`` and not revoked, and nobody else.

    Approving a join request needs this stricter list: unlike :func:`active_admins`, which has to keep old histories
    verifiable, a team that never named an admin has no explicit admin at all.
    """
    return [m for m in registry.members if m.role == "admin" and not m.revoked]


def _linear_commits(bare: Path, base: str | None, tip: str) -> tuple[list[str], str | None]:
    """Commits after ``base`` up to ``tip``, oldest first, or an error when they are not one chain grown on ``base``."""
    walk = run_git(bare, ["rev-list", "--reverse", "--topo-order", "--parents", tip, *([f"^{base}"] if base else [])])
    previous, out = base, []
    for line in walk.stdout.decode("ascii").splitlines():
        oid, *parents = line.split(" ")
        if len(parents) > 1:
            return [], f"merge_commit: merge commits are not allowed [commit {oid[:12]}]"
        if (parents[0] if parents else None) != previous:
            return [], f"lineage_mismatch: history is not a single chain [commit {oid[:12]}]"
        out.append(oid)
        previous = oid
    return out, None


def verify_own_chain(bare_repo_path: Path, *, base: str | None, tip: str, device: TeamMemberDevice) -> list[str]:
    """Errors unless every commit after ``base`` up to ``tip`` is a fast-forward signed by ``device``."""
    try:
        bare = _require_repo(bare_repo_path)
        if base is not None and not is_ancestor(bare, base, tip):
            return ["rollback: branch does not contain this device's last commit"]
        commits, error = _linear_commits(bare, base, tip)
        if error:
            return [error]
        bad = next((o for o in commits if not verify_commit_signature(bare, o, read_raw_commit(bare, o), device)), None)
        return [f"commit_signature_invalid: not signed by this device's key [commit {bad[:12]}]"] if bad else []
    except GitSyncError as exc:
        return [str(exc)]


def _key_material(public_key: str) -> str:
    """``ssh-ed25519 <base64>`` without an OpenSSH comment, so the same key always compares equal."""
    parts = str(public_key or "").split()
    if len(parts) >= 2 and parts[0].startswith("ssh-"):
        return parts[0] + " " + parts[1]
    return parts[0] if parts else ""


def _check_registry_step(old: TeamRegistry, new: TeamRegistry, oid: str) -> None:
    """What no ``TEAM.toml`` change may do, whoever signed it (the receiving side of ``upsert_member_device``).

    Every commit of ``members/<uid>/<did>`` is verified against the key registered for that device. A commit on
    ``main`` that swaps the key, drops the device (to add it again later with another key) or turns ``revoked`` off
    would re-attribute or revive that history, so it is refused here even when an admin - or an older client, or
    somebody holding an admin key - signed it. Neither may a new device differ from another one only by letter case
    or Unicode form: both would share one ref file on a case-insensitive filesystem.
    """
    where = f"[commit {oid[:12]}]"
    for before in old.members:
        after = new.find_device(before.uid, before.did)
        name = f"{before.uid}/{before.did}"
        if after is None:
            raise GitSyncError("team_toml_device_removed", f"registered device {name} was removed {where}")
        if not _key_material(before.public_key) or _key_material(before.public_key) != _key_material(after.public_key):
            raise GitSyncError("device_key_conflict", f"key of device {name} was replaced in place {where}")
        if before.revoked and not after.revoked:
            raise GitSyncError("device_revoked", f"revoked device {name} was enabled again {where}")
    known = {(m.uid, m.did) for m in old.members}
    for added in new.members:
        if (added.uid, added.did) in known:
            continue
        for other in new.members:
            if other is added:
                continue
            same_user = other.uid == added.uid
            if (not same_user and case_key(other.uid) == case_key(added.uid)) or (
                same_user and other.did != added.did and case_key(other.did) == case_key(added.did)
            ):
                raise GitSyncError(
                    "device_case_collision",
                    f"device {added.uid}/{added.did} differs from {other.uid}/{other.did} only by letter case {where}",
                )


def verify_main_chain(bare_repo_path: Path, *, candidate_oid: str, trusted_tip_oid: str | None) -> dict[str, Any]:
    """Decide whether the ``main`` tip ``candidate_oid`` may replace ``trusted_tip_oid``.

    Every new commit must extend the chain by exactly one parent and be signed by an active admin of the ``TEAM.toml``
    that was trusted *before* it; a candidate never vouches for itself. Without a trusted tip (trust on first use) the
    commit that introduced ``TEAM.toml`` has to be signed by one of its own admins, and everything after it is checked
    by the normal rule. Between two trusted registries a device key is never replaced, a device never removed, a
    revocation never undone and no case-colliding device added (:func:`_check_registry_step`). Returns ``{ok, verified_tip, registry, errors}``; ``registry`` is set only when ``ok``.
    """
    result: dict[str, Any] = {"ok": False, "verified_tip": trusted_tip_oid, "registry": None, "errors": []}

    def registry_at(oid: str) -> TeamRegistry | None:
        entry = tree_entries(bare, oid, [TEAM_TOML]).get(TEAM_TOML)
        if entry is None:
            return None
        if entry[:2] != ("100644", "blob"):
            raise GitSyncError("team_toml_invalid", "TEAM.toml is not a regular file")
        return _parse_team_toml(cat_objects(bare, [entry[2]])[entry[2]][1])

    try:
        bare = _require_repo(bare_repo_path)
        tip = resolve_ref(bare, candidate_oid)
        if tip is None:
            raise GitSyncError("ref_missing", "main was not fetched")
        registry: TeamRegistry | None = None
        base: str | None = None
        if trusted_tip_oid:
            base = resolve_ref(bare, trusted_tip_oid)
            if base is None or not is_ancestor(bare, base, tip):
                raise GitSyncError("main_rewritten", "main no longer contains the previously trusted commit")
            registry = registry_at(base)
            if registry is None:
                raise GitSyncError("team_toml_missing", "trusted main has no TEAM.toml")
        commits, error = _linear_commits(bare, base, tip)
        if error:
            raise GitSyncError(*error.split(": ", 1))
        for oid in commits:
            proposed = registry_at(oid)
            if registry is None and proposed is None:
                continue  # e.g. a README committed before the team was bootstrapped
            authority = registry if registry is not None else proposed
            raw = read_raw_commit(bare, oid)
            if not any(verify_commit_signature(bare, oid, raw, admin) for admin in active_admins(authority)):
                raise GitSyncError("main_signature_invalid", f"not signed by a trusted team admin [commit {oid[:12]}]")
            if proposed is None:
                raise GitSyncError("team_toml_missing", f"TEAM.toml was removed [commit {oid[:12]}]")
            if not active_admins(proposed):
                raise GitSyncError("team_toml_no_admin", f"no active admin would remain [commit {oid[:12]}]")
            if (
                registry is not None
                and any(m.role == "admin" for m in registry.members)
                and not any(m.role == "admin" for m in proposed.members)
            ):
                raise GitSyncError("team_toml_no_admin", f"no active admin would remain [commit {oid[:12]}]")
            if registry is not None:
                _check_registry_step(registry, proposed, oid)
            registry = proposed
        if registry is None:
            raise GitSyncError("team_toml_missing", "main has no TEAM.toml")
        result.update(ok=True, verified_tip=tip, registry=registry)
    except GitSyncError as exc:
        result["errors"].append(str(exc))
    except (ValueError, KeyError) as exc:
        result["errors"].append(f"internal: {type(exc).__name__}")
    return result


def _has_team_toml(bare: Path, oid: str) -> bool:
    return TEAM_TOML in tree_entries(bare, oid, [TEAM_TOML])


def main_genesis_oid(bare_repo_path: Path, tip_oid: str) -> str | None:
    """The first commit of the linear ``main`` chain ending at ``tip_oid`` that has ``TEAM.toml``.

    Commits before it (a README, say) are allowed. This only locates the commit: call it for a tip that passed
    :func:`verify_main_chain`. ``None`` when the chain is not linear, has no ``TEAM.toml`` or cannot be read.
    """
    try:
        bare = _require_repo(bare_repo_path)
        tip = resolve_ref(bare, tip_oid)
        if tip is None:
            return None
        commits, error = _linear_commits(bare, None, tip)
        if error or not _has_team_toml(bare, tip):
            return None
        # ``verify_main_chain`` never lets TEAM.toml disappear again, so presence is monotonic along the chain.
        low, high = 0, len(commits) - 1
        while low < high:
            mid = (low + high) // 2
            if _has_team_toml(bare, commits[mid]):
                high = mid
            else:
                low = mid + 1
        return commits[low]
    except (GitSyncError, ValueError, KeyError):
        return None


def first_main_signers(bare_repo_path: Path, tip_oid: str) -> list[TeamMemberDevice]:
    """Admins of the genesis ``TEAM.toml`` whose key actually signed the commit that introduced it.

    This is who a newcomer is asked to trust: ``join --trust-admin <fingerprint>`` must name one of them. Empty when
    there is no genesis commit, its ``TEAM.toml`` is unusable or none of its own admins signed it.
    """
    try:
        bare = _require_repo(bare_repo_path)
        genesis = main_genesis_oid(bare, tip_oid)
        if genesis is None:
            return []
        entry = tree_entries(bare, genesis, [TEAM_TOML]).get(TEAM_TOML)
        if entry is None or entry[:2] != ("100644", "blob"):
            return []
        registry = _parse_team_toml(cat_objects(bare, [entry[2]])[entry[2]][1])
        raw = read_raw_commit(bare, genesis)
        return [admin for admin in active_admins(registry) if verify_commit_signature(bare, genesis, raw, admin)]
    except (GitSyncError, ValueError, KeyError):
        return []


__all__ = [
    "active_admins",
    "explicit_active_admins",
    "first_main_signers",
    "main_genesis_oid",
    "verify_main_chain",
    "verify_member_branch",
    "verify_own_chain",
    "verify_revision_at_commit",
]
