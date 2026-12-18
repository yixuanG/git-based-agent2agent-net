"""Join requests on the wire: ``refs/heads/join/<uid>/<did>`` and the admin-only ``refs/team-join/*`` namespace.

A device that wants in pushes one self-signed orphan commit to its own join branch. That branch is written by somebody
the team has not accepted, so nothing in ordinary sync ever looks at it (see ``plumbing._ls_remote``). Only the
functions here do. They download into a throwaway repository and keep only well-formed requests, three small objects
each, under ``refs/team-join/*``: apart from ``refs/team-remote/*``, ``refs/team-candidate/*``, the catalog, search and
the feed.

Every remote change is compare-and-swap: a join branch is created only where none exists, replaced or deleted only
while it still is the commit that was looked at, and ``main`` is pushed only onto the ``main`` that was verified.
No function here moves local ``refs/heads/main``.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from team_git.git_sync.plumbing import (
    MAIN_REF,
    NETWORK_TIMEOUT_SECONDS,
    GitSyncError,
    _clean_stderr,
    _create_commit,
    _require_repo,
    _write_tree,
    is_ancestor,
    ls_remote_refs,
    push_denied,
    repo_lock,
    resolve_ref,
    run_git,
    safe_id,
)
from team_git.models import TeamMemberDevice
from team_git.security.join_signing import (
    JOIN_FILENAME,
    JoinValidationResult,
    build_and_sign_join_payload,
    read_join_objects,
    serialize_join_payload,
    verify_join_objects,
)
from team_git.security.paths import case_key
from team_git.security.signing import SigningError, git_verify_commit, isolated_git_env

JOIN_BRANCH_PREFIX = "refs/heads/join/"
REMOTE_JOIN_PREFIX = "refs/team-join/"  # admin side: fetched, never trusted
LOCAL_JOIN_PREFIX = "refs/team-join-local/"  # requester side: keeps this device's own request commit alive
MAX_PENDING_JOINS = 100

_OID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def join_branch_ref(uid: str, did: str) -> str:
    """The remote branch a device asks on."""
    return f"{JOIN_BRANCH_PREFIX}{safe_id(uid, 'uid')}/{safe_id(did, 'did')}"


def remote_join_ref(uid: str, did: str) -> str:
    """Where :func:`fetch_and_verify_join_requests` keeps the fetched, untrusted copy of that branch."""
    return f"{REMOTE_JOIN_PREFIX}{safe_id(uid, 'uid')}/{safe_id(did, 'did')}"


def local_join_ref(uid: str, did: str) -> str:
    """Where :func:`create_join_commit` keeps this device's own request."""
    return f"{LOCAL_JOIN_PREFIX}{safe_id(uid, 'uid')}/{safe_id(did, 'did')}"


def _result(ok: bool, status: str, ref: str, oid: str | None, **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": ok,
        "status": status,
        "ref": ref,
        "oid": oid,
        "error_code": None,
        "retryable": False,
        "message": "",
    }
    out.update(extra)
    return out


def _push_failure(proc: subprocess.CompletedProcess[bytes] | None) -> tuple[str, bool]:
    """``(error_code, retryable)`` for a push the remote did not take although the lease still held."""
    if push_denied(proc):
        return "push_rejected", False
    return "push_failed", True


def _cas_push(bare: Path, remote: str, ref: str, new_oid: str | None, expected: str | None) -> tuple[Any, str]:
    """Push ``new_oid`` (``None`` deletes) to ``ref`` only while the remote ref still is ``expected`` (``None``: absent).

    The remote compares in the moment it updates the ref. Returns ``(process or None, message)``.
    """
    if remote.startswith("-"):
        raise GitSyncError("invalid_remote", "invalid remote name")
    try:
        proc = run_git(
            bare,
            [
                "push",
                "--porcelain",
                "--no-verify",
                "--no-follow-tags",
                f"--force-with-lease={ref}:{expected or ''}",
                remote,
                f"{new_oid or ''}:{ref}",
            ],
            check=False,
            network=True,
            timeout=NETWORK_TIMEOUT_SECONDS,
        )
    except GitSyncError as exc:
        if exc.code == "git_missing":
            raise
        return None, str(exc)
    return proc, _clean_stderr(proc.stderr)


# ---------------------------------------------------------------------------
# Requesting side
# ---------------------------------------------------------------------------


def create_join_commit(
    bare_repo_path: Path,
    *,
    uid: str,
    did: str,
    key_id: str,
    public_key: str,
    private_key_path: Path,
    genesis_oid: str,
    created_at: datetime | str | None = None,
) -> tuple[str, dict[str, Any]]:
    """Create this device's join request: an orphan commit holding only ``join.json``, both signed by the device key.

    Returns ``(commit id, payload)``. The commit is kept under ``refs/team-join-local/<uid>/<did>``; nothing is sent.
    """
    bare = _require_repo(bare_repo_path)
    ref = local_join_ref(uid, did)
    try:
        payload = build_and_sign_join_payload(
            uid=uid,
            did=did,
            key_id=key_id,
            public_key=public_key,
            private_key_path=private_key_path,
            genesis_oid=genesis_oid,
            created_at=created_at,
        )
    except SigningError as exc:
        raise GitSyncError("join_invalid", str(exc)) from exc
    with repo_lock(bare, f"join/{uid}/{did}"):
        tree = _write_tree(bare, None, {JOIN_FILENAME: serialize_join_payload(payload)})
        oid = _create_commit(
            bare,
            tree,
            None,
            f"join: {uid}/{did}\n",
            name=uid,
            email="team-git@local",
            when=payload["created_at"],
            signing_key_path=private_key_path,
        )
        run_git(bare, ["update-ref", "-m", "team-git: join request", ref, oid])
    return oid, payload


def _verify_local(
    bare: Path, oid: str, uid: str, did: str, genesis_oid: str, now: datetime | float | int | None
) -> JoinValidationResult:
    """All eleven rules for a commit that is in the local object store."""
    try:
        raw_commit, raw_tree, join_json = read_join_objects(bare, oid)
    except GitSyncError as exc:
        return JoinValidationResult(False, "invalid", exc.code, detail=str(exc))
    result = verify_join_objects(
        commit_oid=oid,
        raw_commit=raw_commit,
        raw_tree=raw_tree,
        join_json=join_json,
        expected_uid=uid,
        expected_did=did,
        expected_genesis_oid=genesis_oid,
        now=now,
    )
    if result.payload is not None:
        device = TeamMemberDevice(uid, did, result.payload["key_id"], result.payload["public_key"])
        try:
            second_opinion = git_verify_commit(bare, oid, device)
        except SigningError:
            second_opinion = False
        if second_opinion is False:  # ``None``: this machine's Git cannot check SSH signatures; Python already did
            return JoinValidationResult(
                False, "invalid", "commit_signature_invalid", detail="git verify-commit rejects the commit signature"
            )
    return result


def _own_request(bare: Path, oid: str, uid: str, did: str) -> dict[str, Any] | None:
    """Payload of a locally stored request that is well-formed and signed for the team it names itself."""
    try:
        _, _, join_json = read_join_objects(bare, oid)
        genesis = json.loads(join_json)["repo_binding"]["oid"]
    except (GitSyncError, ValueError, KeyError, TypeError):
        return None
    result = _verify_local(bare, oid, uid, did, genesis, None)
    return result.payload if result.ok else None


def _quarantine_fetch(quarantine: Path, remote: str, pairs: list[tuple[str, str]]) -> None:
    """Download join branches: tip commit only, checked objects, no tags, no other ref touched."""
    run_git(
        quarantine,
        [
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-gc",
            "--no-recurse-submodules",
            "--refmap=",
            remote,
            *(f"+{src}:{dst}" for src, dst in pairs),
        ],
        check=False,
        network=True,
        timeout=NETWORK_TIMEOUT_SECONDS,
    )


def _download(bare: Path, remote: str, wanted: dict[str, str]) -> dict[str, JoinValidationResult | None]:
    """Bring the join commits ``{remote ref: advertised oid}`` into ``bare``; ``None`` per ref means it is there now.

    The download happens in a throwaway repository, never in ``bare``: a shallow fetch records its cut-off points in
    the repository it runs in, and a join branch may point anywhere, also at a commit of ``main``. Only a commit that
    has the shape of a join request (no parent, one small ``join.json``) is copied over, as exactly three objects whose
    ids are recomputed. Whatever else such a branch drags along is deleted with the throwaway repository.
    """
    out: dict[str, JoinValidationResult | None] = {}
    if remote.startswith("-"):
        raise GitSyncError("invalid_remote", "invalid remote name")
    object_format = run_git(bare, ["rev-parse", "--show-object-format"]).stdout.decode("ascii").strip() or "sha1"
    with tempfile.TemporaryDirectory(prefix="team-git-join-") as tmp:
        quarantine = Path(tmp) / "quarantine.git"
        proc = subprocess.run(
            ["git", "init", "--quiet", "--bare", f"--object-format={object_format}", str(quarantine)],
            capture_output=True,
            env=isolated_git_env(),
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise GitSyncError("git_failed", f"git init: {_clean_stderr(proc.stderr)}")
        # Same remote, credentials and transport settings as the team repository, without sharing anything else.
        run_git(quarantine, ["config", "include.path", (bare / "config").resolve().as_posix()])
        slots = {ref: f"refs/quarantine/{i:04d}" for i, ref in enumerate(sorted(wanted))}
        _quarantine_fetch(quarantine, remote, list(slots.items()))
        for ref, slot in slots.items():
            if len(slots) > 1 and resolve_ref(quarantine, slot) != wanted[ref]:
                _quarantine_fetch(quarantine, remote, [(ref, slot)])  # one bad branch must not hide the others
            got = resolve_ref(quarantine, slot)
            if got is None:
                out[ref] = JoinValidationResult(
                    False, "invalid", "fetch_failed", detail="request could not be transferred or is corrupt"
                )
            elif got != wanted[ref]:
                out[ref] = JoinValidationResult(
                    False, "invalid", "join_changed", detail="request changed on the remote while it was read"
                )
            else:
                try:
                    objects = read_join_objects(quarantine, got)
                    for kind, data in zip(("commit", "tree", "blob"), objects, strict=True):
                        run_git(bare, ["hash-object", "-t", kind, "-w", "--stdin"], input_bytes=data)
                    if resolve_ref(bare, got) is None:
                        raise GitSyncError("fetch_failed", "request could not be stored")
                    out[ref] = None
                except GitSyncError as exc:
                    out[ref] = JoinValidationResult(False, "invalid", exc.code, detail=str(exc))
    return out


def _remote_request(
    bare: Path, remote: str, uid: str, did: str, advertised: str, genesis_oid: str
) -> JoinValidationResult:
    """Verify the request that is on the remote branch right now, downloading it first when it is not here yet."""
    if resolve_ref(bare, advertised) is None:
        ref = join_branch_ref(uid, did)
        failed = _download(bare, remote, {ref: advertised})[ref]
        if failed is not None:
            return failed
    return _verify_local(bare, advertised, uid, did, genesis_oid, None)


def push_join_request(
    bare_repo_path: Path,
    *,
    uid: str,
    did: str,
    commit_oid: str,
    remote: str = "origin",
    replace: bool = False,
    expected_old_oid: str | None = None,
) -> dict[str, Any]:
    """Publish this device's join request without ever overwriting somebody else's.

    Default: create-only (``--force-with-lease=<ref>:``). When the branch already holds a request by the same key the
    result is ``ok`` with ``status == "already_pending"`` and nothing is sent; a request by another key is
    ``join_conflict``. ``replace=True`` needs ``expected_old_oid``, the request that was seen there: it is replaced only
    while the branch still is that commit and only by the same key (``join_changed`` / ``join_conflict`` otherwise).

    Returns ``{ok, status, state, ref, oid, remote_oid, error_code, retryable, message}`` with ``status`` one of
    ``pushed``, ``already_pending``, ``conflict``, ``stale``, ``unconfirmed``, ``error``. ``push_rejected`` means the
    remote refuses this device (no push permission): hand the request over as an offline bundle instead.
    """
    bare = _require_repo(bare_repo_path)
    ref = join_branch_ref(uid, did)

    def done(ok: bool, status: str, code: str | None = None, retryable: bool = False, message: str = "", **extra: Any):
        state = {"pushed": "pending", "already_pending": "already_pending"}.get(status) if ok else None
        base = {"state": state, "remote_oid": None, "error_code": code, "retryable": retryable, "message": message}
        return _result(ok, status, ref, extra.pop("oid", commit_oid), **{**base, **extra})

    if not isinstance(commit_oid, str) or not _OID_RE.fullmatch(commit_oid):
        return done(False, "error", "join_invalid", message="commit id is not a full object id")
    if replace and not (isinstance(expected_old_oid, str) and _OID_RE.fullmatch(expected_old_oid)):
        return done(False, "error", "lease_required", message="replacing a join request needs the commit it replaces")
    if not replace and expected_old_oid is not None:
        return done(False, "error", "lease_requires_replace", message="expected_old_oid is only used with replace")
    try:
        with repo_lock(bare, f"join/{uid}/{did}"):
            mine = _own_request(bare, commit_oid, uid, did)
            if mine is None:
                return done(False, "error", "join_invalid", message="commit is not a valid join request of this device")
            genesis, public_key = mine["repo_binding"]["oid"], mine["public_key"]

            def classify(current: str | None, sent: bool) -> dict[str, Any] | None:
                """Outcome when the remote branch is ``current`` and that already decides the matter."""
                if current == commit_oid:
                    return done(True, "pushed" if sent else "already_pending", remote_oid=current)
                if replace:
                    if current != expected_old_oid:
                        return done(
                            False,
                            "stale",
                            "join_changed",
                            message="the join request on the remote is not the one being replaced",
                            remote_oid=current,
                        )
                elif current is None:
                    return None
                theirs = _remote_request(bare, remote, uid, did, current, genesis)
                same_key = theirs.payload is not None and theirs.payload["public_key"] == public_key
                if not same_key:
                    return done(
                        False,
                        "conflict",
                        "join_conflict",
                        message="the join branch holds a request that this device's key did not make",
                        remote_oid=current,
                    )
                if replace:
                    return None
                return done(True, "already_pending", remote_oid=current, oid=current, remote_state=theirs.state)

            current = ls_remote_refs(bare, remote, [ref]).get(ref)
            if (decided := classify(current, False)) is not None:
                return decided
            proc, message = _cas_push(bare, remote, ref, commit_oid, expected_old_oid if replace else None)
            if proc is not None and proc.returncode == 0:
                return done(True, "pushed", remote_oid=commit_oid)
            try:
                now = ls_remote_refs(bare, remote, [ref]).get(ref)
            except GitSyncError as exc:
                return done(False, "unconfirmed", exc.code, True, message)
            if now != current:  # somebody else moved the branch between the look and the push
                decided = classify(now, True)
                if decided is not None:
                    return decided
                return done(
                    False, "stale", "join_changed", True, "the join branch changed concurrently", remote_oid=now
                )
            code, retryable = _push_failure(proc)
            return done(False, "error", code, retryable, message, remote_oid=now)
    except GitSyncError as exc:
        return done(False, "error", exc.code, exc.retryable, str(exc))


# ---------------------------------------------------------------------------
# Admin side
# ---------------------------------------------------------------------------


def _parse_join_ref(ref: str, prefix: str) -> tuple[str, str] | None:
    parts = ref[len(prefix) :].split("/") if ref.startswith(prefix) else []
    if len(parts) != 2:
        return None
    try:
        return safe_id(parts[0], "uid"), safe_id(parts[1], "did")
    except GitSyncError:
        return None


def _case_collisions(refs: dict[str, tuple[str, str]]) -> set[str]:
    """Refs whose uid, or did under one uid, differs from another's only by letter case or Unicode form."""
    uids: dict[str, set[str]] = {}
    dids: dict[tuple[str, str], set[str]] = {}
    for uid, did in refs.values():
        uids.setdefault(case_key(uid), set()).add(uid)
        dids.setdefault((case_key(uid), case_key(did)), set()).add(did)
    return {
        ref
        for ref, (uid, did) in refs.items()
        if len(uids[case_key(uid)]) > 1 or len(dids[(case_key(uid), case_key(did))]) > 1
    }


def _local_join_refs(bare: Path) -> dict[str, str]:
    out = {}
    data = run_git(bare, ["for-each-ref", "--format=%(objectname) %(refname)", REMOTE_JOIN_PREFIX]).stdout
    for line in data.decode("utf-8", errors="replace").splitlines():
        oid, _, ref = line.partition(" ")
        if _OID_RE.fullmatch(oid):
            out[ref] = oid
    return out


def _entry(ref: str, oid: str | None, ids: tuple[str, str] | None, result: JoinValidationResult) -> dict[str, Any]:
    payload = result.payload or {}
    return {
        "uid": ids[0] if ids else None,
        "did": ids[1] if ids else None,
        "ref": ref,
        "local_ref": remote_join_ref(*ids) if ids else None,
        "oid": oid,
        "ok": result.ok,
        "state": result.state,
        "code": result.code,
        "detail": result.detail,
        "key_id": payload.get("key_id"),
        "public_key": payload.get("public_key"),
        "fingerprint": result.fingerprint,
        "fingerprint_short": result.fingerprint_short,
        "created_at": payload.get("created_at"),
        "payload": result.payload,
    }


def fetch_and_verify_join_requests(
    bare_repo_path: Path,
    *,
    expected_genesis_oid: str,
    remote: str = "origin",
    fetch: bool = True,
    limit: int = MAX_PENDING_JOINS,
    now: datetime | float | int | None = None,
    only: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """List pending join requests, each verified on its own, after fetching them into ``refs/team-join/*``.

    Returns ``{ok, requests, total, truncated, error_code, retryable, message}``. Each request is ``{uid, did, ref,
    local_ref, oid, ok, state, code, detail, key_id, public_key, fingerprint, fingerprint_short, created_at,
    payload}`` with ``state`` ``valid``, ``expired`` or ``invalid``; ``oid`` is what the remote advertised, the value to
    pass on as ``expected_oid``. A broken request is listed as ``invalid`` and never keeps the others from showing.
    ``ok`` is only false when the remote could not be asked at all.

    At most ``limit`` requests (never more than ``MAX_PENDING_JOINS``) are downloaded, in ref order; ``truncated`` says
    that more exist. ``fetch=False`` re-verifies what an earlier call downloaded. ``only=(uid, did)`` looks at that one
    request. A request that changes on the remote between listing and download is reported as ``join_changed``.
    """
    bare = _require_repo(bare_repo_path)
    limit = max(0, min(int(limit), MAX_PENDING_JOINS))
    out: dict[str, Any] = {
        "ok": True,
        "requests": [],
        "total": 0,
        "truncated": False,
        "error_code": None,
        "retryable": False,
        "message": "",
    }
    try:
        with repo_lock(bare, "join-fetch", timeout=NETWORK_TIMEOUT_SECONDS):
            # The whole namespace is always listed (names and ids only, no object is downloaded): a request is only
            # unambiguous when no *other* branch differs from it by letter case or Unicode form. Looking at one branch,
            # or at the first ``limit`` branches, would hide exactly the branch that makes it a collision.
            local_refs = _local_join_refs(bare)
            if fetch:
                everything = ls_remote_refs(bare, remote, [JOIN_BRANCH_PREFIX + "*"])
            else:
                everything = {
                    JOIN_BRANCH_PREFIX + ref[len(REMOTE_JOIN_PREFIX) :]: oid for ref, oid in local_refs.items()
                }
            all_parsed = {ref: _parse_join_ref(ref, JOIN_BRANCH_PREFIX) for ref in everything}
            collisions = _case_collisions({ref: ids for ref, ids in all_parsed.items() if ids is not None})
            if fetch:
                # A colliding request is never kept locally: ``fetch=False`` must not bring it back as valid later.
                doomed = {case_key(remote_join_ref(*all_parsed[ref])) for ref in collisions}  # type: ignore[misc]
                for stale, oid in local_refs.items():
                    if case_key(stale) in doomed:
                        run_git(bare, ["update-ref", "-d", stale, oid], check=False)

            if only is not None:
                wanted_ref, local_scope = join_branch_ref(*only), {remote_join_ref(*only)}
                advertised = {ref: oid for ref, oid in everything.items() if ref == wanted_ref}
            else:
                local_scope = None
                advertised = everything
            refs = sorted(advertised)
            out["total"], out["truncated"] = len(refs), len(refs) > limit
            refs = refs[:limit]
            parsed = {ref: all_parsed[ref] for ref in refs}
            names = [ref for ref in refs if parsed[ref] is not None]

            if fetch:
                # Local copies of requests that are gone from the remote (approved, rejected, withdrawn) go too.
                keep = {remote_join_ref(*parsed[ref]) for ref in names if ref not in collisions}  # type: ignore[misc]
                for stale, oid in _local_join_refs(bare).items():
                    listed = local_scope is None and not out["truncated"]
                    if stale not in keep and (listed or (local_scope is not None and stale in local_scope)):
                        run_git(bare, ["update-ref", "-d", stale, oid], check=False)
                missing = {
                    ref: advertised[ref]
                    for ref in names
                    if ref not in collisions and resolve_ref(bare, remote_join_ref(*parsed[ref])) != advertised[ref]  # type: ignore[misc]
                }
                failures = _download(bare, remote, missing) if missing else {}
                for ref in missing:
                    local = remote_join_ref(*parsed[ref])  # type: ignore[misc]
                    if failures[ref] is None:
                        run_git(bare, ["update-ref", "-m", "team-git: join request", local, advertised[ref]])
                    else:  # never keep showing an older request under a branch that now holds something else
                        run_git(bare, ["update-ref", "-d", local], check=False)
            else:
                failures = {}

            for ref in refs:
                ids, oid = parsed[ref], advertised[ref]
                if ids is None:
                    result = JoinValidationResult(
                        False, "invalid", "invalid_ref_name", detail="branch is not join/<uid>/<did>"
                    )
                elif ref in collisions:
                    result = JoinValidationResult(
                        False, "invalid", "case_collision", detail="branch name differs from another only by case"
                    )
                else:
                    failed = failures.get(ref)
                    if failed is not None:
                        result = failed
                    elif resolve_ref(bare, remote_join_ref(*ids)) != oid:
                        result = JoinValidationResult(
                            False, "invalid", "fetch_failed", detail="request could not be transferred or is corrupt"
                        )
                    else:
                        try:
                            result = _verify_local(bare, oid, ids[0], ids[1], expected_genesis_oid, now)
                        except (GitSyncError, ValueError, KeyError) as exc:
                            result = JoinValidationResult(False, "invalid", "join_invalid", detail=type(exc).__name__)
                out["requests"].append(_entry(ref, oid, ids, result))
    except GitSyncError as exc:
        out.update(ok=False, error_code=exc.code, retryable=exc.retryable, message=str(exc))
    return out


def delete_remote_join_branch(
    bare_repo_path: Path, *, uid: str, did: str, expected_oid: str, remote: str = "origin"
) -> dict[str, Any]:
    """Delete the remote join branch only while it still is the request that was validated.

    ``--force-with-lease=<ref>:<expected_oid>`` lets the remote decide atomically, so a newer request pushed in the
    meantime survives (``status == "stale"``, ``error_code == "join_changed"``). Returns ``{ok, status, ref, oid,
    remote_oid, error_code, retryable, message}`` with ``status`` ``deleted``, ``already_absent``, ``stale``,
    ``unconfirmed`` or ``error``.
    """
    bare = _require_repo(bare_repo_path)
    ref = join_branch_ref(uid, did)
    local = remote_join_ref(uid, did)

    def done(ok: bool, status: str, code: str | None = None, retryable: bool = False, message: str = "", **extra: Any):
        return _result(
            ok,
            status,
            ref,
            expected_oid,
            error_code=code,
            retryable=retryable,
            message=message,
            **{"remote_oid": None, **extra},
        )

    if not isinstance(expected_oid, str) or not _OID_RE.fullmatch(expected_oid):
        return done(False, "error", "lease_required", message="deleting a join request needs the commit it holds")
    try:
        with repo_lock(bare, f"join/{uid}/{did}"):
            proc, message = _cas_push(bare, remote, ref, None, expected_oid)
            deleted = proc is not None and proc.returncode == 0
            if not deleted:
                try:
                    now = ls_remote_refs(bare, remote, [ref]).get(ref)
                except GitSyncError as exc:
                    return done(False, "unconfirmed", exc.code, True, message)
                if now is not None and now != expected_oid:
                    return done(
                        False, "stale", "join_changed", message="a newer join request is on the branch", remote_oid=now
                    )
                if now is not None:
                    code, retryable = _push_failure(proc)
                    return done(False, "error", code, retryable, message, remote_oid=now)
            if resolve_ref(bare, local) == expected_oid:
                run_git(bare, ["update-ref", "-d", local, expected_oid], check=False)
            return done(True, "deleted" if deleted else "already_absent")
    except GitSyncError as exc:
        return done(False, "error", exc.code, exc.retryable, str(exc))


def push_main_cas(
    bare_repo_path: Path, *, new_oid: str, expected_old_oid: str | None, remote: str = "origin"
) -> dict[str, Any]:
    """Push ``new_oid`` to the remote ``main`` only while that still is ``expected_old_oid`` (``None``: no ``main`` yet).

    Used for the atomic approval: ``new_oid`` lives on a candidate ref and local ``main``, its tracking ref and the
    trusted tip are untouched here whatever happens. The caller advances them after ``ok``. Returns ``{ok, status, ref,
    oid, remote_oid, error_code, retryable, message}`` with ``status`` ``pushed``, ``stale`` (``main_changed``),
    ``unconfirmed`` (no answer: the push may have arrived) or ``error``.
    """
    bare = _require_repo(bare_repo_path)

    def done(ok: bool, status: str, code: str | None = None, retryable: bool = False, message: str = "", **extra: Any):
        return _result(
            ok,
            status,
            MAIN_REF,
            new_oid,
            error_code=code,
            retryable=retryable,
            message=message,
            **{"remote_oid": None, **extra},
        )

    if not isinstance(new_oid, str) or not _OID_RE.fullmatch(new_oid):
        return done(False, "error", "invalid_ref", message="new main is not a full commit id")
    if expected_old_oid is not None and not (isinstance(expected_old_oid, str) and _OID_RE.fullmatch(expected_old_oid)):
        return done(False, "error", "lease_required", message="expected main is not a full commit id")
    try:
        with repo_lock(bare, "main"):
            if resolve_ref(bare, new_oid) is None:
                return done(False, "error", "commit_missing", message="new main commit not found")
            if expected_old_oid is not None and (
                resolve_ref(bare, expected_old_oid) is None or not is_ancestor(bare, expected_old_oid, new_oid)
            ):
                # A lease lifts git's fast-forward rule, so it is enforced here.
                return done(False, "error", "non_fast_forward", message="new main does not extend the expected main")
            proc, message = _cas_push(bare, remote, MAIN_REF, new_oid, expected_old_oid)
            if proc is not None and proc.returncode == 0:
                return done(True, "pushed", remote_oid=new_oid)
            try:
                now = ls_remote_refs(bare, remote, [MAIN_REF]).get(MAIN_REF)
            except GitSyncError as exc:
                return done(False, "unconfirmed", exc.code, True, message)
            if now == new_oid:  # authoritative even when the push lost its connection after succeeding
                return done(True, "pushed", remote_oid=now)
            if now != expected_old_oid:
                return done(
                    False,
                    "stale",
                    "main_changed",
                    True,
                    "main moved on the remote; fetch and verify it again",
                    remote_oid=now,
                )
            code, retryable = _push_failure(proc)
            return done(False, "error", code, retryable, message, remote_oid=now)
    except GitSyncError as exc:
        return done(False, "error", exc.code, exc.retryable, str(exc))


__all__ = [
    "JOIN_BRANCH_PREFIX",
    "LOCAL_JOIN_PREFIX",
    "MAX_PENDING_JOINS",
    "REMOTE_JOIN_PREFIX",
    "create_join_commit",
    "delete_remote_join_branch",
    "fetch_and_verify_join_requests",
    "join_branch_ref",
    "local_join_ref",
    "push_join_request",
    "push_main_cas",
    "remote_join_ref",
]
