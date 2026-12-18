"""Bare-repository Git plumbing: no worktree, no merge, no force.

Writers build a tree in a private ``GIT_INDEX_FILE``, sign the commit with the device key and advance exactly one ref
with compare-and-swap ``update-ref``. Remote state is only ever fetched into ``refs/team-remote/*``.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from team_git.models import (
    CONSENT_CHANGED,
    DEFAULT_MAX_BUNDLE_BYTES,
    RevisionManifest,
    TeamMemberDevice,
    TeamRegistry,
)
from team_git.security.paths import PathPolicyError, check_case_collisions, normalize_logical_path
from team_git.security.redact import redact_text
from team_git.security.signing import (
    add_commit_signature,
    isolated_git_env,
    load_private_key,
    load_public_key,
    openssh_key_file,
    openssh_public_key,
    split_commit_signature,
    sshsig_sign,
    sshsig_verify,
    verify_manifest_signature,
)

ZERO_OID = "0" * 40
MAIN_REF = "refs/heads/main"
REMOTE_PREFIX = "refs/team-remote/"
CONFLICT_PREFIX = "refs/team-conflict/"
MEMBER_BRANCH_PREFIX = "refs/heads/members/"
SYNC_REF_PATTERNS = (MAIN_REF, MEMBER_BRANCH_PREFIX + "*")  # all that ordinary sync ever asks the remote about
CANDIDATE_PREFIX = "refs/team-candidate/"  # downloaded but not verified: nothing may read content through these
TEAM_TOML = "TEAM.toml"
WHOLE_SHARE = "_all"
LOCK_TIMEOUT_SECONDS = 30.0
# ``CLI_TIMEOUT_MS`` in t3x-team-share/server.mjs must stay above the worst case of one publish:
# lock + ls-remote + fetch + scans + push + ls-remote. Raise it together with these values.
NETWORK_TIMEOUT_SECONDS = 180
LS_REMOTE_TIMEOUT_SECONDS = 45

_OID_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_ID_RE = re.compile(r"[^\W_][\w.-]{0,127}")
OBJECT_PATH_RE = re.compile(r"objects/sha256/([0-9a-f]{2})/(\1[0-9a-f]{62})(?:\.[a-z0-9]{1,16})?")
INDEX_PATH_RE = re.compile(r"index/\d{4}-(?:0[1-9]|1[0-2])/([^/]+)/([^/]+)\.json")
MANIFEST_PATH_RE = re.compile(r"projects/([^/]+)/shares/([^/]+)/([^/]+)/manifest\.json")
WITHDRAWAL_PATH_RE = re.compile(r"withdrawals/([^/]+)/([^/]+)\.json")


class GitSyncError(RuntimeError):
    """Structured Git failure. ``code`` is stable; ``retryable`` is only true for transient conditions."""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.retryable = retryable


class FetchResult(dict[str, str]):
    """``{remote-tracking ref: oid}`` plus per-ref ``errors`` (e.g. a rewritten branch that was not accepted)."""

    def __init__(self, *args: Any, errors: dict[str, str] | None = None) -> None:
        super().__init__(*args)
        self.errors: dict[str, str] = errors or {}


# ---------------------------------------------------------------------------
# Running git
# ---------------------------------------------------------------------------


def _clean_stderr(data: bytes) -> str:
    text = data.decode("utf-8", errors="replace").strip().replace("\n", " | ")
    return redact_text(text, env_secrets={})[0][:500]


def _has_custom_ssh(bare: Path, env: dict[str, str]) -> bool:
    try:
        return (
            subprocess.run(
                ["git", f"--git-dir={bare}", "config", "--get", "core.sshCommand"],
                capture_output=True,
                env=env,
                timeout=30,
                check=False,
            ).returncode
            == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


# What a remote (or the transport in front of it) says when this device may not write: a hook or branch protection
# (``[remote rejected]``, exit 1), but also HTTP 403 and SSH permission errors, which end git with exit 128 and only a
# line on stderr. None of them goes away by trying again.
PUSH_DENIED_RE = re.compile(
    rb"permission denied|permission to \S+ denied|access denied|not allowed|not permitted|forbidden|\b403\b|protected branch"
    rb"|authentication failed|could not read username|insufficient permission|read-only|unauthorized",
    re.IGNORECASE,
)


def push_denied(proc: subprocess.CompletedProcess[bytes] | None) -> bool:
    """The push failed because the remote refuses this device, not because it could not be reached."""
    if proc is None or proc.returncode == 0:
        return False
    return b"[remote rejected]" in (proc.stdout or b"") or bool(PUSH_DENIED_RE.search(proc.stderr or b""))


def run_git(
    bare: Path,
    args: list[str],
    *,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
    check: bool = True,
    timeout: float = 120,
    network: bool = False,
    before_start: Callable[[], None] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run git on ``bare``. Local plumbing ignores user configuration; network commands keep it for credentials.

    ``before_start`` is called when everything is prepared, directly before the process starts; raising prevents that.
    """
    if network:
        base = {k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")}
        base.update({"GIT_TERMINAL_PROMPT": "0", "LC_ALL": "C", "GIT_NO_REPLACE_OBJECTS": "1"})
        if "GIT_SSH_COMMAND" not in base and not _has_custom_ssh(bare, base):
            # Never block a background sync on a passphrase prompt or on a dead connection.
            base["GIT_SSH_COMMAND"] = (
                "ssh -o BatchMode=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
            )
    else:
        base = isolated_git_env()
    base.update(env or {})
    cmd = ["git", f"--git-dir={bare}", "-c", f"core.hooksPath={os.devnull}", "-c", "core.quotePath=false", *args]
    if before_start is not None:
        before_start()  # keep this the last step: preparing may start processes of its own (``_has_custom_ssh``)
    try:
        proc = subprocess.run(cmd, input=input_bytes, capture_output=True, env=base, timeout=timeout, check=False)
    except FileNotFoundError as exc:
        raise GitSyncError("git_missing", "git executable not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitSyncError("git_timeout", f"git {args[0]} timed out", retryable=True) from exc
    if check and proc.returncode != 0:
        raise GitSyncError("git_failed", f"git {args[0]}: {_clean_stderr(proc.stderr)}", retryable=network)
    return proc


def _out(bare: Path, args: list[str], **kw: Any) -> str:
    return run_git(bare, args, **kw).stdout.decode("utf-8", errors="strict").strip()


def safe_id(value: str, what: str = "id") -> str:
    """Validate an identifier used as a ref/path component."""
    ok = isinstance(value, str) and bool(_ID_RE.fullmatch(value)) and ".." not in value
    ok = ok and not value.casefold().endswith(".lock")
    if ok:
        try:
            ok = normalize_logical_path(value) == value
        except PathPolicyError:
            ok = False
    if not ok:
        raise GitSyncError("invalid_id", f"invalid {what}")
    return value


def member_branch_ref(uid: str, did: str) -> str:
    return f"refs/heads/members/{safe_id(uid, 'uid')}/{safe_id(did, 'did')}"


def remote_member_ref(uid: str, did: str) -> str:
    """Isolated remote-tracking ref that :func:`fetch_team_refs` fills."""
    return f"{REMOTE_PREFIX}members/{safe_id(uid, 'uid')}/{safe_id(did, 'did')}"


def resolve_ref(bare: Path, ref: str) -> str | None:
    """Resolve a full ref name or object id to a commit id; ``None`` when absent."""
    if not (ref.startswith("refs/") or _OID_RE.fullmatch(ref)):
        raise GitSyncError("invalid_ref", "only full ref names or object ids are accepted")
    proc = run_git(bare, ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}"], check=False)
    oid = proc.stdout.decode("ascii", errors="replace").strip()
    return oid if proc.returncode == 0 and _OID_RE.fullmatch(oid) else None


def is_ancestor(bare: Path, ancestor: str, descendant: str) -> bool:
    return run_git(bare, ["merge-base", "--is-ancestor", ancestor, descendant], check=False).returncode == 0


def _require_repo(bare: Path) -> Path:
    path = Path(bare)
    if not (path / "objects").is_dir() or not (path / "HEAD").is_file():
        raise GitSyncError("repo_missing", "team bare repository is not initialized")
    return path


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------


@contextlib.contextmanager
def repo_lock(bare: Path, name: str, timeout: float = LOCK_TIMEOUT_SECONDS) -> Iterator[None]:
    """Cross-process advisory lock, released by the OS when the holder dies."""
    lock_dir = Path(bare) / "team-git-locks"
    lock_dir.mkdir(exist_ok=True)
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:16]
    fd = os.open(lock_dir / f"{digest}.lock", os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + timeout
    try:
        while True:
            try:
                if os.name == "nt":
                    import msvcrt

                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise GitSyncError(
                        "lock_timeout", f"another process holds the {name} lock", retryable=True
                    ) from None
                time.sleep(0.05)
        yield
    finally:
        # Closing releases flock; Windows needs an explicit unlock only if we own it, which close also performs.
        os.close(fd)


# ---------------------------------------------------------------------------
# Object access
# ---------------------------------------------------------------------------


def tree_entries(bare: Path, commit_oid: str, paths: Iterable[str] | None = None) -> dict[str, tuple[str, str, str]]:
    """``{path: (mode, type, oid)}`` for a whole tree or for the given literal paths (files or directories)."""
    args = ["--literal-pathspecs", "ls-tree", "-r", "-z", "--full-tree", commit_oid]
    wanted = list(paths) if paths is not None else None
    if wanted is not None and not wanted:
        return {}
    out: dict[str, tuple[str, str, str]] = {}
    for i in range(0, len(wanted) if wanted is not None else 1, 200):
        chunk = wanted[i : i + 200] if wanted is not None else []
        data = run_git(bare, [*args, *(["--", *chunk] if chunk else [])]).stdout
        for rec in data.split(b"\0"):
            if not rec:
                continue
            meta, _, raw_path = rec.partition(b"\t")
            mode, typ, oid = meta.decode("ascii").split(" ")
            out[raw_path.decode("utf-8", errors="surrogateescape")] = (mode, typ, oid)
    return out


def cat_objects(bare: Path, oids: Iterable[str]) -> dict[str, tuple[str, bytes]]:
    """Batch-read objects as ``{oid: (type, data)}``; missing objects are absent."""
    wanted = list(dict.fromkeys(oids))
    if not wanted:
        return {}
    data = run_git(bare, ["cat-file", "--batch"], input_bytes=("\n".join(wanted) + "\n").encode()).stdout
    out: dict[str, tuple[str, bytes]] = {}
    pos = 0
    for oid in wanted:
        nl = data.index(b"\n", pos)
        header = data[pos:nl].decode("ascii", errors="replace").split(" ")
        pos = nl + 1
        if len(header) != 3:
            continue
        size = int(header[2])
        out[oid] = (header[1], data[pos : pos + size])
        pos += size + 1
    return out


def read_raw_commit(bare: Path, oid: str) -> bytes:
    got = cat_objects(bare, [oid]).get(oid)
    if got is None or got[0] != "commit":
        raise GitSyncError("commit_missing", "commit object not found")
    return got[1]


def commit_parents(raw_commit: bytes) -> list[str]:
    head = raw_commit.partition(b"\n\n")[0]
    return [ln[7:].decode("ascii") for ln in head.split(b"\n") if ln.startswith(b"parent ")]


def read_blob_from_commit(bare_repo_path: Path, commit_oid: str, rel_path: str) -> bytes:
    """Read one regular file at ``commit_oid``; raises ``GitSyncError('blob_missing')`` for anything else."""
    bare = _require_repo(bare_repo_path)
    commit = resolve_ref(bare, commit_oid)
    if commit is None:
        raise GitSyncError("commit_missing", "commit not found")
    try:
        path = normalize_logical_path(rel_path)
    except PathPolicyError as exc:
        raise GitSyncError("invalid_path", f"unsafe path ({exc.code})") from exc
    entry = tree_entries(bare, commit, [path]).get(path)
    if entry is None or entry[0] != "100644" or entry[1] != "blob":
        raise GitSyncError("blob_missing", "no regular file at that path")
    got = cat_objects(bare, [entry[2]]).get(entry[2])
    if got is None:
        raise GitSyncError("blob_missing", "object is not available locally")
    return got[1]


def strict_json_loads(data: bytes) -> Any:
    """Parse JSON refusing duplicate keys, NaN/Infinity, BOM and invalid UTF-8."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in items:
            if k in out:
                raise ValueError("duplicate JSON key")
            out[k] = v
        return out

    def constant(_: str) -> Any:
        raise ValueError("non-finite JSON number")

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    except RecursionError as exc:
        raise ValueError("JSON nesting too deep") from exc


# ---------------------------------------------------------------------------
# Committing
# ---------------------------------------------------------------------------


def _ident_date(value: str | None) -> str:
    try:
        dt = datetime.fromisoformat((value or "").replace("Z", "+00:00"))
        dt = dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        if dt.timestamp() > 0:
            return f"@{int(dt.timestamp())} +0000"
    except (ValueError, OverflowError):
        pass
    return f"@{int(time.time())} +0000"


def _clean_ident(value: str) -> str:
    return re.sub(r"[<>\x00-\x1f\x7f]", "", value).strip() or "team-git"


def _create_commit(
    bare: Path,
    tree: str,
    parent: str | None,
    message: str,
    *,
    name: str,
    email: str,
    when: str | None,
    signing_key_path: Path | None,
) -> str:
    ident = {
        "GIT_AUTHOR_NAME": _clean_ident(name),
        "GIT_AUTHOR_EMAIL": _clean_ident(email),
        "GIT_AUTHOR_DATE": _ident_date(when),
        "GIT_COMMITTER_NAME": _clean_ident(name),
        "GIT_COMMITTER_EMAIL": _clean_ident(email),
        "GIT_COMMITTER_DATE": _ident_date(when),
    }
    args = ["commit-tree", tree, *(["-p", parent] if parent else [])]
    body = message.encode("utf-8")
    if signing_key_path is None:
        return _out(bare, ["-c", "commit.gpgSign=false", *args], input_bytes=body, env=ident)

    key = load_private_key(signing_key_path)
    public = openssh_public_key(key.public_key())
    with openssh_key_file(signing_key_path) as key_file:
        proc = run_git(
            bare,
            ["-c", "gpg.format=ssh", "-c", f"user.signingkey={key_file.as_posix()}", "commit-tree", "-S", *args[1:]],
            input_bytes=body,
            env=ident,
            check=False,
        )
    oid = proc.stdout.decode("ascii", errors="replace").strip()
    if proc.returncode != 0 or not _OID_RE.fullmatch(oid):
        # Git or OpenSSH on this machine cannot sign with SSH keys: emit the identical signature format ourselves.
        unsigned = _out(bare, ["-c", "commit.gpgSign=false", *args], input_bytes=body, env=ident)
        raw = read_raw_commit(bare, unsigned)
        oid = _out(
            bare,
            ["hash-object", "-t", "commit", "-w", "--stdin"],
            input_bytes=add_commit_signature(raw, sshsig_sign(raw, key)),
        )
    payload, armored = split_commit_signature(read_raw_commit(bare, oid))
    if armored is None or not sshsig_verify(payload, armored, public):
        raise GitSyncError("signing_failed", "commit signature could not be verified after signing")
    return oid


def _write_tree(bare: Path, parent: str | None, files: dict[str, bytes]) -> str:
    """Add ``files`` on top of ``parent``'s tree using a throwaway index."""
    with tempfile.TemporaryDirectory(prefix="team-git-index-") as tmp:
        env = {"GIT_INDEX_FILE": str(Path(tmp) / "index")}
        if parent:
            run_git(bare, ["read-tree", parent], env=env)
        else:
            run_git(bare, ["read-tree", "--empty"], env=env)
        lines = []
        for path, data in sorted(files.items()):
            oid = _out(bare, ["hash-object", "-t", "blob", "-w", "--stdin"], input_bytes=data)
            lines.append(f"100644 {oid}\t{path}".encode())
        run_git(bare, ["update-index", "-z", "--add", "--index-info"], input_bytes=b"\0".join(lines) + b"\0", env=env)
        return _out(bare, ["write-tree"], env=env)


def _advance_ref(bare: Path, ref: str, new: str, old: str | None, reason: str) -> None:
    if old is not None and not is_ancestor(bare, old, new):
        raise GitSyncError("non_fast_forward", f"{ref} may only move forward")
    proc = run_git(bare, ["update-ref", "-m", reason, ref, new, old or ZERO_OID], check=False)
    if proc.returncode != 0:
        raise GitSyncError("ref_race", f"{ref} moved concurrently", retryable=True)


def _base_tip(bare: Path, local_ref: str, remote_ref: str, conflict_ref: str | None = None) -> str | None:
    """Current tip to build on; adopts a fetched remote tip that is ahead and refuses to write on divergence."""
    local, remote = resolve_ref(bare, local_ref), resolve_ref(bare, remote_ref)
    conflict = resolve_ref(bare, conflict_ref) if conflict_ref else None
    if conflict is not None:
        if local is not None and is_ancestor(bare, conflict, local):
            run_git(bare, ["update-ref", "-d", conflict_ref or "", conflict], check=False)
        else:
            raise GitSyncError("branch_diverged", "remote branch diverged from this device; writing is halted")
    if remote is None or remote == local:
        return local
    if local is None:
        _advance_ref(bare, local_ref, remote, None, "team-git: adopt remote tip")
        return remote
    if is_ancestor(bare, remote, local):
        return local
    if is_ancestor(bare, local, remote):
        _advance_ref(bare, local_ref, remote, local, "team-git: fast-forward to remote tip")
        return remote
    raise GitSyncError("branch_diverged", "remote branch diverged from this device; writing is halted")


# ---------------------------------------------------------------------------
# Repository + TEAM.toml
# ---------------------------------------------------------------------------


def init_bare_repo(bare_repo_path: Path, remote_url: str = "") -> Path:
    """Create (idempotently) the private bare repository and point ``origin`` at ``remote_url``."""
    bare = Path(bare_repo_path)
    if remote_url and (remote_url.startswith("-") or "\n" in remote_url or re.match(r"(?i)[a-z0-9+.-]*::", remote_url)):
        raise GitSyncError("invalid_remote", "unsupported remote URL")
    if not (bare / "HEAD").is_file():
        bare.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["git", "init", "--quiet", "--bare", "--initial-branch=main", str(bare)],
            capture_output=True,
            env=isolated_git_env(),
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise GitSyncError("git_failed", f"git init: {_clean_stderr(proc.stderr)}")
    for key, value in {
        "core.autocrlf": "false",
        "core.symlinks": "false",
        "core.ignorecase": "false",
        "core.precomposeunicode": "false",
        "core.protectHFS": "true",
        "core.protectNTFS": "true",
        "core.logAllRefUpdates": "true",
        "fetch.fsckObjects": "true",
        "receive.denyNonFastForwards": "true",
    }.items():
        run_git(bare, ["config", key, value])
    if remote_url:
        run_git(bare, ["config", "remote.origin.url", remote_url])
        run_git(bare, ["config", "remote.origin.tagOpt", "--no-tags"])
    # Never let a plain fetch refspec write outside refs/team-remote.
    run_git(bare, ["config", "--unset-all", "remote.origin.fetch"], check=False)
    return bare


def _dump_team_toml(registry: TeamRegistry) -> bytes:
    from team_git.config import dump_team_toml

    return dump_team_toml(registry).encode("utf-8")


def _parse_team_toml(data: bytes) -> TeamRegistry:
    from team_git.config import ConfigError, parse_team_toml

    try:
        return parse_team_toml(data)
    except ConfigError as exc:
        if str(exc).startswith("device_case_collision"):  # keep the stable code of this refusal
            raise GitSyncError("device_case_collision", str(exc).split(": ", 1)[-1]) from exc
        raise GitSyncError("team_toml_invalid", "TEAM.toml is malformed") from exc
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise GitSyncError("team_toml_invalid", "TEAM.toml is malformed") from exc


def init_or_update_team_toml(
    bare_repo_path: Path,
    registry: TeamRegistry,
    *,
    signing_key_path: Path | None = None,
    author_name: str = "team-git",
    author_email: str = "team-git@local",
) -> str:
    """Commit ``TEAM.toml`` to local ``main`` (fast-forward); unchanged content returns the existing tip."""
    bare = _require_repo(bare_repo_path)
    data = _dump_team_toml(registry)
    _parse_team_toml(data)  # refuse to publish a registry nobody could load
    with repo_lock(bare, "main"):
        parent = _base_tip(bare, MAIN_REF, f"{REMOTE_PREFIX}main")
        if parent is not None:
            entry = tree_entries(bare, parent, [TEAM_TOML]).get(TEAM_TOML)
            if entry is not None and cat_objects(bare, [entry[2]]).get(entry[2], ("", b""))[1] == data:
                return parent
        tree = _write_tree(bare, parent, {TEAM_TOML: data})
        oid = _create_commit(
            bare,
            tree,
            parent,
            "team: update TEAM.toml\n",
            name=author_name,
            email=author_email,
            when=None,
            signing_key_path=signing_key_path,
        )
        _advance_ref(bare, MAIN_REF, oid, parent, "team-git: TEAM.toml")
        return oid


def read_team_toml_from_repo(bare_repo_path: Path, ref: str = MAIN_REF) -> TeamRegistry:
    """Load the registry from ``ref``. The default prefers whichever of local/fetched ``main`` is further ahead."""
    bare = _require_repo(bare_repo_path)
    tip = resolve_ref(bare, ref)
    if ref == MAIN_REF:
        remote = resolve_ref(bare, f"{REMOTE_PREFIX}main")
        if remote is not None and (tip is None or is_ancestor(bare, tip, remote)):
            tip = remote
    if tip is None:
        raise GitSyncError("team_toml_missing", "main:TEAM.toml has not been initialized or fetched")
    return _parse_team_toml(read_blob_from_commit(bare, tip, TEAM_TOML))


# ---------------------------------------------------------------------------
# Revisions
# ---------------------------------------------------------------------------


def share_prefix(project: str, share_id: str, revision_id: str) -> str:
    return (
        f"projects/{safe_id(project, 'project')}/shares/{safe_id(share_id, 'share_id')}/"
        f"{safe_id(revision_id, 'revision_id')}/"
    )


def resolve_entry_path(prefix: str, entry_path: str) -> str:
    """Manifest ``entries[].path`` is bundle-relative; ``objects/...`` always means the repository-level store."""
    return entry_path if entry_path.startswith(("objects/", "projects/")) else prefix + entry_path


def _introducing_commit(bare: Path, tip: str, path: str) -> str | None:
    out = _out(
        bare,
        [
            "--literal-pathspecs",
            "log",
            "--first-parent",
            "--diff-filter=A",
            "--no-renames",
            "--format=%H",
            tip,
            "--",
            path,
        ],
    )
    return out.splitlines()[-1] if out else None


def _latest_share_revision(bare: Path, tip: str | None, share_id: str) -> str | None:
    """Most recently committed revision of ``share_id`` reachable from ``tip``."""
    if tip is None:
        return None
    out = run_git(
        bare,
        [
            "--glob-pathspecs",
            "log",
            "--first-parent",
            "--diff-filter=A",
            "--no-renames",
            "-z",
            "--format=",
            "--name-only",
            tip,
            "--",
            f"projects/*/shares/{share_id}/*/manifest.json",
        ],
    ).stdout
    for raw in out.split(b"\0"):
        m = MANIFEST_PATH_RE.fullmatch(raw.decode("utf-8", errors="replace").strip("\n"))
        if m and m.group(2) == share_id:
            return m.group(3)
    return None


def _pretty_json(data: Any) -> bytes:
    return (json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _check_repo_paths(paths: Iterable[str]) -> None:
    listed = list(paths)
    for p in listed:
        try:
            if normalize_logical_path(p) != p:
                raise GitSyncError("invalid_path", "path is not in canonical form")
        except PathPolicyError as exc:
            raise GitSyncError("invalid_path", f"unsafe repository path ({exc.code})") from exc
    if check_case_collisions(listed):
        raise GitSyncError("invalid_path", "paths collide on case-insensitive filesystems")


def _prepare_revision_files(
    *,
    uid: str,
    did: str,
    manifest: RevisionManifest,
    bundle_files: dict[str, bytes],
    object_files: dict[str, bytes],
    index_entry_path: str,
    index_entry_bytes: bytes,
    public_key: str,
    device: TeamMemberDevice | None,
) -> tuple[str, dict[str, bytes], dict[str, int | None]]:
    """Validate a frozen bundle with the same rules receivers apply.

    Returns ``(prefix, repo files, objects expected on the branch already -> size)``.
    """
    if device is not None and (
        manifest.signer_key_id != device.key_id or public_key != openssh_public_key(load_public_key(device.public_key))
    ):
        raise GitSyncError("identity_mismatch", "signing key or signer_key_id is not this device's registered key")
    if (manifest.author, manifest.device_id) != (uid, did):
        raise GitSyncError("identity_mismatch", "manifest author/device does not match the target branch")
    if not verify_manifest_signature(manifest, public_key):
        raise GitSyncError("manifest_unsigned", "manifest signature is missing or was not made by the device key")
    prefix = share_prefix(manifest.project, manifest.share_id, manifest.revision_id)
    canonical = manifest.to_canonical_dict()

    files: dict[str, bytes] = {}
    objects: dict[str, bytes] = {}
    for raw_path, data in {**bundle_files, **object_files}.items():
        path = raw_path.replace("\\", "/")
        if path.startswith(prefix):
            path = path[len(prefix) :]
        if path.startswith("objects/"):
            objects[path] = bytes(data)
        elif path.startswith("projects/"):
            raise GitSyncError("invalid_path", "bundle file belongs to another revision")
        else:
            files[prefix + path] = bytes(data)

    manifest_path = prefix + "manifest.json"
    if manifest_path in files:
        try:
            same = strict_json_loads(files[manifest_path]) == json.loads(json.dumps(canonical))
        except (ValueError, UnicodeDecodeError) as exc:
            raise GitSyncError("manifest_mismatch", "manifest.json is not valid JSON") from exc
        if not same:
            raise GitSyncError("manifest_mismatch", "manifest.json differs from the signed manifest")
    else:
        files[manifest_path] = _pretty_json(canonical)

    for path, data in objects.items():
        m = OBJECT_PATH_RE.fullmatch(path)
        if not m or hashlib.sha256(data).hexdigest() != m.group(2):
            raise GitSyncError("object_mismatch", "object path does not match its content hash")

    declared: set[str] = set()
    for entry in manifest.entries:
        path = resolve_entry_path(prefix, entry.path)
        blob = objects.get(path, files.get(path))
        if blob is None or path == manifest_path:
            raise GitSyncError("entry_missing", "manifest lists a file that is not part of the bundle")
        if len(blob) != entry.bytes or hashlib.sha256(blob).hexdigest() != entry.sha256:
            raise GitSyncError("entry_mismatch", "bundle file does not match its manifest entry")
        declared.add(path)
    undeclared = set(files) - declared - {manifest_path}
    if undeclared:
        raise GitSyncError("entry_undeclared", "bundle contains files that the manifest does not list")
    external: dict[str, int | None] = {}  # objects the caller left out because the branch already has them
    used_objects: set[str] = set()
    for att in manifest.attachments:
        if att.mode == "reference":
            if att.object_path is not None:
                raise GitSyncError("object_mismatch", "a reference must not carry an object")
            continue
        m = OBJECT_PATH_RE.fullmatch(att.object_path or "")
        if att.mode not in ("original", "sanitized") or m is None or m.group(2) != att.sha256:
            raise GitSyncError("object_mismatch", "attachment object_path does not match its sha256")
        used_objects.add(m.group(0))
        data = objects.get(m.group(0))
        if data is None:
            external[m.group(0)] = att.bytes
        elif len(data) != att.bytes:  # the hash itself was checked against the path above
            raise GitSyncError("object_mismatch", "attachment size does not match its object")
    patch = manifest.code_ref.patch_object if manifest.code_ref else None
    if patch is not None:
        if not isinstance(patch, str) or not OBJECT_PATH_RE.fullmatch(patch):
            raise GitSyncError("object_mismatch", "code_ref.patch_object is not a content-addressed object path")
        used_objects.add(patch)
        if patch not in objects:
            external.setdefault(patch, None)
    if set(objects) - used_objects - declared:
        raise GitSyncError("object_undeclared", "bundle contains objects that the manifest does not reference")

    m = INDEX_PATH_RE.fullmatch(index_entry_path)
    if not m or m.groups() != (manifest.share_id, manifest.revision_id):
        raise GitSyncError("invalid_path", "index entry path does not match the revision")
    try:
        strict_json_loads(index_entry_bytes)
    except (ValueError, UnicodeDecodeError) as exc:
        raise GitSyncError("index_invalid", "index entry is not valid JSON") from exc
    out = {**files, **objects, index_entry_path: bytes(index_entry_bytes)}
    _check_repo_paths(out)
    return prefix, out, external


def _registered_device(bare: Path, uid: str, did: str) -> tuple[TeamMemberDevice | None, int]:
    """This device's entry in ``TEAM.toml`` and the bundle limit. ``None`` only before the registry exists locally."""
    try:
        registry = read_team_toml_from_repo(bare)
    except GitSyncError as exc:
        if exc.code == "team_toml_missing":
            return None, DEFAULT_MAX_BUNDLE_BYTES
        raise
    device = registry.find_device(uid, did)
    if device is None:
        raise GitSyncError("device_unregistered", "this device is not registered in TEAM.toml")
    if device.revoked:
        raise GitSyncError("device_revoked", "this device key has been revoked")
    return device, registry.max_bundle_bytes


def _check_external_objects(bare: Path, parent: str | None, external: dict[str, int | None]) -> None:
    entries = tree_entries(bare, parent, list(external)) if parent and external else {}
    blobs = cat_objects(bare, [e[2] for e in entries.values()])
    for path, size in external.items():
        entry = entries.get(path)
        blob = blobs.get(entry[2]) if entry and entry[0] == "100644" else None
        if blob is None:
            raise GitSyncError("object_missing", "declared object is neither in the bundle nor on the branch")
        expected = OBJECT_PATH_RE.fullmatch(path).group(2)  # type: ignore[union-attr]
        if hashlib.sha256(blob[1]).hexdigest() != expected or (size is not None and len(blob[1]) != size):
            raise GitSyncError("object_mismatch", "object on the branch does not match the manifest")


def commit_revision_to_bare_repo(
    bare_repo_path: Path,
    *,
    uid: str,
    did: str,
    manifest: RevisionManifest,
    bundle_files: dict[str, bytes],
    object_files: dict[str, bytes],
    index_entry_path: str,
    index_entry_bytes: bytes,
    signing_key_path: Path,
    author_email: str = "team-git@local",
    advance: bool = True,
) -> str:
    """Append one signed revision commit to this device's branch and return its commit id.

    ``bundle_files`` keys are bundle-relative (``HANDOFF.md``) or full ``projects/...`` paths. Re-committing the same
    ``(share_id, revision_id)`` returns the original commit; different content under the same ids is refused.
    ``advance=False`` only creates the commit object: no ref reaches it until :func:`push_member_commit` has delivered
    it, so a process that dies in between leaves nothing a later push could carry along.
    """
    bare = _require_repo(bare_repo_path)
    ref = member_branch_ref(uid, did)
    public = openssh_public_key(load_private_key(signing_key_path).public_key())
    device, limit = _registered_device(bare, uid, did)
    prefix, files, external = _prepare_revision_files(
        uid=uid,
        did=did,
        manifest=manifest,
        bundle_files=bundle_files,
        object_files=object_files,
        index_entry_path=index_entry_path,
        index_entry_bytes=index_entry_bytes,
        public_key=public,
        device=device,
    )
    manifest_path = prefix + "manifest.json"
    # Everything that becomes part of the revision, signature included; the index entry is derived data.
    total = sum(len(d) for p, d in files.items() if p != index_entry_path)
    if total > limit:
        raise GitSyncError("bundle_too_large", f"revision has {total} bytes, the limit is {limit}")

    with repo_lock(bare, f"members/{uid}/{did}"):
        parent = _base_tip(bare, ref, remote_member_ref(uid, did), f"{CONFLICT_PREFIX}members/{uid}/{did}")
        if parent is not None:
            entry = tree_entries(bare, parent, [manifest_path]).get(manifest_path)
            if entry is not None:
                existing = strict_json_loads(cat_objects(bare, [entry[2]])[entry[2]][1])
                if existing != strict_json_loads(files[manifest_path]):
                    raise GitSyncError("revision_conflict", "this revision id is already published with other content")
                done = _introducing_commit(bare, parent, manifest_path)
                if done is None:
                    raise GitSyncError("revision_conflict", "published revision has no introducing commit")
                return done
            clashes = tree_entries(bare, parent, [p for p in files if not p.startswith("objects/")])
            if clashes:
                raise GitSyncError("revision_conflict", "revision would overwrite published files")
        latest = _latest_share_revision(bare, parent, manifest.share_id)
        if manifest.parent_revision_id != latest:
            raise GitSyncError(
                "lineage_mismatch", "parent_revision_id is not the latest published revision of the share"
            )
        _check_external_objects(bare, parent, external)
        if parent is not None:  # objects already reachable are shared, not rewritten
            present = tree_entries(bare, parent, [p for p in files if p.startswith("objects/")])
            files = {p: d for p, d in files.items() if p not in present}
        tree = _write_tree(bare, parent, files)
        oid = _create_commit(
            bare,
            tree,
            parent,
            f"share: {manifest.share_id} {manifest.revision_id}\n",
            name=uid,
            email=author_email,
            when=manifest.created_at,
            signing_key_path=signing_key_path,
        )
        if advance:
            _advance_ref(bare, ref, oid, parent, f"team-git: publish {manifest.revision_id}")
        return oid


def commit_withdrawal_to_bare_repo(
    bare_repo_path: Path,
    *,
    uid: str,
    did: str,
    share_id: str,
    revision_id: str,
    reason: str,
    signing_key_path: Path,
    author_email: str = "team-git@local",
) -> str:
    """Append a signed withdrawal marker. ``revision_id`` of ``""``/``"*"``/``"all"`` withdraws the whole share."""
    bare = _require_repo(bare_repo_path)
    ref = member_branch_ref(uid, did)
    safe_id(share_id, "share_id")
    whole = revision_id in ("", "*", "all", WHOLE_SHARE)
    path = f"withdrawals/{share_id}/{WHOLE_SHARE if whole else safe_id(revision_id, 'revision_id')}.json"
    _check_repo_paths([path])
    with repo_lock(bare, f"members/{uid}/{did}"):
        parent = _base_tip(bare, ref, remote_member_ref(uid, did), f"{CONFLICT_PREFIX}members/{uid}/{did}")
        published = [r for r in _manifest_paths(bare, parent) if r[1] == share_id] if parent else []
        if parent is None or not any(whole or rid == revision_id for _, _, rid in published):
            raise GitSyncError("revision_not_found", "this device has not published that share/revision")
        if path in tree_entries(bare, parent, [path]):
            return _introducing_commit(bare, parent, path) or parent
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        record = {
            "schema_version": 1,
            "share_id": share_id,
            "revision_id": "*" if whole else revision_id,
            "author": uid,
            "device_id": did,
            "withdrawn_at": now,
            "reason": redact_text(str(reason or "")[:500])[0],
        }
        data = _pretty_json(record)
        tree = _write_tree(bare, parent, {path: data})
        oid = _create_commit(
            bare,
            tree,
            parent,
            f"withdraw: {share_id} {record['revision_id']}\n",
            name=uid,
            email=author_email,
            when=now,
            signing_key_path=signing_key_path,
        )
        _advance_ref(bare, ref, oid, parent, "team-git: withdraw")
        return oid


# ---------------------------------------------------------------------------
# Listing
# ---------------------------------------------------------------------------


def _manifest_paths(bare: Path, tip: str) -> list[tuple[str, str, str]]:
    out = []
    for path in tree_entries(bare, tip, ["projects"]):
        m = MANIFEST_PATH_RE.fullmatch(path)
        if m:
            out.append((m.group(1), m.group(2), m.group(3)))
    return out


def list_branch_revisions(bare_repo_path: Path, ref: str) -> list[dict[str, Any]]:
    """Revisions on ``ref`` in publication order (oldest first). Absent ref -> ``[]``.

    Each item: ``commit_oid, manifest_path, project, share_id, revision_id, parent_revision_id, author, device_id,
    created_at, title, summary, kind, source, surfaces, completeness, withdrawn, manifest``.
    This is a listing, not a trust decision: only show branches that passed ``verify_member_branch``.
    """
    bare = _require_repo(bare_repo_path)
    tip = resolve_ref(bare, ref)
    if tip is None:
        return []
    data = run_git(
        bare,
        [
            "--glob-pathspecs",
            "log",
            "--first-parent",
            "--reverse",
            "--diff-filter=A",
            "--no-renames",
            "-z",
            "--format=%x01%H",
            "--name-only",
            tip,
            "--",
            "projects/*/shares/*/*/manifest.json",
        ],
    ).stdout
    found: list[tuple[str, str]] = []
    commit = ""
    for raw in data.split(b"\0"):
        for piece in raw.decode("utf-8", errors="replace").split("\n"):
            if piece.startswith("\x01"):
                commit = piece[1:]
            elif MANIFEST_PATH_RE.fullmatch(piece):
                found.append((commit, piece))
    entries = tree_entries(bare, tip, [p for _, p in found])
    blobs = cat_objects(bare, [e[2] for e in entries.values()])
    withdrawn = {(w["share_id"], w["revision_id"]) for w in list_withdrawals(bare, tip)}
    out: list[dict[str, Any]] = []
    for oid, path in found:
        if path not in entries:
            continue
        try:
            raw = strict_json_loads(blobs[entries[path][2]][1])
        except (KeyError, ValueError, UnicodeDecodeError):
            continue
        if not isinstance(raw, dict):
            continue
        slug, sid, rid = MANIFEST_PATH_RE.fullmatch(path).groups()  # type: ignore[union-attr]
        out.append(
            {
                "commit_oid": oid,
                "manifest_path": path,
                "project": slug,
                "share_id": sid,
                "revision_id": rid,
                **{
                    k: raw.get(k)
                    for k in (
                        "parent_revision_id",
                        "author",
                        "device_id",
                        "created_at",
                        "title",
                        "summary",
                        "kind",
                        "source",
                        "surfaces",
                        "completeness",
                        "forked_from",
                    )
                },
                "withdrawn": (sid, rid) in withdrawn or (sid, "*") in withdrawn,
                "manifest": raw,
            }
        )
    return out


def list_withdrawals(bare_repo_path: Path, ref: str) -> list[dict[str, Any]]:
    """Withdrawal markers at ``ref``; ``revision_id == "*"`` withdraws the whole share.

    IDs come from the path, so a marker whose JSON is damaged still withdraws (fail towards hiding content).
    """
    bare = _require_repo(bare_repo_path)
    tip = resolve_ref(bare, ref)
    if tip is None:
        return []
    entries = {p: e for p, e in tree_entries(bare, tip, ["withdrawals"]).items() if WITHDRAWAL_PATH_RE.fullmatch(p)}
    blobs = cat_objects(bare, [e[2] for e in entries.values()])
    out = []
    for path, entry in sorted(entries.items()):
        sid, rid = WITHDRAWAL_PATH_RE.fullmatch(path).groups()  # type: ignore[union-attr]
        try:
            raw = strict_json_loads(blobs[entry[2]][1])
        except (KeyError, ValueError, UnicodeDecodeError):
            raw = {}
        raw = raw if isinstance(raw, dict) else {}
        out.append(
            {
                "share_id": sid,
                "revision_id": "*" if rid == WHOLE_SHARE else rid,
                "path": path,
                "author": raw.get("author"),
                "device_id": raw.get("device_id"),
                "withdrawn_at": str(raw.get("withdrawn_at") or ""),
                "reason": str(raw.get("reason") or ""),
            }
        )
    return out


# ---------------------------------------------------------------------------
# Network
# ---------------------------------------------------------------------------


def ls_remote_refs(bare: Path, remote: str, patterns: Iterable[str]) -> dict[str, str]:
    """Branches the remote advertises under the given full ref names or ``prefix/*`` patterns: ``{ref: oid}``.

    Git matches such patterns against the tail of a ref name, so each result is checked again here: only a ref that
    is exactly one of ``patterns``, or lies below one that ends in ``/*``, is returned.
    """
    wanted = list(patterns)
    if remote.startswith("-") or not wanted or any(not p.startswith("refs/heads/") for p in wanted):
        raise GitSyncError("invalid_remote", "invalid remote name or ref pattern")
    exact = {p for p in wanted if not p.endswith("/*")}
    prefixes = tuple(p[:-1] for p in wanted if p.endswith("/*"))
    proc = run_git(
        bare,
        ["ls-remote", "--refs", "--heads", remote, *wanted],
        check=False,
        network=True,
        timeout=LS_REMOTE_TIMEOUT_SECONDS,
    )
    if proc.returncode != 0:
        raise GitSyncError("remote_unavailable", _clean_stderr(proc.stderr), retryable=True)
    out = {}
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        oid, _, ref = line.partition("\t")
        if _OID_RE.fullmatch(oid) and (ref in exact or (prefixes and ref.startswith(prefixes))):
            out[ref] = oid
    return out


def _ls_remote(bare: Path, remote: str) -> dict[str, str]:
    """What ordinary sync may know about the remote: ``main`` and member branches, nothing else.

    Join requests (``refs/heads/join/*``) are written by people the team has not accepted. They are never listed
    here, so no sync, publish or reconciliation can fetch, index or report them; only ``git_sync.join`` reads them.
    """
    return ls_remote_refs(bare, remote, SYNC_REF_PATTERNS)


def _fetch(bare: Path, remote: str, refspecs: list[str]) -> subprocess.CompletedProcess[bytes]:
    return run_git(
        bare,
        [
            "-c",
            "fetch.fsckObjects=true",
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-gc",
            "--no-recurse-submodules",
            remote,
            *refspecs,
        ],
        check=False,
        network=True,
        timeout=NETWORK_TIMEOUT_SECONDS,
    )


def _push(
    bare: Path, remote: str, oid: str, ref: str, may_send: Callable[[], bool] | None, tracking_ref: str | None = None
) -> subprocess.CompletedProcess[bytes]:
    """The only place that hands a member branch to ``git push``, and therefore its **authorization point**.

    ``tracking_ref`` holds what the remote confirmed last (absent: it had no such branch). The remote takes the push
    only while its branch is still exactly that, which it checks in the moment it updates the ref: one that lost the
    branch in the meantime is never sent all of it again. Such a lease lifts git's fast-forward rule, so that is checked
    here. ``None`` is for ``main``.

    ``may_send`` is asked after every lock wait, network round trip and preparation of the command, with nothing but the
    start of the process left to do. ``False`` raises ``CONSENT_CHANGED`` and nothing leaves this device. Consent withdrawn after it said ``True``
    is too late for this one push: git cannot be called back, so that window can be short but never zero.

    ``None`` is for ``main``, which holds the member list and no conversations.
    """

    def authorize() -> None:
        if may_send is not None and not may_send():
            raise GitSyncError(CONSENT_CHANGED, "a sharing decision changed while this was prepared", retryable=True)

    lease: list[str] = []
    if tracking_ref is not None:
        expected = resolve_ref(bare, tracking_ref)
        if expected is not None and not is_ancestor(bare, expected, oid):
            raise GitSyncError("branch_diverged", "this would rewrite what the remote confirmed")
        lease = [f"--force-with-lease={ref}:{expected or ''}"]
    return run_git(
        bare,
        ["push", "--porcelain", "--no-verify", "--no-follow-tags", *lease, remote, f"{oid}:{ref}"],
        check=False,
        network=True,
        timeout=NETWORK_TIMEOUT_SECONDS,
        before_start=authorize,
    )


def _push_ref(
    bare: Path, ref: str, tracking_ref: str, conflict_ref: str, remote: str, may_send: Callable[[], bool] | None
) -> dict[str, Any]:
    def result(
        ok: bool, status: str, oid: str | None, code: str | None = None, retryable: bool = False, message: str = ""
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "status": status,
            "ref": ref,
            "oid": oid,
            "error_code": code,
            "retryable": retryable,
            "message": message,
        }

    tip = resolve_ref(bare, ref)
    if tip is None:
        return result(False, "error", None, "nothing_to_push", False, "branch has no commits")
    try:
        remote_oid = _ls_remote(bare, remote).get(ref)
        if resolve_ref(bare, conflict_ref) is not None:
            if remote_oid is not None and (
                resolve_ref(bare, remote_oid) is None or not is_ancestor(bare, remote_oid, tip)
            ):
                return result(
                    False, "diverged", tip, "branch_diverged", False, "remote branch diverged; writing is halted"
                )
            run_git(bare, ["update-ref", "-d", conflict_ref], check=False)  # the remote was repaired meanwhile
        if remote_oid == tip:
            run_git(bare, ["update-ref", tracking_ref, tip])
            return result(True, "up_to_date", tip)
        proc = _push(bare, remote, tip, ref, may_send, None if ref == MAIN_REF else tracking_ref)
        if proc.returncode == 0:  # git confirmed the update: a later network failure cannot undo it
            run_git(bare, ["update-ref", tracking_ref, tip])
            return result(True, "pushed", tip)
        now = _ls_remote(bare, remote).get(ref)
    except GitSyncError as exc:
        return result(False, "error", tip, exc.code, exc.retryable, str(exc))
    if now == tip:  # authoritative even when the push command itself lost its connection after succeeding
        run_git(bare, ["update-ref", tracking_ref, tip])
        return result(True, "pushed", tip)
    if now is not None:
        _fetch(bare, remote, [f"+{ref}:{conflict_ref}"])
        theirs = resolve_ref(bare, conflict_ref)
        if theirs is not None and is_ancestor(bare, theirs, tip):
            run_git(bare, ["update-ref", "-d", conflict_ref], check=False)  # remote is merely behind
        else:
            return result(
                False,
                "diverged",
                tip,
                "branch_diverged",
                False,
                "remote branch contains commits this device does not have; writing is halted",
            )
    denied = push_denied(proc)
    return result(
        False, "error", tip, "push_rejected" if denied else "push_failed", not denied, _clean_stderr(proc.stderr)
    )


def push_member_branch(
    bare_repo_path: Path, uid: str, did: str, remote: str = "origin", *, may_send: Callable[[], bool] | None = None
) -> dict[str, Any]:
    """Fast-forward push of this device's branch. ``may_send`` has the last word (see :func:`_push`).

    Returns ``{ok, status: pushed|up_to_date|diverged|error, ref, oid, error_code, retryable, message}``. On divergence
    the remote tip is parked under ``refs/team-conflict`` and every later commit/push is refused until resolved.
    """
    bare = _require_repo(bare_repo_path)
    ref = member_branch_ref(uid, did)
    with repo_lock(bare, f"members/{uid}/{did}"):
        conflict = f"{CONFLICT_PREFIX}members/{uid}/{did}"
        return _push_ref(bare, ref, remote_member_ref(uid, did), conflict, remote, may_send)


def push_member_commit(
    bare_repo_path: Path,
    uid: str,
    did: str,
    oid: str,
    *,
    base: str | None,
    remote: str = "origin",
    may_send: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Deliver the unreferenced commit ``oid`` (child of ``base``), then move the local refs to it.

    ``may_send`` has the last word (see :func:`_push`).

    The local branch only ever moves after the remote accepted the commit, so there is nothing to roll back on failure.
    ``status`` is ``unconfirmed`` when neither the push nor the follow-up query gave an answer: the commit may have
    arrived, which the next reconciliation with the remote finds out.
    """
    bare = _require_repo(bare_repo_path)
    ref = member_branch_ref(uid, did)

    def result(
        ok: bool, status: str, code: str | None = None, retryable: bool = False, message: str = ""
    ) -> dict[str, Any]:
        return {
            "ok": ok,
            "status": status,
            "ref": ref,
            "oid": oid,
            "error_code": code,
            "retryable": retryable,
            "message": message,
        }

    with repo_lock(bare, f"members/{uid}/{did}"):
        if resolve_ref(bare, ref) != base:
            return result(False, "error", "ref_race", True, "this device's branch moved concurrently")
        proc = None
        message = ""
        try:
            proc = _push(bare, remote, oid, ref, may_send, remote_member_ref(uid, did))
            message = _clean_stderr(proc.stderr)
        except GitSyncError as exc:
            if exc.code == CONSENT_CHANGED:  # nothing was sent: there is nothing to ask the remote about
                return result(False, "error", exc.code, True, str(exc))
            message = str(exc)
        if proc is None or proc.returncode != 0:
            try:
                now = _ls_remote(bare, remote).get(ref)
            except GitSyncError as exc:
                return result(False, "unconfirmed", exc.code, True, message)
            if now != oid:
                if now != base:
                    return result(False, "diverged", "branch_diverged", True, "remote branch moved concurrently")
                denied = push_denied(proc)
                return result(False, "error", "push_rejected" if denied else "push_failed", not denied, message)
        tracking = remote_member_ref(uid, did)
        # One transaction: both refs move or neither does.
        run_git(
            bare,
            ["update-ref", "-m", "team-git: published", "--stdin"],
            input_bytes=(
                f"start\nupdate {ref} {oid} {base or ZERO_OID}\nupdate {tracking} {oid}\nprepare\ncommit\n"
            ).encode(),
        )
        return result(True, "pushed")


def remote_member_tip(bare_repo_path: Path, uid: str, did: str, remote: str = "origin") -> str | None:
    """Tip of this device's branch on the remote right now (``None`` = no such branch). Raises when unreachable."""
    return _ls_remote(_require_repo(bare_repo_path), remote).get(member_branch_ref(uid, did))


def fetch_member_candidate(bare_repo_path: Path, uid: str, did: str, oid: str, remote: str = "origin") -> None:
    """Make ``oid`` of this device's remote branch available locally, without trusting it."""
    bare = _require_repo(bare_repo_path)
    if resolve_ref(bare, oid) is None:
        ref = member_branch_ref(uid, did)
        _fetch(bare, remote, [f"+{ref}:{CANDIDATE_PREFIX}members/{uid}/{did}"])
        if resolve_ref(bare, oid) is None:
            raise GitSyncError("fetch_failed", "could not download this device's remote branch", retryable=True)


def describe_commits(bare_repo_path: Path, base: str | None, tip: str) -> list[dict[str, Any]]:
    """What each commit after ``base`` up to ``tip`` adds, oldest first: ``{oid, revisions, withdrawals}`` (id pairs)."""
    bare = _require_repo(bare_repo_path)
    data = run_git(
        bare,
        [
            "log",
            "--first-parent",
            "--reverse",
            "--diff-filter=A",
            "--no-renames",
            "-z",
            "--format=%x01%H",
            "--name-only",
            "--root",
            tip,
            *([f"^{base}"] if base else []),
        ],
    ).stdout
    out: list[dict[str, Any]] = []
    for raw in data.split(b"\0"):
        for piece in raw.decode("utf-8", errors="replace").split("\n"):
            if piece.startswith("\x01"):
                out.append({"oid": piece[1:], "revisions": [], "withdrawals": []})
            elif m := MANIFEST_PATH_RE.fullmatch(piece):
                out[-1]["revisions"].append((m.group(2), m.group(3)))
            elif m := WITHDRAWAL_PATH_RE.fullmatch(piece):
                out[-1]["withdrawals"].append((m.group(1), "*" if m.group(2) == WHOLE_SHARE else m.group(2)))
    return out


def merge_base(bare: Path, a: str, b: str) -> str | None:
    proc = run_git(bare, ["merge-base", a, b], check=False)
    oid = proc.stdout.decode("ascii", errors="replace").strip()
    return oid if proc.returncode == 0 and _OID_RE.fullmatch(oid) else None


def set_ref(bare: Path, ref: str, new: str | None, old: str | None) -> None:
    """Compare-and-swap ``ref`` (``None`` = absent). Unlike publishing, this may move a ref backwards."""
    if new == old:
        return
    args = (
        ["update-ref", "-m", "team-git: reconcile", ref, new, old or ZERO_OID]
        if new
        else ["update-ref", "-m", "team-git: reconcile", "-d", ref, old or ""]
    )
    if run_git(bare, args, check=False).returncode != 0:
        raise GitSyncError("ref_race", f"{ref} moved concurrently", retryable=True)


def push_main_branch(bare_repo_path: Path, remote: str = "origin") -> dict[str, Any]:
    """Fast-forward push of ``main`` (team administrators; normally restricted by branch protection)."""
    bare = _require_repo(bare_repo_path)
    with repo_lock(bare, "main"):
        return _push_ref(bare, MAIN_REF, f"{REMOTE_PREFIX}main", f"{CONFLICT_PREFIX}main", remote, None)


def fetch_team_refs(
    bare_repo_path: Path,
    registry: TeamRegistry,
    remote: str = "origin",
    *,
    accept_main: Callable[[str], TeamRegistry | None] | None = None,
    main_only: bool = False,
    exclude: frozenset[tuple[str, str]] = frozenset(),
) -> FetchResult:
    """Fetch ``main`` and registered, non-revoked member branches into ``refs/team-remote/*``.

    With ``accept_main``, a new ``main`` is only parked under ``refs/team-candidate``: the callback gets its commit id and
    returns the registry to use from now on, or ``None`` to refuse it. ``refs/team-remote/main`` then never holds an
    unverified ``TEAM.toml``, and member branches are chosen from the accepted registry alone.

    Refspecs are never forced: a rewritten or rolled back branch keeps its previous tip and is reported in
    ``result.errors``. Devices listed in the freshly fetched ``TEAM.toml`` are included, unregistered branches and tags
    are never downloaded. The result maps remote-tracking refs to object ids.
    """
    bare = _require_repo(bare_repo_path)
    result = FetchResult()
    with repo_lock(bare, "fetch", timeout=NETWORK_TIMEOUT_SECONDS):
        advertised = _ls_remote(bare, remote)

        def pull(pairs: list[tuple[str, str]]) -> None:
            specs = [f"{src}:{dst}" for src, dst in pairs if resolve_ref(bare, dst) != advertised[src]]
            if specs:
                proc = _fetch(bare, remote, specs)
                if proc.returncode != 0 and len(specs) > 1:
                    for spec in specs:  # isolate the offending branch so one bad member cannot block the others
                        _fetch(bare, remote, [spec])
            for src, dst in pairs:
                got = resolve_ref(bare, dst)
                if got is not None:
                    result[dst] = got
                if got != advertised[src]:
                    result.errors[dst] = "rejected: branch was rewritten, is corrupt, or could not be transferred"

        if accept_main is not None:
            tracking = f"{REMOTE_PREFIX}main"
            candidate = advertised.get(MAIN_REF)
            if candidate is not None:
                if resolve_ref(bare, candidate) is None:
                    _fetch(bare, remote, [f"+{MAIN_REF}:{CANDIDATE_PREFIX}main"])
                accepted = accept_main(candidate) if resolve_ref(bare, candidate) is not None else None
                if accepted is None:
                    result.errors[tracking] = "rejected: TEAM.toml could not be transferred or verified"
                else:
                    registry = accepted
                    run_git(bare, ["update-ref", tracking, candidate])
                    result[tracking] = candidate
        elif MAIN_REF in advertised:
            pull([(MAIN_REF, f"{REMOTE_PREFIX}main")])
        if main_only:
            return result
        devices = {(m.uid, m.did) for m in registry.members if not m.revoked} - exclude
        if accept_main is None:
            try:
                latest = read_team_toml_from_repo(bare)
                devices |= {(m.uid, m.did) for m in latest.members}
                devices -= {(m.uid, m.did) for m in latest.members if m.revoked}
            except GitSyncError:
                pass
        members = []
        for uid, did in sorted(devices):
            src = member_branch_ref(uid, did)
            if src in advertised:
                members.append((src, remote_member_ref(uid, did)))
        if members:
            pull(members)
    return result


__all__ = [
    "FetchResult",
    "GitSyncError",
    "commit_revision_to_bare_repo",
    "commit_withdrawal_to_bare_repo",
    "describe_commits",
    "fetch_member_candidate",
    "fetch_team_refs",
    "init_bare_repo",
    "init_or_update_team_toml",
    "list_branch_revisions",
    "list_withdrawals",
    "ls_remote_refs",
    "member_branch_ref",
    "push_main_branch",
    "push_member_branch",
    "push_member_commit",
    "read_blob_from_commit",
    "read_team_toml_from_repo",
    "remote_member_ref",
    "remote_member_tip",
    "repo_lock",
    "resolve_entry_path",
    "resolve_ref",
    "run_git",
    "safe_id",
    "strict_json_loads",
]
