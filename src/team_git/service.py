"""``TeamGitService``: the single orchestration kernel shared by CLI, MCP and the t3x plugin.

Pipeline (``stage`` -> cooldown queue -> ``_publish``)::

    adapters (read-only) -> reconcile -> privacy contagion + scope -> files.tracker -> security.gate (L1-5)
      -> bundle -> sign -> staging + gitleaks (L6) -> re-check inside the publish lock -> commit -> push

Iron laws enforced here:

- ``actor == "mcp"`` NEVER pushes: it can only produce ``queued`` or ``held`` (SEC-MCP-01).
- Privacy / scope / policy are re-checked inside the publish lock right before commit, and again after the final
  scan (C08 / C09). The local branch moves only after the remote accepted a commit, so neither a failed push nor a
  crash leaves anything behind that a later push could carry along; the next publish reconciles with the remote first.
- ``main:TEAM.toml`` is used only once its commits are signed by admins of the previously trusted version.
- Unchanged canonical content never creates a revision; a retried ``request_id`` reuses its ``revision_id``.
- Selective (turn range) publishing switches the conversation to ``manual``.
- Every T3 thread is locked until the user unlocks it (``thread_grants``). Automation needs a valid grant and content
  newer than its baseline; an explicit push of one thread needs none, but never carries along another locked thread.
  Locking invalidates everything requested before it, queued or running (``_stop_reason``).
- A push delivers the whole branch, so nothing unsent may wait on it. With a remote, a revision reaches the local branch
  only after the remote accepted it. Revisions saved while there was no remote are discarded as soon as there is one
  (``_reconcile_own_branch``): their conversations get a held item, and the user pushes again under the current rules.
- The authorization point of a push is the last look at ``consent_epoch`` directly before ``git push`` starts
  (``plumbing._push``). Any decision the user made since the checks began is noticed there, and the checks start over.
  The checks begin with ``_consent_snapshot``: the epoch, and the registrations as they are on disk at that moment.
  A decision made later than that is too late for this push, and for this push only.
- Non-T3 sources are only touched when a project explicitly enables them; discovery writes metadata only.
- Pull applies withdrawals BEFORE indexing; only fully verified branches advance ``trusted_tips``.
- Fork goes through ``fork.prepare_or_launch_fork`` (SEC-FORK-01: no verified ``approval-required`` launcher =>
  ``prepared`` only).
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import asdict, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from team_git import __version__
from team_git.bundle import BundleError, build_bundle, is_noop, with_signature
from team_git.config import (
    AlreadyInitializedError,
    ConfigError,
    forbidden_root_reason,
    init_config,
    load_config,
    parse_iso,
    path_key,
    register_project,
    revoke_member_device,
    save_config,
    suggest_project_slug,
    unregister_project,
    upsert_member_device,
)
from team_git.delta import BundleView, compute_delta
from team_git.files.extract import extract_bytes
from team_git.files.tracker import AttachmentTracker
from team_git.fork import prepare_or_launch_fork
from team_git.models import (
    AUTO_TRIGGERS,
    CONSENT_CHANGED,
    DEFAULT_COOLDOWN_SECONDS,
    USER_ACTORS,
    CodeRef,
    DiscoveryScope,
    EventRecord,
    LocalConfig,
    Origin,
    ProjectBinding,
    RawEvent,
    ResponseEnvelope,
    RevisionManifest,
    SourceBatch,
    SourceRef,
    StreamRecord,
    TaskRecord,
    TeamMemberDevice,
    TeamRegistry,
    is_user_explicit,
)
from team_git.scope import (
    check_privacy_contagion,
    effective_config,
    grant_is_valid,
    independent_roots,
    is_auto_publishable,
    project_for_thread,
    resolve_scope,
)
from team_git.search import TeamSearchIndex
from team_git.state import PENDING_QUEUE_STATUSES, StateDB, StateError, new_opaque_id
from team_git.thread_status import project_candidate, thread_status

RETRY_BACKOFF_SECONDS = 300
MAX_RETRY_BACKOFF_SECONDS = 3600  # below the shortest schedule interval: every scheduled run retries
MAX_FAILED_ATTEMPTS = 10
MAX_BRANCH_REBUILDS = 3  # per push, when sharing decisions keep changing while it is being prepared
# The scanner could not give an answer. A finding (GITLEAKS_HIT) is an answer and never belongs here.
TRANSIENT_SCANNER_CODES = frozenset({"GITLEAKS_MISSING", "GITLEAKS_TIMEOUT", "GITLEAKS_ERROR"})
MCP_APPROVAL = "mcp_requires_user_approval"
# Outcomes only the user can change: discovering the same content again must not repeat them.
USER_DECISION_HOLDS = frozenset(
    {
        MCP_APPROVAL,
        "confirm_required",
        "manual_publish_mode",
        "publishing_paused",
        "not_auto_publishable",
        "attempts_exhausted",
    }
)
# Held for a conversation whose revisions were saved without a remote and discarded once there was one.
OFFLINE_DISCARDED = "offline_revisions_discarded"
# How the first trusted ``main`` was pinned: ``bootstrap``, ``explicit_confirmed`` (``join``) or ``tofu_silent``.
MAIN_TRUST_ORIGIN = "main_trust_origin"
# Source metadata that travels with a stored ``SourceRef`` (attribution facts only: no content, no titles).
REF_METADATA_KEYS = (
    "workspace_paths",
    "workspace_issues",
    "attribution_code",
    "forbidden_reason",
    "matched_root",
    "attributed",
    "unattributed_reason",
    "parent_native_id",
    "lineage_code",
    "has_unverified_origin",
    "root_path",
)
RETRYABLE_SOURCE_CODES = frozenset({"source_busy", "pending_wal_unreadable"})
# Native adapters whose fork parents are looked up only inside the same (adapter, environment, store_id).
NATIVE_FORK_ADAPTERS = frozenset({"claude_code", "codex", "antigravity"})


class ServiceError(RuntimeError):
    def __init__(self, code: str, message: str = "", *, retryable: bool = False) -> None:
        super().__init__(message or code)
        self.code = code
        self.retryable = retryable


def _shell_quote(value: str) -> str:
    """Quote a value for a copyable POSIX shell command (plain values stay readable)."""
    import shlex

    return shlex.quote(value)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso_precise(dt: datetime) -> str:
    """Millisecond precision like T3's own timestamps: these are compared with message times."""
    return dt.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _is_after(ts: str | None, reference: str | None) -> bool:
    """``ts`` is known to be later than ``reference``; an unknown reference counts as "never"."""
    a, b = parse_iso(ts), parse_iso(reference)
    return a is not None and (b is None or a > b)


def _is_before(ts: str | None, reference: str | None) -> bool:
    """``ts`` is known to be earlier than ``reference`` (unknown on either side: not "before")."""
    a, b = parse_iso(ts), parse_iso(reference)
    return a is not None and b is not None and a < b


def _latest_at(events: Iterable[Any]) -> str | None:
    """Original timestamp of the newest message / tool event."""
    stamps = [(at, e.created_at) for e in events if (at := parse_iso(e.created_at)) is not None]
    return max(stamps)[1] if stamps else None


def _content_digest(events: Iterable[EventRecord]) -> str:
    """Identifies exactly these messages. Timestamps cannot: a later message may carry the same one.

    Their files are identified by ``_file_hashes``.
    """
    rows = []
    for e in events:
        ref = e.file_ref or {}
        rows.append(
            json.dumps(
                [e.event_id, e.stream_id, e.type, e.text, e.created_at, ref.get("ref_id"), ref.get("display_name")]
            )
        )
    return hashlib.sha256("\n".join(sorted(rows)).encode()).hexdigest()


def _file_hashes(tracked: Iterable[Any]) -> dict[str, str]:
    """The other half of the consent: the bytes of the files that go with the messages."""
    return {t.logical_path: t.resolved.sha256 for t in tracked}


def ok(data: dict[str, Any] | None = None, *, status: str = "ok", request_id: str | None = None) -> ResponseEnvelope:
    return ResponseEnvelope(status=status, data=data or {}, request_id=request_id)  # type: ignore[arg-type]


def held(
    code: str, data: dict[str, Any] | None = None, *, request_id: str | None = None, retryable: bool = False
) -> ResponseEnvelope:
    return ResponseEnvelope(status="held", data=data or {}, error_code=code, retryable=retryable, request_id=request_id)


def err(
    code: str,
    message: str = "",
    *,
    request_id: str | None = None,
    retryable: bool = False,
    data: dict[str, Any] | None = None,
) -> ResponseEnvelope:
    out = dict(data or {})
    if message:
        out["message"] = message
    return ResponseEnvelope(status="error", data=out, error_code=code, retryable=retryable, request_id=request_id)


def _issue_codes(issues: Iterable[Any]) -> list[dict[str, Any]]:
    """Gate issues reduced to layer / code / severity / target (never raw text)."""
    return [
        {"layer": i.layer, "code": i.code, "severity": i.severity, **({"target": i.target} if i.target else {})}
        for i in issues
    ]


def _blocked_files(issues: Iterable[Any], tracked: list[Any]) -> list[dict[str, str]]:
    """The files behind blocking issues, by name. Only for the user of this device, never for a log or a bundle."""
    out = []
    for i in issues:
        m = re.fullmatch(r"file#(\d+)", i.target or "")  # position in the list given to the gate
        if m and i.severity == "block":
            out.append({"path": tracked[int(m.group(1)) - 1].logical_path, "code": i.code})
    return out


def _scanner_unavailable(issues: Iterable[Any]) -> bool:
    """True when nothing but a missing / crashed / timed-out scanner blocks the revision."""
    codes = {i.code for i in issues if i.severity == "block"}
    return bool(codes) and codes <= TRANSIENT_SCANNER_CODES


def parse_turn_range(spec: str | tuple[int, int] | None) -> tuple[int, int] | None:
    if spec is None or spec == "":
        return None
    if isinstance(spec, tuple):
        a, b = spec
    else:
        m = re.fullmatch(r"\s*(\d+)\s*(?:-\s*(\d+)\s*)?", str(spec))
        if not m:
            raise ServiceError("invalid_turn_range", "use N or N-M (1-based main-chat turns)")
        a = int(m.group(1))
        b = int(m.group(2) or m.group(1))
    if a < 1 or b < a:
        raise ServiceError("invalid_turn_range", "use N or N-M (1-based main-chat turns)")
    return a, b


# ---------------------------------------------------------------------------
# initialisation (no service instance needed yet)
# ---------------------------------------------------------------------------


def initialize(
    author: str,
    *,
    device_id: str | None = None,
    team_repo_url: str = "",
    team_name: str = "team",
    data_dir: Path | None = None,
    bootstrap_team: bool = False,
    environ: dict[str, str] | None = None,
    config_path: Path | None = None,
) -> ResponseEnvelope:
    """Create config, device key and bare repo. ``bootstrap_team`` also writes ``main:TEAM.toml`` (first admin)."""
    from team_git.git_sync.plumbing import (
        GitSyncError,
        init_bare_repo,
        init_or_update_team_toml,
        push_main_branch,
    )
    from team_git.security.signing import (
        generate_ed25519_keypair,
        load_private_key,
        openssh_public_key,
        public_key_fingerprint,
        public_key_short_fingerprint,
    )

    try:
        cfg = init_config(
            author,
            device_id=device_id,
            team_repo_url=team_repo_url,
            data_dir=data_dir,
            environ=environ,
            config_path=config_path,
        )
    except AlreadyInitializedError as exc:
        return ResponseEnvelope(
            status="error",
            error_code="already_initialized",
            data={"conflicts": exc.fields, "message": "this device is already set up differently; nothing was changed"},
        )
    except ConfigError:
        return err("config_invalid")
    key_path = Path(cfg.signing_key_path or Path(cfg.data_dir) / "keys" / "device_ed25519")
    key_id = cfg.signer_key_id or f"{cfg.author}-{cfg.device_id}"
    if key_path.exists():
        public = openssh_public_key(load_private_key(key_path).public_key())
    else:
        key_path.parent.mkdir(parents=True, exist_ok=True)
        _, public = generate_ed25519_keypair(key_path, key_id)
    cfg.signing_key_path, cfg.signer_key_id = key_path, key_id
    if team_repo_url and not cfg.team_repo_url:
        cfg.team_repo_url = team_repo_url
    save_config(cfg, Path(config_path) if config_path else Path(cfg.data_dir) / "config.toml")
    bare = Path(cfg.bare_repo_path or Path(cfg.data_dir) / "repo.git")
    init_bare_repo(bare, cfg.team_repo_url)
    member = TeamMemberDevice(uid=cfg.author, did=cfg.device_id, key_id=key_id, public_key=public, role="member")
    data: dict[str, Any] = {
        "author": cfg.author,
        "device_id": cfg.device_id,
        "key_id": key_id,
        "public_key": public,
        "fingerprints": {"sha256": public_key_fingerprint(public), "short": public_key_short_fingerprint(public)},
        "team_toml_member": asdict(member),
    }
    if bootstrap_team:
        from team_git.git_sync.verify import active_admins

        with TeamGitService(cfg) as service:
            tip, registry = service.trusted_main()
            if tip is None:
                registry = TeamRegistry(team_name=team_name)
            elif not any((m.uid, m.did) == (cfg.author, cfg.device_id) for m in active_admins(registry)):
                return err("team_already_bootstrapped", "ask an admin to run `team-git member` for this device")
            member.role = "admin"
            upsert_member_device(registry, member)
            init_or_update_team_toml(bare, registry, signing_key_path=key_path)
            service.trusted_main()  # pin the first trusted tip right away
            if not service.state.get_sync_status(MAIN_TRUST_ORIGIN):
                service.state.set_sync_status(MAIN_TRUST_ORIGIN, "bootstrap")
        data["bootstrapped"] = True
        if cfg.team_repo_url:
            try:
                push = push_main_branch(bare)
            except GitSyncError as exc:
                push = {"ok": False, "error_code": getattr(exc, "code", None) or "push_failed", "message": str(exc)}
            data["push"] = push
            if not push.get("ok"):
                # PRD 4.3 #5: a remote that did not take main is an error, never a silent ``ok``.
                return err(
                    push.get("error_code") or "push_failed",
                    str(push.get("message") or "the team repository did not accept main"),
                    retryable=bool(push.get("retryable", True)),
                    data={**data, "local_initialized": True, "remote_confirmed": False},
                )
            data["remote_confirmed"] = True
    return ok(data)


# ---------------------------------------------------------------------------
# join (no service instance may exist yet)
# ---------------------------------------------------------------------------


def join(
    repo: str,
    *,
    author: str | None = None,
    device_id: str | None = None,
    trust_admin: str | None = None,
    replace: bool = False,
    offline: bool = False,
    out: Path | None = None,
    status: bool = False,
    confirm_trust: Callable[[dict[str, Any]], bool] | None = None,
    config_path: Path | None = None,
    environ: dict[str, str] | None = None,
) -> ResponseEnvelope:
    """Ask to join the team at ``repo``: pin its ``main`` only after explicit trust, then send a dual-signed request.

    Never grants a role and never moves ``trusted_tips["main"]`` before the newcomer confirmed an admin key
    (``trust_admin`` or the interactive ``confirm_trust``). A remote that refuses the push gets an offline
    ``.team-git-join.json`` instead (``export_required``).
    """
    from team_git.config import default_config_path

    path = Path(config_path) if config_path else default_config_path(environ)
    if not repo or not str(repo).strip():
        return err("invalid_argument", "the team repository is required")
    if path.exists():
        try:
            cfg = load_config(path)
        except ConfigError:
            return err("config_invalid")
        conflicts = [
            name
            for name, given, have in (("author", author, cfg.author), ("device_id", device_id, cfg.device_id))
            if given and given != have
        ]
        if conflicts:
            return ResponseEnvelope(
                status="error",
                error_code="already_initialized",
                data={"conflicts": conflicts, "message": "this device is already set up differently"},
            )
        if cfg.team_repo_url and cfg.team_repo_url != repo:
            return err("team_repo_conflict", "this device is already bound to another team repository")
    else:
        if status:
            return ok({"state": "not_requested", "initialized": False})
        if not author:
            return err("author_required", "this device is not set up yet: pass --author <uid>")
        # The repository is NOT recorded yet: only a confirmed first trust binds this device to it (H-1).
        env = initialize(author, device_id=device_id, team_repo_url="", environ=environ, config_path=path)
        if env.status != "ok":
            return env
        cfg = load_config(path)
    from team_git.git_sync.plumbing import GitSyncError, init_bare_repo, run_git

    bare = Path(cfg.bare_repo_path or Path(cfg.data_dir) / "repo.git")
    provisional = not cfg.team_repo_url and not status
    if provisional:
        # Point the local bare repository at the candidate only for the duration of this join. Until its main is
        # verified and an admin key confirmed, neither config.toml nor a later `sync --pull` may adopt it.
        try:
            init_bare_repo(bare, repo)
        except GitSyncError as exc:
            return err(exc.code, str(exc))
    with TeamGitService(cfg, config_path=path) as service:
        try:
            try:
                return service._join(
                    trust_admin=trust_admin,
                    replace=replace,
                    offline=offline,
                    out=out,
                    status=status,
                    confirm_trust=confirm_trust,
                )
            finally:
                if provisional:
                    if service._join_main_trusted:
                        cfg.team_repo_url = repo
                        save_config(cfg, path)
                    else:
                        run_git(bare, ["remote", "remove", "origin"], check=False)
        except ServiceError as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        except Exception as exc:  # GitSyncError and friends: fixed codes only
            code = getattr(exc, "code", None)
            if not isinstance(code, str):
                raise
            return err(code, str(exc), retryable=bool(getattr(exc, "retryable", False)))


# ---------------------------------------------------------------------------
# service
# ---------------------------------------------------------------------------


class TeamGitService:
    def __init__(
        self,
        config: LocalConfig | None = None,
        *,
        config_path: Path | None = None,
        clock: Callable[[], datetime] | None = None,
        launcher: Any = None,
        remote: str = "origin",
        env_secrets: dict[str, str] | None = None,
        trust_t3_managed_worktrees: bool = True,
        include_t3: bool = False,
    ) -> None:
        self.config = config or load_config(config_path)
        cfg = self.config
        self.data_dir = Path(cfg.data_dir)
        self.config_path = Path(config_path) if config_path else self.data_dir / "config.toml"
        self.bare = Path(cfg.bare_repo_path or self.data_dir / "repo.git")
        self.state = StateDB(cfg.state_db_path or self.data_dir / "state.sqlite")
        self.state.run_v13_thread_lock_migration()
        self.index = TeamSearchIndex(cfg.index_db_path or self.data_dir / "index.sqlite")
        self.clock = clock or (lambda: datetime.now(UTC))
        self.launcher = launcher
        self.remote = remote
        self.env_secrets = env_secrets
        self.trust_t3_managed_worktrees = trust_t3_managed_worktrees
        # Explicit per-command opt-in (CLI ``--include-t3``) to read T3 while no project enables it (PRD §1.3 #5).
        # Never set for MCP tools.
        self.include_t3 = bool(include_t3)
        self._adapters: dict[str, Any] = {}
        self._main_cache: tuple[Any, str | None, TeamRegistry] | None = None
        self._join_main_trusted = False  # set by _join once the team's main is verified and trusted

    def close(self) -> None:
        self.state.close()
        self.index.close()

    def __enter__(self) -> TeamGitService:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ basics

    def now(self) -> datetime:
        n = self.clock()
        return n if n.tzinfo else n.replace(tzinfo=UTC)

    @property
    def branch(self) -> str:
        return f"members/{self.config.author}/{self.config.device_id}"

    def save(self) -> None:
        save_config(self.config, self.config_path)

    def registry(self) -> TeamRegistry:
        """The trusted ``TEAM.toml`` (empty before the first one was verified)."""
        return self.trusted_main()[1]

    def trusted_main(self) -> tuple[str | None, TeamRegistry]:
        """``(tip, registry)`` of the trusted ``main``, including this admin's own changes that are not pushed yet.

        The anchor lives in ``trusted_tips["main"]``. It is pinned on first use and afterwards only moves along commits
        signed by admins of the version trusted before (``verify_main_chain``). A fetched ``main`` that fails is taken
        out of ``refs/team-remote`` again, so no other code can read it by accident.
        """
        from team_git.git_sync.plumbing import MAIN_REF, REMOTE_PREFIX, is_ancestor, resolve_ref, set_ref
        from team_git.git_sync.verify import verify_main_chain

        if not self.bare.exists():
            return None, TeamRegistry()
        tracking = REMOTE_PREFIX + "main"
        trusted = self.state.get_trusted_tip("main")
        remote, local = resolve_ref(self.bare, tracking), resolve_ref(self.bare, MAIN_REF)
        key = (trusted, remote, local)
        if self._main_cache is None or self._main_cache[0] != key:
            tip, registry, failed = trusted, None, False
            if remote is not None and remote != trusted:
                res = verify_main_chain(self.bare, candidate_oid=remote, trusted_tip_oid=trusted)
                if res["ok"]:
                    self.state.set_trusted_tip("main", remote)
                    trusted, tip, registry = remote, remote, res["registry"]
                elif not (trusted and is_ancestor(self.bare, remote, trusted)):  # merely behind is harmless
                    failed = True
                    good = resolve_ref(self.bare, trusted) if trusted else None
                    set_ref(self.bare, tracking, good, remote)
                    remote = good
            if local is not None and local != trusted:
                res = verify_main_chain(self.bare, candidate_oid=local, trusted_tip_oid=trusted)
                if res["ok"]:
                    tip, registry = local, res["registry"]
                    if trusted is None:
                        self.state.set_trusted_tip("main", local)
                        trusted = local
                else:
                    failed = failed or trusted is None
            if registry is None and trusted is not None and resolve_ref(self.bare, trusted):
                # The anchor itself: verified when it was pinned.
                registry = verify_main_chain(self.bare, candidate_oid=trusted, trusted_tip_oid=trusted)["registry"]
            if trusted is None and failed:
                self.state.set_sync_status("main_unverified", True)
            elif registry is not None and self.state.get_sync_status("main_unverified"):
                self.state.set_sync_status("main_unverified", False)
            key = (trusted, remote, local)
            self._main_cache = (key, tip if registry else None, registry or TeamRegistry())
            self._note_team_policy(key, self._main_cache[1] or "")
        return self._main_cache[1], copy.deepcopy(self._main_cache[2])

    def _note_team_policy(self, key: tuple[str | None, str | None, str | None], tip: str) -> None:
        """Raise the consent epoch when another ``TEAM.toml`` is in force, wherever it came from.

        An admin's own change is in force before the remote has it, so ``trusted_tips`` does not tell. Whoever sees it
        first notes it: the one who made it, or a push that then starts over. The refs are read again under the write
        lock, so a process that was slow cannot put an older version back.
        """
        from team_git.git_sync.plumbing import MAIN_REF, REMOTE_PREFIX, resolve_ref

        if (self.state.get_sync_status("team_policy") or "") == tip:
            return
        with self.state.transaction():
            refs = resolve_ref(self.bare, REMOTE_PREFIX + "main"), resolve_ref(self.bare, MAIN_REF)
            if (self.state.get_trusted_tip("main"), *refs) == key:
                self.state.set_sync_status("team_policy", tip)

    def _accept_main(self, candidate: str) -> TeamRegistry | None:
        """Callback of ``fetch_team_refs``: pin ``candidate`` if it continues the trusted chain."""
        from team_git.git_sync.verify import verify_main_chain

        self.trusted_main()  # upgraded installations pin what they already have before judging anything new
        previous = self.state.get_trusted_tip("main")
        res = verify_main_chain(self.bare, candidate_oid=candidate, trusted_tip_oid=previous)
        if not res["ok"]:
            if previous is None:
                self.state.set_sync_status("main_unverified", True)
            return None
        if previous is None and not self.state.get_sync_status(MAIN_TRUST_ORIGIN):
            # Legacy ``init`` + ``sync --pull``: trusted on first use without anybody confirming an admin key.
            self.state.set_sync_status(MAIN_TRUST_ORIGIN, "tofu_silent")
        self.state.set_trusted_tip("main", candidate)
        self.state.set_sync_status("main_unverified", False)
        return res["registry"]

    def _has_remote(self) -> bool:
        from team_git.git_sync.plumbing import run_git

        if not self.bare.exists():
            return False
        try:
            proc = run_git(self.bare, ["remote", "get-url", self.remote], check=False)
        except Exception:
            return False
        return proc.returncode == 0 and bool(proc.stdout.decode("utf-8", "replace").strip())

    # --------------------------------------------------------------- adapters

    def enabled_sources(self) -> set[str]:
        """Sources enabled by at least one registered project (nothing is implied: T3 is opt-in like the others)."""
        out: set[str] = set()
        for p in self.config.projects:
            out.update(p.enabled_sources)
        return out

    def _t3_thread_private(self, thread_id: str) -> bool:
        convs = self.state.conversations_for_native_id(thread_id, adapter="t3")
        return any(self.state.is_private(c) for c in convs)

    def adapter(self, kind: str) -> Any:
        """Lazily build an adapter. Non-T3 adapters exist only when a project explicitly enables them (V02)."""
        from team_git.adapters.registry import ALL_SOURCES, UnknownSourceError, build_adapter

        if kind == "t3":
            self._require_t3()  # before the cache too: nothing under ~/.t3 without T3 enabled or the opt-in
        if kind in self._adapters:
            return self._adapters[kind]
        if kind not in ALL_SOURCES:
            raise ServiceError("unknown_source", kind)
        if kind != "t3" and kind not in self.enabled_sources():
            raise ServiceError("source_not_enabled", f"{kind} is not enabled for any project")
        try:
            a = build_adapter(
                kind,
                self.config,
                is_thread_private=self._t3_thread_private,
                is_source_private=self.state.is_source_private,
            )
        except UnknownSourceError as exc:
            raise ServiceError("unknown_source", kind) from exc
        self._adapters[kind] = a
        return a

    # --------------------------------------------------------- conversations

    @staticmethod
    def _ref_to_dict(ref: SourceRef) -> dict[str, Any]:
        return {
            "adapter": ref.adapter,
            "environment": ref.environment,
            "store_id": ref.store_id,
            "native_id": ref.native_id,
            "sub_id": ref.sub_id,
            "title": ref.title,
            "cwd": ref.cwd,
            "project_id": ref.project_id,
            "surface": ref.surface,
            "updated_at": ref.updated_at,
            "originator": ref.originator,
            "file_path": ref.file_path,
            # Whitelisted attribution facts only, so scope decisions survive the round trip through state.
            "metadata": {k: ref.metadata[k] for k in REF_METADATA_KEYS if k in (ref.metadata or {})},
        }

    _DRIVER_TO_ADAPTER = (("claude", "claude_code"), ("codex", "codex"), ("antigravity", "antigravity"))

    def _antigravity_acp_root(self) -> str | None:
        """The single T3-managed Antigravity ACP store, when the user opted into it (else ``None``)."""
        from team_git.adapters.registry import antigravity_acp_enabled

        if "antigravity" not in self.enabled_sources() or not antigravity_acp_enabled(self.config):
            return None
        try:
            roots = [r for r in self.adapter("antigravity").resolve_roots()[0] if r.surface == "antigravity_acp"]
        except Exception:
            return None
        return str(roots[0].path) if len(roots) == 1 else None

    def _native_keys_for_t3(self, thread_id: str) -> list[tuple[str, str, str, str]]:
        """``(adapter, store_id, native_id, source_key)`` of the CLI/Desktop sessions behind a T3 thread.

        Computed from paths only (``store_id_for``): no native root is read, so disabled sources stay untouched.
        """
        from team_git.adapters.base import store_id_for

        roots = {
            "claude_code": self.config.claude_config_dir,
            "codex": self.config.codex_home,
            "antigravity": self._antigravity_acp_root(),
        }
        out: list[tuple[str, str, str, str]] = []
        try:
            bindings = self.adapter("t3").native_bindings(thread_id)
        except Exception:
            return out
        for b in bindings:
            if str(b.get("strength") or "strong") == "weak":
                continue  # weak candidates are never bound eagerly: reconcile demands content evidence (PRD §3.6)
            driver = str(b.get("driver") or "").lower()
            kind = next((k for frag, k in self._DRIVER_TO_ADAPTER if frag in driver), None)
            root = roots.get(kind) if kind else None
            if not kind or not root:
                continue
            store = store_id_for(Path(root))
            ref = SourceRef(adapter=kind, environment="local", store_id=store, native_id=str(b["native_id"]))
            out.append((kind, store, str(b["native_id"]), ref.source_key))
        return out

    def _link_identities(self, cid: str, native: list[tuple[str, str, str, str]]) -> None:
        """Bind every native identity to ``cid``; a different existing owner shares privacy both ways."""
        for kind, store, nid, key in native:
            owner = self.state.get_conversation_for_source(key)
            if owner is None:
                self.state.bind_source_alias(cid, key, adapter=kind, store_id=store, native_id=nid, surface=kind)
            elif owner != cid and (self.state.is_private(owner) or self.state.is_private(cid)):
                for c in (owner, cid):
                    if not self.state.is_private(c):
                        self.state.mark_private(c, reason="alias_private_contagion")

    def _bind_ref(self, ref: SourceRef, *, conversation_id: str | None = None) -> str:
        native: list[tuple[str, str, str, str]] = []
        if ref.adapter == "t3":
            native = self._native_keys_for_t3(ref.native_id)
        if conversation_id is None:
            existing = self.state.get_conversation_for_source(ref.source_key)
            if existing is None:
                # Cross-surface identity: a native session already known => the T3 thread joins that conversation.
                existing = next((c for *_x, k in native if (c := self.state.get_conversation_for_source(k))), None)
                if existing is not None:
                    self.state.bind_source_alias(
                        existing,
                        ref.source_key,
                        adapter=ref.adapter,
                        store_id=ref.store_id,
                        native_id=ref.native_id,
                        sub_id=ref.sub_id,
                        surface=ref.surface or ref.adapter,
                    )
                    if (self.state.get_conversation(existing) or {}).get("publish_mode") in ("auto", "follow"):
                        self.state.set_publish_mode(existing, "manual")  # the joining thread is locked
            cid = existing or self.state.get_or_create_conversation(
                ref.source_key,
                adapter=ref.adapter,
                store_id=ref.store_id,
                native_id=ref.native_id,
                sub_id=ref.sub_id,
                surface=ref.surface or ref.adapter,
                publish_mode="manual" if ref.adapter == "t3" else "auto",
            )
        else:
            cid = conversation_id
            if self.state.get_conversation_for_source(ref.source_key) != cid:
                self.state.bind_source_alias(
                    cid,
                    ref.source_key,
                    adapter=ref.adapter,
                    store_id=ref.store_id,
                    native_id=ref.native_id,
                    sub_id=ref.sub_id,
                    surface=ref.surface or ref.adapter,
                )
        if native:
            self._link_identities(cid, native)
        conv = self.state.get_conversation(cid) or {}
        refs = dict(conv.get("metadata", {}).get("source_refs") or {})
        if not ref.metadata.get("restricted"):
            refs[ref.source_key] = self._ref_to_dict(ref)
            self.state.update_metadata(cid, source_refs=refs)
        return cid

    def resolve_conversation(self, conversation_ref: str) -> str:
        """Accept a conversation id, ``thread:<t3 id>``, a raw T3 thread id, a share id or a source key."""
        ref = (conversation_ref or "").strip()
        if not ref:
            raise ServiceError("conversation_ref_required")
        if ref.startswith("c_") and self.state.is_known(ref):
            return ref
        by_share = self.state.get_conversation_by_share(ref)
        if by_share:
            return by_share
        by_key = self.state.get_conversation_for_source(ref)
        if by_key:
            return by_key
        thread_id = ref[len("thread:") :] if ref.startswith("thread:") else ref
        if not ref.startswith("thread:") and not self._t3_on():
            # Zero ~/.t3 access while no project enables T3 (PRD §1.3 #5): a bare reference that is no known
            # conversation, share or source is simply not found. Only an explicit ``thread:<id>`` is a T3 request.
            raise ServiceError("conversation_not_found", "no such conversation, share or source")
        # An explicit ``thread:<id>`` still needs T3 enabled on a project or the per-command opt-in.
        self._require_t3()
        try:
            sref = self.adapter("t3").ref_for_thread(thread_id)
        except sqlite3.Error as exc:
            raise ServiceError("t3_unavailable", "the T3 database cannot be read", retryable=True) from exc
        if sref is None:
            raise ServiceError("conversation_not_found", "no such conversation, share or T3 thread")
        return self._bind_ref(sref)

    def _resolve_to_stop(self, conversation_ref: str) -> str:
        """Like :meth:`resolve_conversation`, but stopping a known thread also works while T3 cannot be read."""
        try:
            return self.resolve_conversation(conversation_ref)
        except ServiceError:
            known = self.state.conversations_for_native_id(self._thread_id(conversation_ref), adapter="t3")
            if len(known) == 1:
                return known[0]
            raise

    # ------------------------------------------------------- thread consent

    @staticmethod
    def _thread_id(conversation_ref: str) -> str:
        return (conversation_ref or "").strip().removeprefix("thread:")

    def _t3_roots(self, cid: str) -> dict[str, str]:
        """``{source_key: thread_id}`` of the T3 threads in a conversation that each need their own consent."""
        rows = [a for a in self.state.list_source_aliases(cid) if a["adapter"] == "t3"]
        if not rows:
            return {}
        # The same thread may be known under an older store path as well: the current identity wins.
        rows.sort(key=lambda a: a["source_key"] == self.adapter("t3").source_key_for(a["native_id"]))
        keys = {a["native_id"]: a["source_key"] for a in rows}

        def lineage(thread_id: str) -> dict[str, Any] | None:
            try:
                return self.adapter("t3").thread_lineage(thread_id)
            except sqlite3.Error:
                return None

        return {keys[tid]: tid for tid in independent_roots(keys, lineage)}

    def _target_root(self, conversation_ref: str, cid: str) -> str | None:
        """Source key of the T3 thread a request is about: the named one, or the only one there is.

        ``None`` for a side chat or subagent that travels with another thread: it never stands for that thread.
        """
        roots = self._t3_roots(cid)
        ref, thread_id = (conversation_ref or "").strip(), self._thread_id(conversation_ref)
        for a in self.state.list_source_aliases(cid):
            if a["adapter"] == "t3" and (a["native_id"] == thread_id or a["source_key"] == ref):
                return next((key for key, tid in roots.items() if tid == a["native_id"]), None)
        return next(iter(roots)) if len(roots) == 1 else None

    def _thread_project(
        self, cid: str, refs: list[SourceRef] | None = None, project_slug: str | None = None
    ) -> ProjectBinding | None:
        conv = self.state.get_conversation(cid) or {}
        refs = self._source_refs(cid) if refs is None else refs
        pid = next((r.project_id for r in refs if r.adapter == "t3"), None)
        return project_for_thread(self.config, project_slug or conv.get("binding_slug"), pid)

    def _locked_roots(self, cid: str, project: ProjectBinding | None) -> list[str]:
        return [
            key for key in self._t3_roots(cid) if not grant_is_valid(self.state.get_thread_grant(key), cid, project)
        ]

    def _authorize(
        self, cid: str, project: ProjectBinding | None, *, explicit: bool, target: str | None
    ) -> tuple[str, dict[str, Any]] | None:
        """Why this request may not publish the conversation's T3 threads (code, data), or ``None``.

        An explicit push is the consent for the thread it names, and only for that one.
        """
        roots = self._t3_roots(cid)
        if not roots:
            return None
        locked = self._locked_roots(cid, project)
        missing = [key for key in locked if not (explicit and (key == target or len(roots) == 1))]
        if len(roots) > 1 and missing:
            return "merged_thread_locked", {"locked_root_count": len(missing)}
        if missing:
            return "thread_locked", {}
        if not explicit and (self.state.get_conversation(cid) or {}).get("publish_mode") != "follow":
            return "manual_publish_mode", {}
        return None

    def _baseline(self, cid: str) -> str | None:
        """Content up to here is published or was there before the thread was unlocked."""
        stamps = [(self.state.get_thread_grant(key) or {}).get("baseline_at") for key in self._t3_roots(cid)]
        return max((s for s in stamps if parse_iso(s)), key=parse_iso, default=None)

    def _tracker(self, cid: str, project: ProjectBinding | None) -> AttachmentTracker:
        work_dir = ((self.state.get_conversation(cid) or {}).get("metadata") or {}).get("work_dir")
        if project is not None and work_dir:
            project = replace(project, allowed_roots=[*project.allowed_roots, work_dir])
        from team_git.adapters.registry import t3_enabled
        from team_git.config import effective_antigravity_roots

        antigravity_roots: list[str] | None = None
        if "antigravity" in self.enabled_sources():
            try:  # canonical paths of every usable store (and the ACP store only when opted in)
                usable = [str(r.path) for r in self.adapter("antigravity").resolve_roots()[0]]
            except Exception:
                usable = []  # roots that cannot be resolved provide no managed artifacts (fail-closed)
            canonical = {path_key(u) for u in usable}
            # A configured spelling is kept only when it resolves to a usable store: roots that resolve_roots()
            # rejected (relative, store_id collision) never provide managed artifacts.
            raw = [
                r
                for r in effective_antigravity_roots(self.config)
                if os.path.isabs(r) and path_key(os.path.realpath(r)) in canonical
            ]
            antigravity_roots = list(dict.fromkeys([*raw, *usable]))
        return AttachmentTracker(
            t3_data_dir=self.config.t3_data_dir if t3_enabled(self.config) else None,
            project=project,
            antigravity_roots=antigravity_roots,
        )

    def _selected(self, merged: dict[str, Any], turn_range: tuple[int, int] | None) -> tuple[list[Any], ...]:
        """``(events, raw events, streams, tasks, attachments)`` of the whole conversation or of the chosen turns."""
        events, raws = list(merged["events"]), list(merged["raw_events"])
        streams, tasks, attachments = list(merged["streams"]), list(merged["tasks"]), list(merged["attachments"])
        if turn_range is not None:
            events, raws, streams, tasks = self._slice_turns(events, raws, streams, tasks, turn_range)
            # Only files referenced by the selected turns travel with them (S02).
            kept = {r.source_event_key for r in raws}
            kept_refs = {
                str(fr.get("ref_id"))
                for e in [*events, *raws]
                if isinstance(fr := e.file_ref, dict) and fr.get("ref_id")
            }
            attachments = [a for a in attachments if (a.message_key and a.message_key in kept) or a.ref_id in kept_refs]
        return events, raws, streams, tasks, attachments

    def _content_now(
        self, cid: str, turn_range: tuple[int, int] | None, project: ProjectBinding | None = None
    ) -> dict[str, Any]:
        """What the user sees right now: time of the newest message, digest of the selected ones, hashes of their files.

        ``None`` is what cannot be told; the publish itself reports what is wrong with the source.
        """
        out: dict[str, Any] = {"content_until": None, "content_digest": None, "content_files": None}
        try:
            merged, batches = self._collect(cid)
        except Exception:
            return out
        out["content_until"] = _latest_at(e for b in batches for e in b.events)
        if merged.get("status") == "merged":
            events, *_, attachments = self._selected(merged, turn_range)
            out["content_digest"] = _content_digest(events)
            try:
                out["content_files"] = _file_hashes(self._tracker(cid, project).track(attachments)[0])
            except Exception:  # fails closed: ``None`` matches nothing
                return out
        return out

    @staticmethod
    def _content_changed(meta: dict[str, Any], events: list[EventRecord]) -> bool:
        """Is this something else than what the user saw when they made the request? (See also ``content_files``.)

        No digest (it could not be read, or an older version made the request): nothing proves it is the same.
        """
        return bool(meta.get("content_digest") != _content_digest(events))

    @staticmethod
    def _files_changed(meta: dict[str, Any], files: dict[str, str]) -> bool:
        """Are these other files than the user saw when they made the request? ``None``: that could not be read."""
        return bool(meta.get("content_files") != files)

    def _generations(self, cid: str) -> dict[str, int]:
        return {
            key: int((self.state.get_thread_grant(key) or {}).get("generation") or 0) for key in self._t3_roots(cid)
        }

    def _generation_stale(self, target: str | None, expected: Any, *, auto: bool) -> bool:
        if expected is None:
            return False
        grant = (self.state.get_thread_grant(target) if target else None) or {}
        if int(grant.get("revoked_generation") or 0) > int(expected):
            return True
        return auto and (not grant.get("active") or int(grant.get("generation") or 0) != int(expected))

    def _request_meta(self, request_id: str) -> dict[str, Any]:
        meta = self.state.get_sync_status(f"request_meta:{request_id}")
        return meta if isinstance(meta, dict) else {}

    def thread_status(self, thread_id: str) -> dict[str, Any] | None:
        """Fresh ``ThreadStatusPayload`` from the same read-only code as ``team-git thread-status``."""
        if not self.t3_allowed():
            return None
        try:
            return thread_status(self.config, thread_id, trust_worktrees=self.trust_t3_managed_worktrees)
        except Exception:  # a finished publish must never be reported as failed because of its status
            return None

    def _t3_on(self) -> bool:
        """Is T3 enabled on any project? Otherwise nothing under ``~/.t3`` may be touched (PRD §1.3 #5)."""
        from team_git.adapters.registry import t3_enabled

        return t3_enabled(self.config)

    def t3_allowed(self) -> bool:
        """May this command read T3? Only when a project enables it or the command carries ``--include-t3``."""
        return self.include_t3 or self._t3_on()

    def _require_t3(self) -> None:
        """Refuse any T3 lookup before touching the filesystem unless :meth:`t3_allowed` (PRD §1.3 #5)."""
        if not self.t3_allowed():
            raise ServiceError(
                "t3_not_enabled", "no project enables T3: pass --include-t3 to look up a T3 thread for this command"
            )

    def _with_thread_status(self, env: ResponseEnvelope, conversation_ref: str) -> ResponseEnvelope:
        """T3 is read only for an explicit ``thread:`` request or a conversation that has T3 threads."""
        if not self.t3_allowed():
            return env  # nothing under ~/.t3 without T3 enabled or the per-command opt-in (PRD §1.3 #5)
        thread_id = self._thread_id(conversation_ref)
        cid = env.data.get("split_from_conversation_id") or env.data.get("conversation_id")
        if cid:
            root = self._target_root(conversation_ref, cid)
            known = {a["native_id"] for a in self.state.list_source_aliases(cid) if a["adapter"] == "t3"}
            thread_id = thread_id if thread_id in known else self._t3_roots(cid).get(root or "", "")
        elif not conversation_ref.strip().startswith("thread:"):
            return env
        return replace(env, data={**env.data, "thread_status": self.thread_status(thread_id)}) if thread_id else env

    def unlock_thread(self, conversation_ref: str, *, via: str = "unlock") -> ResponseEnvelope:
        """Allow one T3 thread to be shared. Permission only: what is already in it is not sent by this.

        A user command: never offered through MCP. Unlocking an unlocked thread changes nothing, so it neither skips
        content that is still waiting for its automatic publish nor invalidates a running cooldown.
        """
        if via not in ("unlock", "resume"):
            return err("invalid_argument", "via must be unlock or resume")
        try:
            cid = self.resolve_conversation(conversation_ref)
            target = self._target_root(conversation_ref, cid)
            if target is None:
                return err("not_a_t3_thread", "only a T3 main thread can be unlocked")
            if self.state.is_private(cid):
                return self._with_thread_status(
                    held("conversation_private", {"conversation_id": cid}), conversation_ref
                )
            ref = self.adapter("t3").ref_for_thread(self._t3_roots(cid)[target])
        except sqlite3.Error:
            return err("t3_unavailable", retryable=True)
        except ServiceError as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        if ref is None or ref.metadata.get("restricted"):
            return err("thread_not_found")
        if (self.state.get_conversation(cid) or {}).get("publish_mode") == "paused":
            return self._with_thread_status(held("paused", {"conversation_id": cid}), conversation_ref)
        decision = self._scope(cid, [ref], explicit=True)
        project = self._thread_project(cid, [ref])
        if decision.verdict != "allow" or project is None:
            code = decision.reason.split(":", 1)[0]
            return self._with_thread_status(held(code, {"conversation_id": cid}), conversation_ref)
        with self.state.transaction():
            if self.state.is_private(cid):  # marked by another process since
                return held("conversation_private", {"conversation_id": cid})
            follow = (self.state.get_conversation(cid) or {}).get("publish_mode") == "follow"
            changed = target in self._locked_roots(cid, project) or not (follow or self._locked_roots(cid, project))
            if changed:
                self._grant(cid, target, ref, project, baseline_at=_iso_precise(self.now()), via=via)
        return self._with_thread_status(ok({"conversation_id": cid, "changed": changed}), conversation_ref)

    def _grant(
        self,
        cid: str,
        key: str,
        ref: SourceRef | None,
        project: ProjectBinding,
        *,
        baseline_at: str,
        via: str,
        request_generation: int | None = None,
    ) -> bool:
        """Call inside a transaction. The conversation follows once every thread merged into it is unlocked."""
        pid = ref.project_id if ref is not None and ref.project_id in project.t3_project_ids else None
        grant = self.state.grant_thread(
            key,
            cid,
            project_slug=project.slug,
            t3_project_id=pid,
            binding_epoch=project.enabled_at or "",
            baseline_at=baseline_at,
            via=via,
            request_generation=request_generation,
        )
        if grant is not None:
            self.state.set_publish_mode(cid, "manual" if self._locked_roots(cid, project) else "follow")
        return grant is not None

    def lock_thread(self, conversation_ref: str) -> ResponseEnvelope:
        """Withdraw the consent for one T3 thread at once, and stop everything queued or running for it."""
        try:
            cid = self._resolve_to_stop(conversation_ref)
        except ServiceError as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        target = self._target_root(conversation_ref, cid)
        if target is None:
            return err("not_a_t3_thread", "only a T3 main thread can be locked")
        with self.state.transaction():
            changed = self.state.revoke_thread(target, cid)
            if (self.state.get_conversation(cid) or {}).get("publish_mode") != "paused":  # private / withdrawn stays so
                self.state.set_publish_mode(cid, "manual")
            cancelled = self.state.cancel_conversation(cid, reason="thread_locked")
        data = {"conversation_id": cid, "changed": changed, "cancelled": cancelled}
        return self._with_thread_status(ok(data), conversation_ref)

    def _source_refs(self, conversation_id: str) -> list[SourceRef]:
        conv = self.state.get_conversation(conversation_id) or {}
        stored = conv.get("metadata", {}).get("source_refs") or {}
        out: list[SourceRef] = []
        for alias in self.state.list_source_aliases(conversation_id):
            if alias["status"] not in ("active", "source_unavailable"):
                continue
            if alias["adapter"] == "t3":
                fresh = self.adapter("t3").ref_for_thread(alias["native_id"])
                if fresh is not None:
                    out.append(fresh)
                    continue
            elif alias["adapter"] not in self.enabled_sources():
                continue  # linked identity of a disabled source: never read (V02)
            d = stored.get(alias["source_key"])
            if d:
                d = dict(d)
                d["metadata"] = {k: v for k, v in (d.get("metadata") or {}).items() if k in REF_METADATA_KEYS}
                out.append(SourceRef(**d))
        return out

    # ------------------------------------------------------------- reconcile

    def _reconcile_single(self, batch: SourceBatch, cid: str) -> dict[str, Any]:
        st = self.state
        sk = batch.ref.source_key
        sid_map = {
            s.local_stream_key: st.get_or_alloc_stream_id(cid, s.local_stream_key, s.kind) for s in batch.streams
        }
        events: list[EventRecord] = []
        raws: list[RawEvent] = []
        evt_map: dict[str, str] = {}
        for e in batch.events:
            sid = sid_map.get(e.local_stream_key)
            if sid is None:
                continue
            tid = st.get_or_alloc_turn_id(cid, sid, e.turn_key) if e.turn_key else None
            eid = st.get_or_alloc_event_id(cid, sk, e.source_event_key, stream_id=sid, turn_id=tid)
            evt_map[e.source_event_key] = eid
            events.append(
                EventRecord(
                    event_id=eid,
                    stream_id=sid,
                    ordinal=e.ordinal,
                    type=e.type,
                    turn_id=tid,
                    text=e.text,
                    file_ref=e.file_ref,
                    flags=list(e.flags),
                    created_at=e.created_at,
                )
            )
            raws.append(e)
        streams = [
            StreamRecord(
                stream_id=sid_map[s.local_stream_key],
                kind=s.kind,
                status=s.status,
                parent_stream_id=sid_map.get(s.parent_local_key) if s.parent_local_key else None,
                anchor_event_id=evt_map.get(s.anchor_source_event_key) if s.anchor_source_event_key else None,
                flags=list(s.flags),
                title=s.title or None,
            )
            for s in batch.streams
        ]
        tasks: list[TaskRecord] = []
        for t in batch.tasks:
            parent = sid_map.get(t.parent_local_stream_key)
            if parent is None:
                continue
            tid = st.get_or_alloc_turn_id(cid, parent, t.turn_key) if t.turn_key else None
            task_id = st.get_or_alloc_event_id(cid, sk, "task:" + t.local_task_key, stream_id=parent, turn_id=tid)
            tasks.append(
                TaskRecord(
                    task_id=task_id,
                    parent_stream_id=parent,
                    turn_id=tid,
                    child_stream_id=sid_map.get(t.child_local_stream_key) if t.child_local_stream_key else None,
                    origin=t.origin,
                    status=t.status,
                    title=t.title,
                )
            )
        return {
            "status": "merged",
            "reason": "",
            "streams": streams,
            "tasks": tasks,
            "events": events,
            "raw_events": raws,
            "attachments": list(batch.attachments),
            "surfaces": [batch.surface or batch.ref.surface or batch.ref.adapter],
            "completeness": batch.completeness,
            "adapter_versions": {batch.ref.adapter: batch.adapter_version},
            "cwds_observed": list(batch.cwds_observed),
            "has_unverified_origin": batch.has_unverified_origin,
            "source_unavailable": batch.source_unavailable,
            "forked_from_native": batch.forked_from_native,
            "warnings": list(batch.parse_warnings),
        }

    def _collect(self, cid: str) -> tuple[dict[str, Any], list[SourceBatch]]:
        refs = self._source_refs(cid)
        if not refs:
            raise ServiceError("source_unavailable", "no readable source for this conversation")
        from team_git.adapters.base import SourceFormatError

        batches: list[SourceBatch] = []
        for r in refs:
            a = self.adapter(r.adapter)
            try:
                probe = a.probe()
                if probe.health == "unsupported":
                    raise ServiceError("source_unsupported", f"{r.adapter} source schema unsupported")
                # Every revision is a complete snapshot: always read the full source (stable ids come from aliases).
                batches.append(a.read_delta(r, None))
            except SourceFormatError as exc:  # a changed / damaged source is held, never guessed at or crashed on
                code = str(exc).split(":", 1)[0].strip() or "source_format_error"
                raise ServiceError(code, code, retryable=code in RETRYABLE_SOURCE_CODES) from exc
        try:
            from team_git.reconcile import reconcile_batches  # Fable (CONTRACTS §2)
        except ImportError:
            reconcile_batches = None  # type: ignore[assignment]
        if reconcile_batches is not None:
            secret = self._hmac_secret()
            merged = reconcile_batches(batches, state=self.state, conversation_id=cid, hmac_secret=secret)
        elif len(batches) == 1:
            merged = self._reconcile_single(batches[0], cid)
        else:
            merged = {"status": "held", "reason": "reconcile_unavailable"}
        return merged, batches

    def _hmac_secret(self) -> bytes:
        p = self.data_dir / "keys" / "reconcile.hmac"
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            from team_git.config import atomic_write_bytes

            atomic_write_bytes(p, os.urandom(32))
        return p.read_bytes()

    # ------------------------------------------------------------- scope

    def _effective_config(self, cid: str, adapter: str, t3_project_id: str | None) -> LocalConfig:
        return effective_config(
            self.config,
            self.state.get_conversation(cid),
            adapter,
            t3_project_id,
            trust_worktrees=self.trust_t3_managed_worktrees,
        )

    def _contagion(self, cid: str, merged: dict[str, Any] | None, batches: list[SourceBatch]) -> Any:
        cited: set[str] = set()
        restricted: list[str] = []
        inherited: list[str] = []
        scoped_unknown = scoped_private = False
        for b in batches:
            if b.ref.adapter == "t3":
                from team_git.adapters.t3 import batch_cited_thread_ids, batch_restricted_refs

                cited.update(batch_cited_thread_ids(b))
                restricted.extend(r["thread_id"] for r in batch_restricted_refs(b))
            for e in b.events:
                cited.update(e.cited_thread_ids)
            parent = self._fork_parent_id(b.forked_from_native)
            if not parent and b.ref.adapter == "antigravity":
                # Antigravity records its lineage on the ref, not on the batch.
                parent = str((b.ref.metadata or {}).get("parent_native_id") or "") or None
            if parent and b.ref.adapter in NATIVE_FORK_ADAPTERS:
                # Native ids are only unique inside one store: the parent is looked up there and nowhere else.
                owner = self._store_scoped_owner(b.ref, parent)
                if owner is None:
                    scoped_unknown = True
                elif owner != cid and self.state.is_private(owner):
                    scoped_private = True
                continue
            if parent:
                if b.ref.adapter == "t3" and not self.state.conversations_for_native_id(parent):
                    # A T3 parent the adapter did not flag as restricted is made known (local metadata only), so
                    # its privacy can be tracked; restricted parents already make the batch unverified.
                    if not (b.forked_from_native or {}).get("restricted"):
                        pref = self.adapter("t3").ref_for_thread(parent)
                        if pref is not None and not pref.metadata.get("restricted"):
                            self._bind_ref(pref)
                inherited.append(parent)
        unverified = any(b.has_unverified_origin for b in batches) or bool((merged or {}).get("has_unverified_origin"))
        unverified = unverified or scoped_unknown
        res = check_privacy_contagion(
            self.state,
            cid,
            cited_thread_ids=sorted(cited),
            source_aliases=[a["source_key"] for a in self.state.list_source_aliases(cid)],
            # Unknown parents are passed through on purpose: check_privacy_contagion marks them unverified (B-01).
            inherited_from_thread_ids=sorted(set(inherited)),
            adapter_restricted_refs=restricted,
            adapter_unverified_origin=unverified,
        )
        if scoped_private:
            res.inherited_private = True
            res.reasons = sorted({*res.reasons, "inherited_private"})
        return res

    def _store_scoped_owner(self, ref: SourceRef, parent_native_id: str) -> str | None:
        """Conversation of ``parent_native_id`` in exactly the same ``(adapter, environment, store_id)`` as ``ref``."""
        key = SourceRef(
            adapter=ref.adapter, environment=ref.environment, store_id=ref.store_id, native_id=parent_native_id
        ).source_key
        return self.state.get_conversation_for_source(key)

    def _content_rules(self, project: ProjectBinding, registry: TeamRegistry) -> dict[str, Any]:
        """Everything the publish gate makes the content depend on, apart from the scanner and this version's rules."""
        from team_git.security.paths import IgnoreParseError, load_teamshareignore

        ignore: list[str] = []
        try:
            for root in project.allowed_roots:
                ignore.extend(load_teamshareignore(Path(root)))
        except IgnoreParseError as exc:
            raise ServiceError("teamshareignore_invalid") from exc
        return {
            "forbidden_terms": [*registry.forbidden_terms, *project.forbidden_terms],
            "max_file_bytes": registry.max_file_bytes,
            "max_bundle_bytes": registry.max_bundle_bytes,
            "binary_policy": project.binary_policy,
            "allowed_roots": list(project.allowed_roots),
            "tracked_files": list(project.tracked_files),
            "ignore": ignore,
        }

    @staticmethod
    def _fork_parent_id(ff: dict[str, Any] | None) -> str | None:
        """Parent identity across adapters: T3 ``thread_id``, Claude ``session_id`` / ``native_id``, Codex ids."""
        if not isinstance(ff, dict):
            return None
        for key in ("thread_id", "native_id", "session_id"):
            if ff.get(key):
                return str(ff[key])
        return None

    def _scope(
        self,
        cid: str,
        refs: list[SourceRef],
        *,
        cwds: list[str] | None = None,
        created_at: str | None = None,
        project_slug: str | None = None,
        contagion: Any = None,
        explicit: bool = False,
        explicit_publish_approved: bool = False,
    ) -> Any:
        """``explicit``: the user asked for exactly this conversation, which approves its history (not its content).

        ``explicit_publish_approved``: a one-shot triage approval of exactly this conversation. Without it a non-T3
        conversation is publishable only while it follows, or when the user explicitly pushes a conversation that was
        published before and is not waiting in triage (SEC-TRIAGE-01).
        """
        from team_git.models import ScopeDecision

        conv = self.state.get_conversation(cid) or {}
        primary = next((r for r in refs if r.adapter == "t3"), refs[0] if refs else None)
        adapter = primary.adapter if primary else "t3"
        t3_pid = primary.project_id if primary and primary.adapter == "t3" else None
        cfg = self._effective_config(cid, adapter, t3_pid)
        t3_refs = [r for r in refs if r.adapter == "t3"]
        if t3_refs:
            # C01: the age of a thread is when it was created. A new turn never makes an old thread "new", and an
            # unknown creation time stays unknown.
            born = [str(r.metadata.get("created_at") or "") for r in t3_refs]
            created_at = min(born, key=parse_iso) if all(parse_iso(b) for b in born) else None
        else:
            created_at = created_at or max((r.updated_at for r in refs if r.updated_at), default=None)
        kwargs = (
            contagion.as_scope_kwargs()
            if contagion is not None
            else {
                "is_private": self.state.is_private(cid),
                "inherited_private": False,
                "has_restricted_ref": False,
                # What discovery already knows (e.g. an Antigravity lineage it could not verify) is refused at once.
                "has_unverified_origin": any(bool(r.metadata.get("has_unverified_origin")) for r in refs),
            }
        )
        workspace_paths = list(dict.fromkeys(str(p) for r in refs for p in (r.metadata.get("workspace_paths") or [])))
        explicit_slug = project_slug or conv.get("binding_slug")
        publish_ok = explicit_publish_approved or (
            explicit and conv.get("share_id") is not None and not self._triage_pending(cid)
        )
        decision = resolve_scope(
            cfg,
            adapter=adapter,
            t3_project_id=t3_pid,
            cwds=cwds if cwds is not None else [r.cwd for r in refs if r.cwd],
            explicit_project_slug=explicit_slug,
            created_at=created_at,
            follow_approved=conv.get("publish_mode") == "follow"
            or bool(conv.get("metadata", {}).get("native_approved")),
            history_approved=explicit
            or (bool(t3_refs) and not self._locked_roots(cid, self._thread_project(cid, refs, project_slug))),
            explicit_publish_approved=publish_ok,
            workspace_paths=workspace_paths,
            **kwargs,
        )
        if (
            not explicit_slug
            and any(r.metadata.get("workspace_issues") for r in refs)
            and decision.verdict != "deny"
            and not decision.reason.startswith("forbidden_root")
        ):
            # An unreadable workspace URI next to valid ones never lets the valid ones attribute the conversation.
            return ScopeDecision(
                verdict="review", reason="workspace_unverified", needs_review=True, warnings=["workspace_unverified"]
            )
        return decision

    def _triage_pending(self, cid: str) -> bool:
        """Is this conversation still waiting for its triage decision?"""
        return any(i["conversation_id"] == cid for i in self.state.list_triage_items(status="pending"))

    # ------------------------------------------------------------------ stage

    def stage(
        self,
        conversation_ref: str,
        trigger: str = "manual",
        actor: str = "user",
        *,
        project_slug: str | None = None,
        now: bool = False,
        turn_range: str | tuple[int, int] | None = None,
        confirmed_binary_paths: Iterable[str] | None = None,
        request_id: str | None = None,
        unlock: bool = False,
        expect_generation: int | None = None,
        one_shot_approved: bool = False,
    ) -> ResponseEnvelope:
        """Unified publish entry. MCP can only queue or hold; only a user actor may skip the cooldown.

        ``unlock`` turns an explicit push of a whole T3 thread into lasting consent, but only in the moment it is
        published. ``expect_generation`` holds the request (``grant_stale``) if the thread was locked since.
        ``one_shot_approved`` (internal: ``approve_triage``) authorizes exactly this conversation and this content
        once; it is never inherited by a split-off fork and never becomes a lasting approval.
        """
        if actor == "mcp" or not is_user_explicit(actor, trigger):
            one_shot_approved = False
        try:
            env = self._stage(
                conversation_ref,
                trigger,
                actor,
                project_slug=project_slug,
                now=now,
                turn_range=turn_range,
                confirmed_binary_paths=confirmed_binary_paths,
                request_id=request_id,
                unlock=unlock,
                expect_generation=expect_generation,
                one_shot_approved=one_shot_approved,
            )
        except ServiceError as exc:
            if exc.code != "t3_not_enabled":
                raise
            # A conversation with T3 threads whose consent cannot be checked without reading T3: refused, nothing read.
            return err(exc.code, str(exc), request_id=request_id)
        if actor == "mcp":  # a model learns neither about locks nor about unregistered projects
            return env
        flags = {k: bool(env.data.get(k)) for k in ("pushed", "unchanged")}
        flags["has_remote"] = self._has_remote()
        env = replace(env, data={**env.data, **flags, "offline_discarded": self._offline_discarded()})
        return self._with_thread_status(env, conversation_ref)

    def _stage(
        self,
        conversation_ref: str,
        trigger: str,
        actor: str,
        *,
        project_slug: str | None,
        now: bool,
        turn_range: str | tuple[int, int] | None,
        confirmed_binary_paths: Iterable[str] | None,
        request_id: str | None,
        unlock: bool,
        expect_generation: int | None,
        one_shot_approved: bool = False,
    ) -> ResponseEnvelope:
        try:
            cid = self.resolve_conversation(conversation_ref)
            rng = parse_turn_range(turn_range)
        except ServiceError as exc:
            return err(exc.code, str(exc), request_id=request_id, retryable=exc.retryable)
        explicit = is_user_explicit(actor, trigger)
        target = self._target_root(conversation_ref, cid)
        generations = self._generations(cid)  # as of this request: a lock from here on stops it
        grant_intent = unlock and explicit and rng is None
        asked: dict[str, Any] | None = None  # set when an earlier request is continued: what the user saw then
        if request_id:
            existing = self.state.get_publish_request(request_id)
            done = self.state.get_sync_status(f"request:{request_id}")
            if actor == "mcp" and (existing or done):
                env = self._request_envelope(existing) if existing else None
                if env is not None and env.status in ("queued", "held"):
                    return env
                # MCP can never report (or trigger) a publish, even when replaying a user's request id.
                return held("mcp_cannot_publish", {"conversation_id": cid}, request_id=request_id)
            confirmed_binary_paths = sorted(confirmed_binary_paths or [])
            if existing:
                # L-06: a user confirming binary files for a held / confirm_required request re-runs the gate. So does a
                # user approving what MCP asked for, and repeating a request whose process died ("pending").
                status = existing.get("status")
                rerun = (
                    actor in USER_ACTORS
                    and now
                    and existing.get("conversation_id") == cid
                    and (
                        (status in ("held", "confirm_required") and bool(confirmed_binary_paths))
                        or (status == "held" and existing.get("held_reason") == MCP_APPROVAL)
                        or status == "pending"
                    )
                )
                if not rerun:
                    return self._request_envelope(existing)
                self.state.take_over_publish(request_id, actor=actor, trigger=trigger)
                prev_meta = self.state.get_sync_status(f"request_meta:{request_id}")
                if not isinstance(prev_meta, dict):
                    # The original selection cannot be confirmed: never silently widen to the whole conversation.
                    return held("request_meta_missing", {"conversation_id": cid}, request_id=request_id)
                # Repeating a request continues what was asked for then. Confirming a file never widens it to an unlock.
                grant_intent = bool(prev_meta.get("grant_intent"))
                # A one-shot approval continues only for the conversation it was given for (content checked later).
                one_shot_approved = (
                    bool(prev_meta.get("one_shot_approved"))
                    and prev_meta.get("one_shot_conversation_id") == cid
                    # ... and only for the project it was given for (PRD §5.3)
                    and prev_meta.get("one_shot_project_slug")
                    == (project_slug or (self.state.get_conversation(cid) or {}).get("binding_slug"))
                )
                generations = prev_meta.get("generations") or generations
                by_model = existing.get("actor") == "mcp" or existing.get("held_reason") == MCP_APPROVAL
                if "content_until" in prev_meta or not by_model:  # else approving it is the user's first request
                    asked = {k: v for k, v in prev_meta.items() if k.startswith("content_")}
                    asked["content_until"] = asked.get("content_until") or existing.get("created_at")
                prev_rng = parse_turn_range(tuple(prev_meta["turn_range"])) if prev_meta.get("turn_range") else None
                if rng is None:
                    rng = prev_rng
                elif rng != prev_rng:
                    return held("turn_range_mismatch", {"conversation_id": cid}, request_id=request_id)
            elif done and done.get("status") == "published":
                return ok(done, status="published", request_id=request_id)
        if self.state.is_private(cid):
            return held("private", {"conversation_id": cid}, request_id=request_id)
        conv = self.state.get_conversation(cid) or {}
        # Paused / withdrawn conversations are checked BEFORE any state mutation: a selective publish must never
        # rewrite "paused" into "manual" and thereby un-pause an unshared conversation.
        if conv.get("publish_mode") == "paused" or (
            conv.get("share_id") and self.state.is_withdrawn(conv["share_id"], branch=self.branch)
        ):
            return held("publishing_paused", {"conversation_id": cid}, request_id=request_id)
        if actor != "mcp" and self._generation_stale(target, expect_generation, auto=not explicit):
            return held("grant_stale", {"conversation_id": cid}, request_id=request_id)
        if project_slug:
            if self.config.get_project(project_slug) is None:
                return err("unknown_project", request_id=request_id)
            if actor in USER_ACTORS:
                self.state.set_binding(cid, project_slug)
        if rng is not None and actor in USER_ACTORS:
            self.state.set_publish_mode(cid, "manual")  # selective publish never re-enables whole-thread auto

        refs = self._source_refs(cid)
        # What a model asks for waits for the user's own push, which will approve the history.
        pre = self._scope(
            cid,
            refs,
            project_slug=project_slug,
            explicit=explicit or actor == "mcp",
            explicit_publish_approved=one_shot_approved and actor != "mcp",
        )
        meta: dict[str, Any] = {
            "turn_range": list(rng) if rng else None,
            "confirmed_binary_paths": sorted(confirmed_binary_paths or []),
        }
        if pre.verdict == "deny":
            return held(pre.reason, {"conversation_id": cid}, request_id=request_id)
        if actor != "mcp":
            project = self._thread_project(cid, refs, project_slug)
            if project is not None and (stop := self._authorize(cid, project, explicit=explicit, target=target)):
                return held(stop[0], {"conversation_id": cid, **stop[1]}, request_id=request_id)
            content: dict[str, Any] = {"content_until": None}
            if generations or explicit:
                # An explicit request is bound to exactly what the user saw now (messages and file bytes).
                seen = self._content_now(cid, rng, project)
                if generations and not explicit and project is not None and seen["content_until"] is not None:
                    if not _is_after(seen["content_until"], self._baseline(cid)):  # e.g. only the title changed
                        return held("no_new_content", {"conversation_id": cid}, request_id=request_id)
                content = asked or seen
            meta.update(
                actor=actor,
                trigger=trigger,
                target=target,
                generations=generations,
                request_generation=generations.get(target or "", 0),
                **content,
                grant_intent=grant_intent,
                expect_generation=expect_generation,
                one_shot_approved=bool(one_shot_approved),
                one_shot_conversation_id=cid if one_shot_approved else None,
                one_shot_project_slug=(project_slug or conv.get("binding_slug")) if one_shot_approved else None,
            )
        if actor == "mcp" or not now or actor not in USER_ACTORS:
            # MCP / model / scheduler: queue (cooldown) or hold. Never push from here.
            project = self.config.get_project(pre.project_slug) if pre.project_slug else None
            if pre.verdict != "allow":
                if actor == "mcp" and request_id is None:
                    same = next(
                        (
                            i
                            for i in self.state.list_publish_queue(conversation_id=cid)
                            if i["status"] == "held"
                            and i["actor"] == "mcp"
                            and i["held_reason"] == pre.reason
                            and self.state.get_sync_status(f"request_meta:{i['request_id']}") == meta
                        ),
                        None,
                    )
                    if same is not None:
                        return self._request_envelope(same)
                item = self._enqueue(
                    meta,
                    cid,
                    project_slug=pre.project_slug,
                    trigger=trigger,
                    actor=actor,
                    request_id=request_id,
                    status="held",
                    held_reason=pre.reason,
                )
                env = self._request_envelope(item)
                if actor in USER_ACTORS and pre.reason == "unregistered_t3_project":
                    candidate = self._unregistered_t3_project_payload(refs)
                    if candidate is not None:
                        env = replace(env, data={**env.data, "project_candidate": candidate})
                return env
            if actor == "mcp":
                return self._stage_for_approval(
                    cid, pre.project_slug, trigger=trigger, request_id=request_id, meta=meta
                )
            cooldown = project.cooldown_seconds if project else DEFAULT_COOLDOWN_SECONDS
            item = self._enqueue(
                meta,
                cid,
                project_slug=pre.project_slug,
                trigger=trigger,
                actor=actor,
                execute_after=_iso(self.now() + timedelta(seconds=cooldown)),
                request_id=request_id,
            )
            return self._request_envelope(item)
        rid = request_id or new_opaque_id("rq")
        self._save_request_meta(rid, meta)  # a later confirm-retry restores exactly this selection (L-06)
        return self._publish(
            cid,
            request_id=rid,
            trigger=trigger,
            actor=actor,
            project_slug=project_slug,
            turn_range=rng,
            confirmed_binary_paths=set(confirmed_binary_paths or []),
            auto=trigger in AUTO_TRIGGERS,
            retry=asked is not None,
        )

    def _stage_for_approval(
        self, cid: str, project_slug: str | None, *, trigger: str, request_id: str | None, meta: dict[str, Any]
    ) -> ResponseEnvelope:
        """A model's request waits for the user: it is never due, and never touches an item somebody else queued."""
        rows = self.state.list_publish_queue(conversation_id=cid)
        other = next((i for i in rows if i["status"] == "queued" and i["actor"] != "mcp"), None)
        if other is not None:
            code = "already_queued_by_user" if other["actor"] in USER_ACTORS else "already_queued"
            return held(
                code,
                {
                    "conversation_id": cid,
                    "queued_request_id": other["request_id"],
                    "actor": other["actor"],
                    "execute_after": other["execute_after"],
                },
                request_id=request_id,
            )
        if request_id is None:  # asking again does not pile up identical requests
            same = next(
                (
                    i
                    for i in rows
                    if i["status"] == "held"
                    and i["held_reason"] == MCP_APPROVAL
                    and self.state.get_sync_status(f"request_meta:{i['request_id']}") == meta
                ),
                None,
            )
            if same is not None:
                return self._request_envelope(same)
        item = self._enqueue(
            meta,
            cid,
            project_slug=project_slug,
            trigger=trigger,
            actor="mcp",
            request_id=request_id,
            status="held",
            held_reason=MCP_APPROVAL,
        )
        return self._request_envelope(item)

    def _enqueue(self, meta: dict[str, Any], cid: str, **item: Any) -> dict[str, Any]:
        """A queue row and what it selects, both or neither: a row alone would read as the whole conversation."""
        with self.state.transaction():
            row = self.state.enqueue_publish(cid, **item)
            self._save_request_meta(row["request_id"], meta)
        return row

    def _save_request_meta(self, request_id: str, meta: dict[str, Any]) -> None:
        self.state.set_sync_status(f"request_meta:{request_id}", meta)

    def _request_envelope(self, item: dict[str, Any]) -> ResponseEnvelope:
        data = {k: item.get(k) for k in ("conversation_id", "project_slug", "trigger", "actor", "execute_after")}
        status = item.get("status")
        rid = item.get("request_id")
        if status == "queued":
            return ok(data, status="queued", request_id=rid)
        if status == "published":
            done = self.state.get_sync_status(f"request:{rid}") or {}
            return ok({**data, **done}, status="published", request_id=rid)
        if status in ("held", "confirm_required"):
            data["pending_confirm_files"] = item.get("pending_confirm") or []
            return held(item.get("held_reason") or status, data, request_id=rid)
        if status == "cancelled":
            return held(item.get("held_reason") or "cancelled", data, request_id=rid)
        return ok(data, status="queued", request_id=rid)

    def cancel_queued(self, request_or_conversation: str) -> ResponseEnvelope:
        """Undo inside the cooldown window (by request id or conversation ref).

        Background discovery leaves the conversation alone until it changes again.
        """
        if item := self.state.get_publish_request(request_or_conversation):
            done = self.state.cancel_publish(request_or_conversation)
            if done:
                self._mark_undone(item["conversation_id"])
            row = self.state.get_publish_request(request_or_conversation) or item
            return ok(
                {"cancelled": int(done), "already_sent": not done and row["status"] == "published"},
                request_id=request_or_conversation,
            )
        try:
            cid = self._resolve_to_stop(request_or_conversation)
        except ServiceError as exc:
            return err(exc.code)
        n = self.state.cancel_conversation(cid)
        rows = self.state.list_publish_queue(conversation_id=cid)
        self._mark_undone(cid)
        return ok({"cancelled": n, "already_sent": not n and bool(rows) and rows[-1]["status"] == "published"})

    def _mark_undone(self, cid: str) -> None:
        try:
            refs = self._source_refs(cid)
        except Exception:  # an unreadable source must not make the undo itself fail
            return
        for ref in refs:
            self.state.set_sync_status(f"discovered:{ref.source_key}", {"updated_at": ref.updated_at, "undone": True})

    def queue_status(self, conversation_ref: str | None = None) -> ResponseEnvelope:
        cid = None
        if conversation_ref:
            try:
                cid = self.resolve_conversation(conversation_ref)
            except ServiceError as exc:
                return err(exc.code)
        items = [
            {
                k: i.get(k)
                for k in (
                    "request_id",
                    "conversation_id",
                    "status",
                    "execute_after",
                    "held_reason",
                    "pending_confirm",
                    "trigger",
                    "actor",
                )
            }
            for i in self.state.list_publish_queue(conversation_id=cid)
            if i["status"] in ("queued", "held", "confirm_required")
        ]
        return ok({"items": items, "now": _iso(self.now())})

    def process_due(self) -> ResponseEnvelope:
        """Run cooldown-expired queue items through the full pipeline (scheduler / plugin timer)."""
        results = []
        for due in self.state.list_publish_queue(status="queued", due_before=_iso(self.now())):
            rid = due["request_id"]
            try:
                env = self._process_item(rid)
            except Exception as exc:  # one broken item must not starve the ones behind it (F6)
                env = self._retry_later(rid, type(exc).__name__, limited=True)
            results.append({"request_id": rid, "status": env.status, "error_code": env.error_code})
        return ok({"processed": results})

    def _process_item(self, rid: str) -> ResponseEnvelope:
        item = self.state.get_publish_request(rid) or {}
        if item.get("status") == "cancelled":  # undone since the batch was listed
            return held("cancelled", request_id=rid)
        if item.get("status") != "queued":
            return self._request_envelope(item)
        if item["actor"] == "mcp":  # queued by an older version; only the user can release it
            self.state.update_publish_status(rid, "held", held_reason=MCP_APPROVAL)
            return held(MCP_APPROVAL, request_id=rid)
        meta = self.state.get_sync_status(f"request_meta:{rid}")
        if not isinstance(meta, dict):
            if is_user_explicit(item["actor"], item["trigger"]):  # what was selected is unknown: never widen it
                self.state.update_publish_status(rid, "held", held_reason="request_meta_missing")
                return held("request_meta_missing", request_id=rid)
            meta = {}
        env = self._publish(
            item["conversation_id"],
            request_id=rid,
            trigger=item["trigger"] or "cooldown",
            actor=item["actor"] or "scheduler",
            project_slug=None,
            turn_range=tuple(meta["turn_range"]) if meta.get("turn_range") else None,  # type: ignore[arg-type]
            confirmed_binary_paths=set(meta.get("confirmed_binary_paths") or []),
            auto=item["trigger"] in AUTO_TRIGGERS or item["actor"] not in USER_ACTORS,
            retry=True,
        )
        if env.status == "held" and env.retryable:
            # A missing scanner may stay missing for days and is retried for as long as it takes; still fail-closed.
            return self._retry_later(rid, env.error_code or "retry", limited=not env.data.get("scanner_unavailable"))
        return env

    def _retry_later(self, rid: str, code: str, *, limited: bool) -> ResponseEnvelope:
        """Requeue with exponential backoff; ``limited`` failures end up ``held`` after ``MAX_FAILED_ATTEMPTS``."""
        try:
            n = int(self.state.get_sync_status(f"attempts:{rid}") or 0) + 1
            self.state.set_sync_status(f"attempts:{rid}", n)
            if limited and n >= MAX_FAILED_ATTEMPTS:
                self.state.update_publish_status(rid, "held", held_reason="attempts_exhausted")
                return held("attempts_exhausted", {"last_error": code}, request_id=rid)
            delay = min(RETRY_BACKOFF_SECONDS * 2 ** min(n - 1, 10), MAX_RETRY_BACKOFF_SECONDS)
            at = _iso(self.now() + timedelta(seconds=delay))
            if not self.state.requeue_publish(rid, execute_after=at, reason=code):
                return self._request_envelope(self.state.get_publish_request(rid) or {})
        except Exception:  # the state database itself is failing: report and carry on
            return err(code, request_id=rid, retryable=True)
        return ResponseEnvelope(
            status="queued", data={"execute_after": at}, error_code=code, retryable=True, request_id=rid
        )

    # --------------------------------------------------------------- publish

    def _publish(
        self,
        cid: str,
        *,
        request_id: str,
        trigger: str,
        actor: str,
        project_slug: str | None,
        turn_range: tuple[int, int] | None,
        confirmed_binary_paths: set[str],
        auto: bool,
        retry: bool = False,
    ) -> ResponseEnvelope:
        """``retry``: this runs later than it was asked for (from the queue, after a confirmation or a crash)."""
        from team_git.git_sync.plumbing import GitSyncError, repo_lock

        if actor == "mcp":  # defence in depth: never reachable via stage(), refuse anyway
            return held("mcp_cannot_push", request_id=request_id)
        if not self.bare.exists():
            return err("not_initialized", "run team-git init first", request_id=request_id)
        if self.state.get_publish_request(request_id) is None:
            self.state.enqueue_publish(
                cid, project_slug=project_slug, trigger=trigger, actor=actor, request_id=request_id, status="pending"
            )

        def hold(
            code: str, data: dict[str, Any] | None = None, *, pending: list[str] | None = None, retryable: bool = False
        ) -> ResponseEnvelope:
            self.state.update_publish_status(
                request_id, "confirm_required" if pending else "held", held_reason=code, pending_confirm=pending
            )  # never undoes a cancel
            if code == "gate_held":
                data = {"blocked_files": [], **(data or {})}
            return held(
                code,
                {"conversation_id": cid, **(data or {}), **({"pending_confirm_files": pending} if pending else {})},
                request_id=request_id,
                retryable=retryable,
            )

        try:
            with repo_lock(self.bare, "publish"):
                row = self.state.get_publish_request(request_id) or {}
                if row.get("status") == "published":  # another process finished it while we waited for the lock
                    return self._request_envelope(row)
                return self._publish_locked(
                    cid,
                    request_id=request_id,
                    trigger=trigger,
                    actor=actor,
                    project_slug=project_slug,
                    turn_range=turn_range,
                    confirmed=confirmed_binary_paths,
                    auto=auto,
                    retry=retry,
                    hold=hold,
                )
        except ServiceError as exc:
            return hold(exc.code, retryable=exc.retryable)
        except GitSyncError as exc:
            # Divergence and lineage errors can heal at the next reconciliation with the remote.
            return hold(exc.code, retryable=exc.retryable or exc.code in ("branch_diverged", "lineage_mismatch"))
        except StateError as exc:
            return hold("state_error", {"message": str(exc)})

    def _stop_reason(self, cid: str, request_id: str) -> str | None:
        """A user decision made while this request was running: private, paused, locked or cancelled (C08 / C09 / F5)."""
        if self.state.is_private(cid):
            return "private"
        if (self.state.get_conversation(cid) or {}).get("publish_mode") == "paused":
            return "publishing_paused"
        meta = self._request_meta(request_id)
        explicit = is_user_explicit(meta.get("actor"), meta.get("trigger"))
        if self._generation_stale(meta.get("target"), meta.get("expect_generation"), auto=not explicit):
            return "grant_stale"
        asked = meta.get("generations") or {}
        for key in self._t3_roots(cid):  # a request without a record (older version) predates every lock
            if int((self.state.get_thread_grant(key) or {}).get("revoked_generation") or 0) > int(asked.get(key) or 0):
                return "thread_locked"
        if (self.state.get_publish_request(request_id) or {}).get("status") == "cancelled":
            return "cancelled"
        return None

    def _publish_locked(
        self,
        cid: str,
        *,
        request_id: str,
        trigger: str,
        actor: str,
        project_slug: str | None,
        turn_range: tuple[int, int] | None,
        confirmed: set[str],
        auto: bool,
        hold: Callable[..., ResponseEnvelope],
        retry: bool = False,
        split_forks: bool = True,
        rebuilds: int = 0,
    ) -> ResponseEnvelope:
        from team_git.git_sync.plumbing import commit_revision_to_bare_repo, member_branch_ref, resolve_ref
        from team_git.security.gate import run_pre_push_gitleaks, run_publish_gate
        from team_git.security.signing import sign_manifest

        self._reload_projects()
        cfg = self.config
        # 1) privacy first (inside the lock: C08)
        if stop := self._stop_reason(cid, request_id):
            return hold(stop)
        conv = self.state.get_conversation(cid) or {}
        meta_req = self._request_meta(request_id)
        explicit = is_user_explicit(actor, trigger)
        target_root = meta_req.get("target")
        # One-shot triage approval: for this very conversation only (a split-off fork never carries it along).
        one_shot = (
            explicit
            and bool(meta_req.get("one_shot_approved"))
            and meta_req.get("one_shot_conversation_id") == cid
            and meta_req.get("one_shot_project_slug") == conv.get("binding_slug")
        )
        has_t3 = bool(self._t3_roots(cid))
        auto = auto or (has_t3 and not explicit)

        def drop(code: str, data: dict[str, Any] | None = None) -> ResponseEnvelope:
            """Automation that has nothing to send (or may not) leaves no item waiting for the user."""
            if auto:
                self.state.cancel_publish(request_id, reason=code)
            return hold(code, data)

        def rebuild(share_id: str, revision_id: str) -> ResponseEnvelope:
            """The user decided something while this was prepared: start over and judge everything again."""
            if rebuilds + 1 >= MAX_BRANCH_REBUILDS:
                push = {"ok": False, "status": "error", "error_code": "ref_race", "retryable": True}
                return self._push_later(cid, request_id, share_id, revision_id, push, hold)
            return self._publish_locked(
                cid,
                request_id=request_id,
                trigger=trigger,
                actor=actor,
                project_slug=project_slug,
                turn_range=turn_range,
                confirmed=confirmed,
                auto=auto,
                hold=hold,
                retry=True,
                split_forks=split_forks,
                rebuilds=rebuilds + 1,
            )

        if auto and not has_t3 and conv.get("publish_mode") == "manual":
            return hold("manual_publish_mode")
        bound = self._thread_project(cid, project_slug=project_slug) if has_t3 else None
        if bound is not None and (stop := self._authorize(cid, bound, explicit=explicit, target=target_root)):
            return drop(*stop)
        # Settle what an earlier run left behind (crash, lost connection) before reading any share state. Whether there
        # is a remote is asked once: the branch is reconciled and the revision committed under the same answer.
        has_remote = self._has_remote()
        online = self._reconcile_own_branch(has_remote)

        # 2) collect + reconcile
        merged, batches = self._collect(cid)
        for b in batches:
            if b.source_unavailable:
                self.state.set_source_status(b.ref.source_key, "source_unavailable")
        if batches and all(b.source_unavailable for b in batches):
            return hold("source_gap")  # nothing readable: never publish an empty or stale snapshot
        if merged.get("status") == "fork_detected" and split_forks:
            return self._split_fork(
                cid,
                merged,
                batches,
                request_id=request_id,
                trigger=trigger,
                actor=actor,
                project_slug=project_slug,
                turn_range=turn_range,
                confirmed=confirmed,
                auto=auto,
                retry=retry,
                hold=hold,
            )
        if merged.get("status") != "merged":
            return hold(f"reconcile_{merged.get('status')}:{merged.get('reason') or ''}".rstrip(":"))
        if auto and merged.get("completeness") == "partial":
            return hold("partial_transcript_requires_manual")  # only the user may publish an incomplete transcript
        refs = [b.ref for b in batches]

        # 3) contagion + scope
        contagion = self._contagion(cid, merged, batches)
        events: list[EventRecord] = list(merged["events"])
        raws: list[RawEvent] = list(merged["raw_events"])
        latest = _latest_at(events)
        decision = self._scope(
            cid,
            refs,
            cwds=list(merged.get("cwds_observed") or []) or None,
            created_at=latest,
            project_slug=project_slug,
            contagion=contagion,
            explicit=explicit,
            explicit_publish_approved=one_shot,
        )
        if decision.verdict == "deny":
            return hold(decision.reason, {"contagion": contagion.reasons})
        if decision.verdict != "allow":
            extra: dict[str, Any] = {"needs_review": True, "suggested_project": decision.project_slug}
            if decision.reason == "unregistered_t3_project" and actor in USER_ACTORS:
                candidate = self._unregistered_t3_project_payload(refs)
                if candidate is not None:
                    extra["project_candidate"] = candidate
            return hold(decision.reason, extra)
        project = self.config.get_project(decision.project_slug or "")
        if project is None:
            return hold("unregistered_project")
        if auto and not is_auto_publishable(decision, project):
            return hold("not_auto_publishable", {"warnings": decision.warnings})
        if auto and has_t3 and not _is_after(latest, self._baseline(cid)):
            return drop("no_new_content")

        # 4) selective range
        events, raws, streams, tasks, attachments = self._selected(merged, turn_range)
        bound_to_request = explicit  # the first attempt too: the conversation goes on while this runs
        rewritten = bound_to_request and self._content_changed(meta_req, events)

        def refused() -> ResponseEnvelope | None:
            """Judge this request by what the user has decided up to now (C09)."""
            if stop := self._stop_reason(cid, request_id):
                return hold(stop)
            again = self._scope(
                cid,
                refs,
                cwds=list(merged.get("cwds_observed") or []) or None,
                created_at=latest,
                project_slug=project_slug,
                contagion=self._contagion(cid, merged, batches),
                explicit=explicit,
                explicit_publish_approved=one_shot,
            )
            if has_t3 and (stop := self._authorize(cid, project, explicit=explicit, target=target_root)):
                return drop(*stop)
            if again.verdict != "allow" or again.project_slug != project.slug:
                return hold("policy_changed")
            if self.config.get_project(project.slug) is None:
                return hold("unregistered_project")
            # The user pushed what they saw. Anything written since needs another push, unless the thread is unlocked
            # and would send it by itself. (Of a selection only the selected turns count.)
            automatic = (
                project.auto_publish
                and (self.state.get_conversation(cid) or {}).get("publish_mode") == "follow"
                and not self._locked_roots(cid, project)
                and _is_after(latest, self._baseline(cid))
            )
            return hold("content_changed_since_request") if rewritten and not automatic else None

        if rewritten and (no := refused()):
            return no

        # 5) files
        meta = conv.get("metadata", {})
        tracker = self._tracker(cid, project)
        tracker_project = tracker.project or project
        tracked, unresolved = tracker.track(attachments, state=self.state, conversation_id=cid)
        files = _file_hashes(tracked)
        if bound_to_request and not rewritten and self._files_changed(meta_req, files):
            rewritten = True
            if no := refused():
                return no
        conflicts = [u.ref.display_name for u in unresolved if u.error in ("logical_path_conflict", "case_collision")]
        if conflicts:
            return hold("file_path_conflict", {"files": sorted(set(conflicts))})
        # A referenced attachment that could not be resolved makes the revision incomplete (M-02).
        missing_files = any(u.ref.origin in ("attachment", "tracked", "explicit", "artifact") for u in unresolved)

        # 6) gate L1-L5
        main_tip, registry = self.trusted_main()
        if main_tip is None and self.state.get_sync_status("main_unverified"):
            return hold("team_toml_unverified")  # team limits and forbidden terms are unknown
        rules = self._content_rules(project, registry)

        def outdated() -> bool:
            """Was this built under other rules than the current ones?"""
            if self.config.get_project(project.slug) != project:
                return True
            return self._content_rules(project, self.registry()) != rules

        confirmed = self._confirmed_binaries(cid, tracked, confirmed)
        gate = run_publish_gate(
            project=tracker_project,
            registry=registry,
            events=events,
            raw_events=raws,
            files=[t.as_gate_tuple() for t in tracked],
            privacy_blocked=contagion.is_private or contagion.inherited_private or contagion.has_restricted_ref,
            unverified_origin=contagion.has_unverified_origin,
            confirmed_binary_paths=confirmed or None,
            gitleaks_bin=cfg.gitleaks_bin,
            gitleaks_timeout=cfg.gitleaks_timeout_seconds,
            extra_ignore_patterns=rules["ignore"] or None,
            env_secrets=self.env_secrets,
        )
        if gate.status == "held":
            down = _scanner_unavailable(gate.issues)
            return hold(
                "gate_held",
                {
                    "issues": _issue_codes(gate.issues),
                    "blocked_files": _blocked_files(gate.issues, tracked),
                    **({"scanner_unavailable": True} if down else {}),
                },
                retryable=down,
            )
        if gate.status == "confirm_required":
            asked = set(gate.pending_confirm_files)
            self.state.set_sync_status(
                f"asked_binaries:{cid}", {t.logical_path: t.resolved.sha256 for t in tracked if t.logical_path in asked}
            )
            return hold("confirm_required", {"issues": _issue_codes(gate.issues)}, pending=gate.pending_confirm_files)
        if confirmed:
            self.state.set_sync_status(f"confirmed_binaries:{cid}", sorted(confirmed))

        # 7) bundle
        share_id = self.state.get_or_alloc_share_id(cid)
        share_meta = self.state.get_sync_status(f"share:{share_id}") or {}
        req = self.state.get_sync_status(f"request:{request_id}") or {}
        revision_id = req.get("revision_id") or new_opaque_id("r")
        if self.state.get_catalog(share_id, revision_id, branch=self.branch):
            # This request got through before its process died; what is new now is a revision of its own.
            revision_id = new_opaque_id("r")
        self.state.set_sync_status(
            f"request:{request_id}", {"revision_id": revision_id, "share_id": share_id, "status": "building"}
        )
        title = (
            self._safe_text(
                next((s.title for s in streams if s.kind == "main" and s.title), None)
                or (refs[0].title if refs else ""),
                registry,
                project,
            )
            or "Shared conversation"
        )
        for s in streams:
            s.title = self._safe_text(s.title, registry, project)
        for t in tasks:
            t.title = self._safe_text(t.title, registry, project)
        forked = self._current_origin(meta.get("forked_from"))
        if forked is None:
            # Native / T3 fork whose parent was published from here: record the parent Share's trusted revision once.
            origin = self._native_fork_origin(cid, merged, batches)
            if origin is not None:
                forked = origin.to_dict()
                self.state.update_metadata(cid, forked_from=forked)
        code_ref = meta.get("code_ref")
        draft = RevisionManifest(
            project=project.slug,
            share_id=share_id,
            revision_id=revision_id,
            parent_revision_id=share_meta.get("last_revision_id"),
            author=cfg.author,
            device_id=cfg.device_id,
            signer_key_id=cfg.signer_key_id,
            created_at=_iso(self.now()),
            source=(merged.get("surfaces") or ["t3"])[0],
            surfaces=list(merged.get("surfaces") or ["t3"]),
            completeness="partial" if missing_files else (merged.get("completeness") or "unknown"),
            adapter_versions=dict(merged.get("adapter_versions") or {}),
            kind=meta.get("kind") or "relay",
            forked_from=Origin.from_dict(forked) if isinstance(forked, dict) else None,
            code_ref=CodeRef.from_dict(code_ref) if isinstance(code_ref, dict) else None,
            title=title,
        )
        try:
            built = build_bundle(
                draft,
                streams=streams,
                tasks=tasks,
                events=gate.sanitized_events,
                file_records=gate.resolved_files,
                approved_file_bytes=gate.approved_file_bytes,
                max_bundle_bytes=registry.max_bundle_bytes,
            )
        except BundleError as exc:
            if "max_bundle_bytes" in str(exc):
                return hold("bundle_too_large", {"max_bytes": registry.max_bundle_bytes})
            return hold("bundle_invalid", {"message": str(exc)})
        consent = {
            "meta": meta_req,
            "project": project,
            "refs": refs,
            "latest": latest,
            "turn_range": turn_range,
            "explicit": explicit,
        }
        last_gone = self.state.is_withdrawn(share_id, share_meta.get("last_revision_id"), branch=self.branch)
        if is_noop(built, share_meta.get("fingerprint")) and (auto or not last_gone):
            if has_remote and not online and meta_req.get("grant_intent"):
                # Unlocking waits for the remote: only its answer tells that the team really has this content.
                push = {"ok": False, "status": "error", "error_code": "remote_unavailable"}
                return self._push_later(cid, request_id, share_id, revision_id, push, hold)
            if explicit:  # nothing is sent, but the push may unlock its thread: by what is decided now
                self._reload_projects()
                if outdated():
                    return rebuild(share_id, revision_id)
                if no := refused():
                    return no
            result = {
                "share_id": share_id,
                "revision_id": share_meta.get("last_revision_id"),
                "unchanged": True,
                "status": "published",
                "conversation_id": cid,
            }
            with self.state.transaction():
                for b in batches:
                    if b.next_cursor is not None:
                        self.state.save_cursor(b.next_cursor)
                self.state.update_publish_status(request_id, "published", held_reason="unchanged")
                self.state.set_sync_status(f"request:{request_id}", result)
                self._settle_consent(cid, **consent)
                self._settle_requests(cid, turn_range, request_id, explicit=explicit)
            return ok(result, status="published", request_id=request_id)

        # 8) sign, stage, final scan (L6)
        if not cfg.signing_key_path or not Path(cfg.signing_key_path).exists():
            return hold("signing_key_missing")
        with_signature(built, sign_manifest(built.manifest, Path(cfg.signing_key_path)))
        if built.total_bytes > registry.max_bundle_bytes:
            # Accurate size after signing (manifest + index entry included), not the gate's estimate (M-01).
            return hold("bundle_too_large", {"total_bytes": built.total_bytes, "max_bytes": registry.max_bundle_bytes})
        staging = Path(tempfile.mkdtemp(prefix="stage-", dir=str(self._ensure_dir(self.data_dir / "staging"))))
        try:
            self._write_files(staging, built.repo_files())
            passed, issues = run_pre_push_gitleaks(
                staging, gitleaks_bin=cfg.gitleaks_bin, timeout_seconds=cfg.gitleaks_timeout_seconds
            )
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        if not passed:
            down = _scanner_unavailable(issues)
            return hold(
                "final_scan_failed",
                {"issues": _issue_codes(issues), **({"scanner_unavailable": True} if down else {})},
                retryable=down,
            )

        # 9) re-check inside the lock right before writing (C09). The epoch is read first: if it is still the same when
        # git is about to start, every answer from here on still holds.
        # Rules that changed earlier are not noticed by that, so what was built under other ones starts over.
        epoch = self._consent_snapshot()
        if outdated():
            return rebuild(share_id, revision_id)
        if no := refused():
            return no

        # 10) commit + push. With a remote, no ref reaches the commit before the remote has it (S1).
        ref = member_branch_ref(cfg.author, cfg.device_id)
        commit, push = "", {"ok": False, "status": "no_remote"}
        if online:
            prev = resolve_ref(self.bare, ref)
            commit = commit_revision_to_bare_repo(
                self.bare,
                uid=cfg.author,
                did=cfg.device_id,
                manifest=built.manifest,
                bundle_files=built.bundle_files,
                object_files=built.object_files,
                index_entry_path=built.index_entry_path,
                index_entry_bytes=built.index_entry_bytes,
                signing_key_path=Path(cfg.signing_key_path),
                advance=not has_remote,
            )
        if has_remote:
            if stop := self._stop_reason(cid, request_id):
                return hold(stop)
            if online and self._unsent_revisions(prev):
                # Nothing but this revision may travel with the push; the next attempt reconciles the branch first.
                return hold("unsent_revisions", retryable=True)
            push = (
                self._push_or_rollback(ref, prev, commit, epoch)
                if online
                else {"ok": False, "status": "error", "error_code": "remote_unavailable", "rolled_back": True}
            )
            if push.get("error_code") == CONSENT_CHANGED:
                return rebuild(share_id, revision_id)
            if not push.get("ok"):
                return self._push_later(cid, request_id, share_id, revision_id, push, hold)

        # 11) record (cursors advance only after a successful publish). All or nothing; a crash before this point is
        # repaired from the branch itself by ``_reconcile_own_branch``.
        result = {
            "status": "published",
            "share_id": share_id,
            "revision_id": revision_id,
            "commit": commit,
            "conversation_id": cid,
            "project": project.slug,
            "pushed": bool(push.get("ok")),
            "redactions": gate.redaction_count,
            "withheld": gate.withheld_count,
            "warnings": [i["code"] for i in _issue_codes(gate.issues)],
        }
        rev = {
            "share_id": share_id,
            "revision_id": revision_id,
            "commit_oid": commit,
            "manifest_path": f"{built.share_dir}/manifest.json",
            "project": project.slug,
            "author": cfg.author,
            "device_id": cfg.device_id,
            "created_at": built.manifest.created_at,
            "parent_revision_id": built.manifest.parent_revision_id,
            "kind": built.manifest.kind,
            "title": built.manifest.title,
            "summary": built.manifest.summary,
            "forked_from": built.manifest.forked_from.to_dict() if built.manifest.forked_from else None,
        }
        with self.state.transaction():
            for b in batches:
                if b.next_cursor is not None:
                    self.state.save_cursor(b.next_cursor)
            self.state.set_sync_status(
                f"share:{share_id}",
                {
                    "last_revision_id": revision_id,
                    "fingerprint": built.content_fingerprint,
                    "commit": commit,
                    "conversation_id": cid,
                    "project": project.slug,
                },
            )
            self.state.set_sync_status(f"request:{request_id}", result)
            self.state.update_publish_status(request_id, "published")
            self.state.upsert_catalog(branch=self.branch, revision=rev, is_own=True)
            self.state.set_read_baseline(self.branch, share_id, revision_id)  # nobody has unread news from themselves
            self._settle_consent(cid, **consent)
            self._settle_requests(cid, turn_range, request_id, explicit=explicit)
        self._index_revision(built.manifest, built.events, built.bundle_files, built.object_files)
        self.state.set_sync_status("own_branch_tip", commit)
        return ok(result, status="published", request_id=request_id)

    def _settle_requests(
        self, cid: str, turn_range: tuple[int, int] | None, request_id: str, *, explicit: bool
    ) -> None:
        """Publishing the whole conversation settles every earlier waiting request for it (MCP, unregistered, binary).

        An explicit push also settles what was queued before it: its content has just been sent.
        """
        if turn_range is not None:
            return
        rows = self.state.list_publish_queue(conversation_id=cid)  # in order of arrival
        ids = [item["request_id"] for item in rows]
        own = ids.index(request_id) if request_id in ids else 0
        for n, item in enumerate(rows):
            if item["request_id"] != request_id and (
                item["status"] in ("held", "confirm_required") or (item["status"] == "queued" and explicit and n < own)
            ):
                self.state.cancel_publish(item["request_id"], reason="superseded")

    def _push_later(
        self,
        cid: str,
        request_id: str,
        share_id: str,
        revision_id: str,
        push: dict[str, Any],
        hold: Callable[..., ResponseEnvelope],
    ) -> ResponseEnvelope:
        retry_at = _iso(self.now() + timedelta(seconds=RETRY_BACKOFF_SECONDS))
        self.state.set_sync_status(
            f"request:{request_id}", {"revision_id": revision_id, "share_id": share_id, "status": "retry"}
        )
        if not self.state.requeue_publish(request_id, execute_after=retry_at, reason=str(push.get("status"))):
            return hold("cancelled")  # undone while the remote was being tried
        return ResponseEnvelope(
            status="queued",
            data={
                "conversation_id": cid,
                "share_id": share_id,
                "revision_id": revision_id,
                "push": push,
                "execute_after": retry_at,
            },
            error_code="push_failed",
            retryable=True,
            request_id=request_id,
        )

    def _consent_unchanged(self, epoch: int) -> Callable[[], bool]:
        """The last word before anything is sent (see ``plumbing._push``): is all that was checked still true?

        ``epoch`` must come from ``_consent_snapshot`` before the checks. One read of one row, so it sees all of a
        change or none of it.
        """
        return lambda: self.state.consent_epoch() == epoch

    def _consent_snapshot(self) -> int:
        """Start judging: the current epoch, with the registrations in memory at least as new as it.

        In this order, because whoever changes a registration saves it first and raises the epoch afterwards: a change
        missed by the reload raises the epoch later, and ``_consent_unchanged`` notices.
        """
        epoch = self.state.consent_epoch()
        self._reload_projects()
        return epoch

    def _reload_projects(self) -> None:
        """Take over registrations another process changed: only the saved ones decide what may be sent."""
        if not self.config_path.is_file():
            return
        try:
            projects = load_config(self.config_path).projects
        except ConfigError as exc:
            raise ServiceError("config_invalid") from exc
        if projects != self.config.projects:
            self.config.projects = projects
            self._adapters.clear()

    def _settle_consent(
        self,
        cid: str,
        *,
        meta: dict[str, Any],
        project: ProjectBinding,
        refs: list[SourceRef],
        latest: str | None,
        turn_range: tuple[int, int] | None,
        explicit: bool,
    ) -> None:
        """Part of the transaction that records a publish: the baseline follows it, and a push may unlock its thread.

        The baseline is the last published message rather than the current time, so a turn that finished while this
        was being sent still counts as new. Selected turns say nothing about the rest of the thread: no change.
        """
        if turn_range is not None or self.state.is_private(cid):
            return
        mode = (self.state.get_conversation(cid) or {}).get("publish_mode")
        baseline = latest or _iso_precise(self.now())
        locked = self._locked_roots(cid, project)
        for key in self._t3_roots(cid):
            if key not in locked:
                self.state.advance_grant_baseline(key, baseline)
        target = meta.get("target")
        if not (explicit and meta.get("grant_intent") and target) or mode == "paused":
            return
        if target in locked or mode != "follow":
            ref = next((r for r in refs if r.source_key == target), None)
            generation = int(meta.get("request_generation") or 0)
            self._grant(cid, target, ref, project, baseline_at=baseline, via="push", request_generation=generation)

    def _confirmed_binaries(self, cid: str, tracked: list[Any], explicit: set[str]) -> set[str]:
        """Binary authorizations that apply now, each bound to exact bytes as ``logical_path@sha256`` (U2).

        Explicit paths authorize the bytes the user was asked about; if the file changed since, the question is asked
        again. Earlier authorizations of this conversation stay valid for the same path with the same bytes.
        """
        from team_git.security.paths import PathPolicyError, normalize_logical_path

        explicit = set(explicit)
        for path in list(explicit):
            try:
                explicit.add(normalize_logical_path(path))
            except PathPolicyError:
                continue
        asked = self.state.get_sync_status(f"asked_binaries:{cid}") or {}
        out = set(self.state.get_sync_status(f"confirmed_binaries:{cid}") or [])
        for t in tracked:
            sha = t.resolved.sha256
            if f"{t.logical_path}@{sha}" in explicit or (
                t.logical_path in explicit and asked.get(t.logical_path, sha) == sha
            ):
                out.add(f"{t.logical_path}@{sha}")
        return out

    # -------------------------------------------------- own branch <-> remote

    def _reconcile_own_branch(self, has_remote: bool | None = None) -> bool:
        """Make the local branch, the remote branch and the local state agree. Call under the ``publish`` lock.

        - Commits the remote has and this device forgot (crash or lost connection after a push) are adopted, provided
          this device's key signed them and they continue the local history (S3).
        - Revisions only this device has were saved while there was no remote. They are discarded: the branch returns to
          what the remote has, and each conversation gets one held item telling the user to push again
          (``_hold_discarded``). Nobody judged them by the rules of today, and a push would deliver all of them.
        - "What the remote has" is what it confirmed last. A remote that lost that is neither sent everything again nor
          taken as a reason to discard it: ``branch_diverged``.
        - Every revision on the resulting branch is recorded in catalog, share state and index.

        ``has_remote``: the answer the caller already acts on; asked here otherwise. Returns ``False`` when the remote
        could not be reached: nothing may be committed or pushed then.
        """
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.verify import verify_own_chain

        self._reload_projects()
        uid, did = self.config.author, self.config.device_id
        ref = pl.member_branch_ref(uid, did)
        local = pl.resolve_ref(self.bare, ref)
        if self._has_remote() if has_remote is None else has_remote:
            tracking = pl.remote_member_ref(uid, did)
            confirmed = pl.resolve_ref(self.bare, tracking)
            try:
                remote = pl.remote_member_tip(self.bare, uid, did, remote=self.remote)
                if remote is not None:
                    pl.fetch_member_candidate(self.bare, uid, did, remote, remote=self.remote)
            except pl.GitSyncError as exc:
                if exc.retryable:
                    return False
                raise
            if confirmed is not None and (remote is None or not pl.is_ancestor(self.bare, confirmed, remote)):
                raise pl.GitSyncError("branch_diverged", "the remote no longer has what it confirmed to this device")
            base = pl.merge_base(self.bare, local, remote) if local and remote else None
            behind = remote is not None and remote != base
            if remote is not None and behind:
                errors = verify_own_chain(self.bare, base=base, tip=remote, device=self._own_device())
                if errors:
                    raise pl.GitSyncError("branch_diverged", "the remote branch has commits this device did not sign")
            mine = pl.describe_commits(self.bare, base, local) if local is not None and local != base else []
            for sid, rid in (w for c in mine for w in c["withdrawals"]):  # crashed before it was noted down
                whole = None if rid == "*" else rid
                if not self.state.is_withdrawn(sid, whole, branch=self.branch):
                    self._apply_withdrawal(sid, whole, branch=self.branch)
            unsent = [r for c in mine for r in c["revisions"]]
            if behind or unsent:
                self._hold_discarded(unsent)
                self.state.set_sync_status(
                    "own_branch_tip", ""
                )  # matches no tip: the records are rebuilt even after a crash
                pl.set_ref(self.bare, ref, remote, local)
            conflict = f"{pl.CONFLICT_PREFIX}members/{uid}/{did}"
            pl.set_ref(self.bare, conflict, None, pl.resolve_ref(self.bare, conflict))
            pl.set_ref(self.bare, tracking, remote, confirmed)
        self._record_own_branch()
        return True

    def _hold_discarded(self, revisions: list[tuple[str, str]]) -> None:
        """One held item for every conversation that loses revisions saved without a remote.

        It is the user's and carries no record of a request, so nothing can run it again: a new push is judged like any
        other. What the user withdrew, paused or marked private since was not going to the team anyway.
        """
        shares = dict.fromkeys(
            sid for sid, rid in revisions if not self.state.is_withdrawn(sid, rid, branch=self.branch)
        )
        with self.state.transaction():
            for cid in dict.fromkeys(self.state.get_conversation_by_share(sid) for sid in shares):
                if cid is None or self.state.is_private(cid):
                    continue
                if (self.state.get_conversation(cid) or {}).get("publish_mode") == "paused":
                    continue
                rows = self.state.list_publish_queue(conversation_id=cid, status="held")
                if not any(i["held_reason"] == OFFLINE_DISCARDED for i in rows):  # else: crashed right after this
                    self.state.enqueue_publish(
                        cid,
                        project_slug=None,
                        trigger="manual",
                        actor="user",
                        status="held",
                        held_reason=OFFLINE_DISCARDED,
                    )

    def _offline_discarded(self) -> int:
        """Conversations still waiting for a new push after ``_hold_discarded``."""
        rows = self.state.list_publish_queue(status="held")
        return len({i["conversation_id"] for i in rows if i["held_reason"] == OFFLINE_DISCARDED})

    def _unsent_revisions(self, tip: str | None) -> bool:
        """Does ``tip`` carry revisions the remote never confirmed? A push of anything on top would deliver them."""
        from team_git.git_sync import plumbing as pl

        confirmed = pl.resolve_ref(self.bare, pl.remote_member_ref(self.config.author, self.config.device_id))
        if tip is None or tip == confirmed:
            return False
        return any(c["revisions"] for c in pl.describe_commits(self.bare, confirmed, tip))

    def _current_origin(self, forked: Any) -> dict[str, Any] | None:
        """``forked_from`` unless its revision was discarded: receivers refuse a branch naming an origin they cannot find."""
        if not isinstance(forked, dict):
            return None
        if (forked.get("author"), forked.get("device_id")) != (self.config.author, self.config.device_id):
            return forked
        cat = self.state.get_catalog(forked["share_id"], forked["revision_id"], branch=self.branch)
        return forked if cat else None

    def _own_device(self) -> TeamMemberDevice:
        from team_git.security.signing import load_private_key, openssh_public_key

        cfg = self.config
        if not cfg.signing_key_path or not Path(cfg.signing_key_path).exists():
            raise ServiceError("signing_key_missing")
        public = openssh_public_key(load_private_key(Path(cfg.signing_key_path)).public_key())
        return TeamMemberDevice(uid=cfg.author, did=cfg.device_id, key_id=cfg.signer_key_id, public_key=public)

    @staticmethod
    def _write_files(root: Path, files: dict[str, bytes]) -> None:
        for rel, data in files.items():
            target = root.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def _record_own_branch(self) -> None:
        """Make catalog, share state and index say exactly what the local branch says.

        A no-op unless the branch moved without :meth:`_publish_locked` finishing its bookkeeping. Every step can be
        repeated, so a crash in here is repaired by the next call.
        """
        from team_git.git_sync import plumbing as pl

        uid, did = self.config.author, self.config.device_id
        ref = pl.member_branch_ref(uid, did)
        tip = pl.resolve_ref(self.bare, ref)
        if tip == self.state.get_sync_status("own_branch_tip"):
            return
        revisions = pl.list_branch_revisions(self.bare, ref)
        on_branch = {(r["share_id"], r["revision_id"]) for r in revisions}
        latest = {r["share_id"]: r for r in revisions}
        for c in self.state.list_catalog(branch=self.branch, include_withdrawn=True):
            sid, rid = c["share_id"], c["revision_id"]
            if (sid, rid) not in on_branch:  # dropped before it ever reached the team
                self.index.remove_share_or_revision(sid, rid, author=uid, device_id=did)
                with self.state.transaction():  # one without the other reports pushes that sent nothing
                    self.state.delete_catalog(self.branch, sid, rid)
                    if sid not in latest:
                        self.state.set_sync_status(f"share:{sid}", {})
        indexed = set(self.index.indexed_revisions())
        for rev in revisions:
            sid, rid = rev["share_id"], rev["revision_id"]
            known = self.state.get_catalog(sid, rid, branch=self.branch)
            if known is None:
                self.state.upsert_catalog(branch=self.branch, revision=rev, is_own=True)
                self.state.set_read_baseline(self.branch, sid, rid)
            if not rev["withdrawn"] and (known is None or (sid, rid) not in indexed):
                try:
                    view, files, objects = self._load_revision(self.state.get_catalog(sid, rid, branch=self.branch))
                except ServiceError:
                    continue
                self._index_revision(view.manifest, view.events, files, objects)
        for sid, rev in latest.items():
            if (self.state.get_sync_status(f"share:{sid}") or {}).get("last_revision_id") != rev["revision_id"]:
                self.state.set_sync_status(
                    f"share:{sid}",
                    {
                        "last_revision_id": rev["revision_id"],
                        "commit": rev["commit_oid"],
                        "project": rev["project"],
                        "fingerprint": ((rev["manifest"].get("extensions") or {}).get("content_fingerprint")),
                        "conversation_id": self.state.get_conversation_by_share(sid),
                    },
                )
        # Withdrawals exist in both places: a marker on the branch is applied here, and one whose commit was dropped
        # together with an unpushed revision is written again.
        markers = {(w["share_id"], w["revision_id"]) for w in pl.list_withdrawals(self.bare, ref)}
        for sid, rid in sorted(markers):
            if not self.state.is_withdrawn(sid, None if rid == "*" else rid, branch=self.branch):
                self._apply_withdrawal(sid, None if rid == "*" else rid, branch=self.branch)
        for w in self.state.list_withdrawals():
            sid, rid = w["share_id"], w["revision_id"] or "*"
            covered = {(sid, rid), (sid, "*")} & markers
            if (
                w["branch"] == self.branch
                and not covered
                and (sid in latest if rid == "*" else (sid, rid) in on_branch)
            ):
                self._own_device()  # a missing key is reported as such
                tip = pl.commit_withdrawal_to_bare_repo(
                    self.bare,
                    uid=uid,
                    did=did,
                    share_id=sid,
                    revision_id=rid,
                    reason="",
                    signing_key_path=Path(self.config.signing_key_path or ""),
                )
        self.state.set_sync_status("own_branch_tip", tip)

    def _native_fork_origin(self, cid: str, merged: dict[str, Any], batches: list[SourceBatch]) -> Origin | None:
        """Latest trusted revision of a locally published, non-private, non-withdrawn parent Share (H-01)."""
        parents: list[tuple[str | None, SourceRef | None]] = []
        for b in batches:
            pid = self._fork_parent_id(b.forked_from_native)
            if not pid and b.ref.adapter == "antigravity":
                pid = str((b.ref.metadata or {}).get("parent_native_id") or "") or None
            parents.append((pid, b.ref if b.ref.adapter in NATIVE_FORK_ADAPTERS else None))
        merged_parent = self._fork_parent_id(merged.get("forked_from_native"))
        if merged_parent and all(p != merged_parent for p, _r in parents):
            parents.insert(0, (merged_parent, None))
        for parent, native in dict.fromkeys((p, r) for p, r in parents if p):
            if native is not None:
                # Native ids are only unique inside one store: never borrow a Share of another store's session.
                owner = self._store_scoped_owner(native, parent)
                candidates = [owner] if owner is not None else []
            else:
                candidates = self.state.conversations_for_native_id(parent)
            for pcid in candidates:
                if pcid == cid or self.state.is_private(pcid):
                    continue
                share_id = (self.state.get_conversation(pcid) or {}).get("share_id")
                meta = (self.state.get_sync_status(f"share:{share_id}") or {}) if share_id else {}
                rev, commit = meta.get("last_revision_id"), meta.get("commit")
                if share_id and rev and commit and not self.state.is_withdrawn(share_id, rev, branch=self.branch):
                    return Origin(
                        author=self.config.author,
                        device_id=self.config.device_id,
                        share_id=share_id,
                        revision_id=rev,
                        git_commit=commit,
                    )
        return None

    def _split_fork(
        self,
        cid: str,
        merged: dict[str, Any],
        batches: list[SourceBatch],
        *,
        request_id: str,
        trigger: str,
        actor: str,
        project_slug: str | None,
        turn_range: tuple[int, int] | None,
        confirmed: set[str],
        auto: bool,
        retry: bool,
        hold: Callable[..., ResponseEnvelope],
    ) -> ResponseEnvelope:
        """``fork_detected``: the diverging source becomes a new Share whose ``forked_from`` is the parent Share's
        latest trusted revision. Without such a revision (unpublished / withdrawn / private) nothing is split.

        Consent for the parent is not consent for the child: next to a T3 thread the child starts ``manual``, and a T3
        child is locked. Unless the user pushed that very thread, it only gets its own conversation here.
        """
        ff = merged.get("forked_from_native") or {}
        child_sk, parent_sk = ff.get("child_source_key"), ff.get("parent_source_key")
        aliases = {a["source_key"]: a for a in self.state.list_source_aliases(cid)}
        child_batch = next((b for b in batches if b.ref.source_key == child_sk), None)
        if (
            not child_sk
            or child_sk == parent_sk
            or child_sk not in aliases
            or parent_sk not in aliases
            or child_batch is None
        ):
            return hold("reconcile_fork_detected", {"reason": "fork_sources_unresolved"})
        if turn_range is not None:
            return hold("reconcile_fork_detected", {"reason": "fork_requires_full_publish"})
        conv = self.state.get_conversation(cid) or {}
        share_id = conv.get("share_id")
        share_meta = (self.state.get_sync_status(f"share:{share_id}") or {}) if share_id else {}
        last_rev, commit = share_meta.get("last_revision_id"), share_meta.get("commit")
        if not share_id or not last_rev or not commit:
            return hold("fork_parent_unpublished", {"child_source_key": child_sk})
        if self.state.is_withdrawn(share_id, last_rev, branch=self.branch) or self.state.is_private(cid):
            return hold("fork_parent_unavailable", {"child_source_key": child_sk})
        origin = Origin(
            author=self.config.author,
            device_id=self.config.device_id,
            share_id=share_id,
            revision_id=last_rev,
            git_commit=commit,
        )
        meta = conv.get("metadata", {})
        stored_refs = dict(meta.get("source_refs") or {})
        child_ref_dict = stored_refs.pop(child_sk, None) or self._ref_to_dict(child_batch.ref)
        child_is_t3 = child_batch.ref.adapter == "t3"
        target = self._request_meta(request_id).get("target")
        with_t3 = any(a["adapter"] == "t3" for a in aliases.values())
        with self.state.transaction():
            child_cid = self.state.create_conversation(
                binding_slug=conv.get("binding_slug"),
                publish_mode="manual" if with_t3 else conv.get("publish_mode") or "auto",
                metadata={
                    "forked_from": origin.to_dict(),
                    "kind": "relay",
                    "source_refs": {child_sk: child_ref_dict},
                    "split_from_conversation_id": cid,
                    **({"native_approved": True} if meta.get("native_approved") and not child_is_t3 else {}),
                },
                parent_conversation_id=cid,
            )
            a = aliases[child_sk]
            self.state.bind_source_alias(
                child_cid,
                child_sk,
                adapter=a["adapter"],
                store_id=a["store_id"],
                native_id=a["native_id"],
                sub_id=a["sub_id"],
                surface=a["surface"] or "",
                status=a["status"],
                rebind=True,
            )
            self.state.update_metadata(cid, source_refs=stored_refs)

        def seen(part: str) -> dict[str, Any]:
            """What the user saw was not split yet. Only the first attempt is close enough to the request to tell."""
            return {} if retry else self._content_now(part, None, self._thread_project(part))

        if with_t3 and not (is_user_explicit(actor, trigger) and (not child_is_t3 or target == child_sk)):
            self._save_request_meta(request_id, {**self._request_meta(request_id), **seen(cid)})
            env = self._publish_locked(
                cid,
                request_id=request_id,
                trigger=trigger,
                actor=actor,
                project_slug=project_slug,
                turn_range=None,
                confirmed=confirmed,
                auto=auto,
                retry=retry,
                hold=hold,
                split_forks=False,
            )
            return replace(env, data={**env.data, "fork_child_conversation_id": child_cid})
        child_request = f"{request_id}:fork"
        if self.state.get_publish_request(child_request) is None:
            self.state.enqueue_publish(
                child_cid,
                project_slug=project_slug,
                trigger=trigger,
                actor=actor,
                request_id=child_request,
                status="pending",
            )
        generations = self._generations(child_cid)
        self._save_request_meta(
            child_request,
            {
                **self._request_meta(request_id),
                "target": child_sk if child_is_t3 else None,
                "generations": generations,
                "request_generation": generations.get(child_sk, 0),
                "expect_generation": None,  # was about the parent
                "one_shot_approved": False,  # approval of the parent is never approval of the child
                "one_shot_conversation_id": None,
                **seen(child_cid),
            },
        )

        def child_hold(
            code: str, data: dict[str, Any] | None = None, *, pending: list[str] | None = None, retryable: bool = False
        ) -> ResponseEnvelope:
            self.state.update_publish_status(
                child_request, "confirm_required" if pending else "held", held_reason=code, pending_confirm=pending
            )
            return held(
                code,
                {
                    "conversation_id": child_cid,
                    "split_from_conversation_id": cid,
                    **(data or {}),
                    **({"pending_confirm_files": pending} if pending else {}),
                },
                request_id=child_request,
                retryable=retryable,
            )

        if child_is_t3 and is_user_explicit(actor, trigger):
            # The user consented to the thread before it split; a lock or new turn may have reached the child
            # since. Conservative: publish nothing now and let the user push the separated conversation again.
            held_env = child_hold("conversation_split")
            # Settle the parent request too, as the normal path below does, or it lingers as pending/queued.
            self.state.update_publish_status(request_id, "held", held_reason=f"fork_split:{child_cid}")
            return held_env
        env = self._publish_locked(
            child_cid,
            request_id=child_request,
            trigger=trigger,
            actor=actor,
            project_slug=project_slug,
            turn_range=None,
            confirmed=confirmed,
            auto=auto,
            retry=retry,
            hold=child_hold,
            split_forks=False,
        )
        # The parent request is settled by the split; the parent Share itself continues unchanged.
        self.state.update_publish_status(
            request_id, "published" if env.status == "published" else "held", held_reason=f"fork_split:{child_cid}"
        )
        data = dict(env.data or {})
        data.update(split_from_conversation_id=cid, fork_child_conversation_id=child_cid, forked_from=origin.to_dict())
        return replace(env, data=data)

    def _push_or_rollback(self, ref: str, prev: str | None, commit: str, epoch: int) -> dict[str, Any]:
        """Deliver ``commit``. Until that succeeded no local ref knows it, so failing leaves nothing behind."""
        from team_git.git_sync.plumbing import GitSyncError, push_member_commit

        try:
            res = push_member_commit(
                self.bare,
                self.config.author,
                self.config.device_id,
                commit,
                base=prev,
                remote=self.remote,
                may_send=self._consent_unchanged(epoch),
            )
        except GitSyncError as exc:
            res = {"ok": False, "status": "error", "error_code": exc.code}
        if not res.get("ok"):
            res["rolled_back"] = True
        return res

    @staticmethod
    def _ensure_dir(p: Path) -> Path:
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _safe_text(self, text: str | None, registry: TeamRegistry, project: ProjectBinding) -> str | None:
        """Titles are not events: redact them too, drop them if anything high-risk remains."""
        if not text:
            return None
        from team_git.security.redact import collect_sensitive_env_values, redact_text, scan_residual_high_risk

        env = self.env_secrets if self.env_secrets is not None else collect_sensitive_env_values()
        terms = [*registry.forbidden_terms, *project.forbidden_terms]
        out, _ = redact_text(text, env_secrets=env, forbidden_terms=terms, home_dir=str(Path.home()))
        if scan_residual_high_risk(out, env_secrets=env, forbidden_terms=terms):
            return None
        return out[:200]

    @staticmethod
    def _slice_turns(
        events: list[EventRecord],
        raws: list[RawEvent],
        streams: list[StreamRecord],
        tasks: list[TaskRecord],
        rng: tuple[int, int],
    ) -> tuple[list[EventRecord], list[RawEvent], list[StreamRecord], list[TaskRecord]]:
        main = next((s.stream_id for s in streams if s.kind == "main"), None)
        order: list[str] = []
        for e in events:
            if e.stream_id == main and e.turn_id and e.turn_id not in order:
                order.append(e.turn_id)
        keep_turns = set(order[rng[0] - 1 : rng[1]])
        kept_main = {e.event_id for e in events if e.stream_id == main and e.turn_id in keep_turns}
        # Fail closed: a child of the main chat travels only with proof that it belongs to a selected turn, i.e. its
        # anchor event or the task that started it. Without either it may hang off a turn the user left out (F4).
        by_task = {t.child_stream_id for t in tasks if t.parent_stream_id == main and t.turn_id in keep_turns}
        keep_streams = {main} if main else set()
        changed = True
        while changed:
            changed = False
            for s in streams:
                if s.stream_id in keep_streams or s.parent_stream_id not in keep_streams:
                    continue
                if (
                    s.parent_stream_id != main
                    or s.anchor_event_id in kept_main
                    or (s.anchor_event_id is None and s.stream_id in by_task)
                ):
                    keep_streams.add(s.stream_id)
                    changed = True
        out_e: list[EventRecord] = []
        out_r: list[RawEvent] = []
        for e, r in zip(events, raws, strict=True):
            if e.stream_id == main and e.turn_id not in keep_turns:
                continue
            if e.stream_id not in keep_streams:
                continue
            out_e.append(e)
            out_r.append(r)
        out_s = [s for s in streams if s.stream_id in keep_streams]
        out_t = [
            t
            for t in tasks
            if t.parent_stream_id in keep_streams and (t.parent_stream_id != main or t.turn_id in keep_turns)
        ]
        for t in out_t:
            if t.child_stream_id and t.child_stream_id not in keep_streams:
                t.child_stream_id = None
        return out_e, out_r, out_s, out_t

    # ----------------------------------------------------------------- index

    def _index_revision(
        self,
        manifest: RevisionManifest,
        events: list[EventRecord],
        bundle_files: dict[str, bytes],
        object_files: dict[str, bytes],
    ) -> None:
        texts: dict[str, str] = {}
        for a in manifest.attachments:
            data = object_files.get(a.object_path or "")
            if data is None:
                continue
            res = extract_bytes(data, a.logical_path)
            if res.ok and res.text:
                texts[a.logical_path] = res.text
        handoff = bundle_files.get("HANDOFF.md", b"").decode("utf-8", "replace")
        self.index.index_revision(manifest, events, handoff_md=handoff, attachment_texts=texts)

    # -------------------------------------------------------------- discovery

    def _discover_candidate(self, cid: str, ref: SourceRef, *, trigger: str) -> bool:
        """Queue a changed conversation once per change; returns whether it is waiting in the queue now.

        Discovery runs on every scheduled sync, so it must not disturb what is already decided: an item in the queue
        keeps its owner, its selection and (unless the conversation is still active) its due time, an undone or
        unconfirmed publish is not repeated for the same content, and a held item is retried in place.
        """
        # What a model asked for is between it and the user: it neither blocks nor replaces regular publishing.
        rows = [i for i in self.state.list_publish_queue(conversation_id=cid) if i["actor"] != "mcp"]
        queued = next((i for i in rows if i["status"] == "queued"), None)
        if queued is not None:
            self._postpone_while_active(queued, ref)
            return True
        seen = self.state.get_sync_status(f"discovered:{ref.source_key}") or {}
        waiting = [i for i in rows if i["status"] in ("held", "confirm_required") and i["actor"] == "scheduler"]
        if seen and seen.get("updated_at") == ref.updated_at:
            if seen.get("undone"):
                return False
            last = rows[-1] if rows else {}
            if last.get("status") in ("cancelled", "confirm_required"):
                return False
            if last.get("status") == "held":
                if last not in waiting or last["held_reason"] in USER_DECISION_HOLDS:
                    return False
                return self.state.requeue_publish(
                    last["request_id"], execute_after=_iso(self.now()), reason=last["held_reason"]
                )
        env = self.stage(cid, trigger=trigger, actor="scheduler")
        if env.status != "queued":
            return False
        for item in waiting:
            self.state.cancel_publish(item["request_id"], reason="superseded")
        self.state.set_sync_status(f"discovered:{ref.source_key}", {"updated_at": ref.updated_at})
        return True

    def _postpone_while_active(self, item: dict[str, Any], ref: SourceRef) -> None:
        """Restart the cooldown of an automatic item when the conversation changed again after it was queued."""
        if item["actor"] in USER_ACTORS and item["trigger"] not in AUTO_TRIGGERS:
            return
        project = self.config.get_project(item["project_slug"] or "")
        cooldown = timedelta(seconds=project.cooldown_seconds if project else DEFAULT_COOLDOWN_SECONDS)
        try:
            changed = datetime.fromisoformat(str(ref.updated_at or "").replace("Z", "+00:00"))
        except ValueError:
            return
        changed = changed if changed.tzinfo else changed.replace(tzinfo=UTC)
        due = _iso(changed + cooldown)
        # A timestamp from the future (clock skew) says nothing about activity and must not postpone forever.
        if changed <= self.now() and due > str(item["execute_after"] or ""):
            self.state.requeue_publish(item["request_id"], execute_after=due, reason=item["held_reason"])

    def discover_and_triage(
        self,
        *,
        include_history: bool = False,
        project: str | None = None,
        source: str | None = None,
        since: str | None = None,
        limit: int | None = None,
    ) -> ResponseEnvelope:
        """T3: enqueue changed candidates of registered projects. Non-T3: metadata-only triage (opt-in sources).

        Every native session is judged against the ``enabled_at`` of the project it belongs to, never of another one.
        ``include_history`` imports sessions from before that boundary as ``origin="history"`` triage items: metadata
        only, attributable sessions only, nothing staged, nothing published, no boundary moved.
        """
        from team_git.adapters.registry import ALL_SOURCES, NATIVE_SOURCES, t3_enabled

        if source is not None and source not in ALL_SOURCES:
            return err("unknown_source", f"unknown source {source!r}")
        if project is not None and self.config.get_project(project) is None:
            return err("unknown_project", f"project {project!r} is not registered")
        since_at = parse_iso(since) if since else None
        if since and since_at is None:
            return err("invalid_argument", "--since must be an ISO 8601 date or timestamp")
        if limit is not None and limit < 1:
            return err("invalid_argument", "--limit must be positive")
        if include_history:
            return self._discover_history(project=project, source=source, since_at=since_at, limit=limit)

        counts: dict[str, Any] = {"t3_candidates": 0, "triage_items": 0, "queued": 0, "skipped_private": 0}
        selected = [p for p in self.config.projects if project is None or p.slug == project]
        t3_ids = sorted({pid for p in selected for pid in p.t3_project_ids})
        if t3_ids and t3_enabled(self.config) and source in (None, "t3"):
            t3 = self.adapter("t3")
            if t3.probe().health != "unsupported":
                for ref in t3.discover(DiscoveryScope(t3_project_ids=t3_ids, include_unattributed=False)):
                    cid = self._bind_ref(ref)
                    if self.state.is_private(cid):
                        counts["skipped_private"] += 1
                        continue
                    cur = self.state.get_cursor(ref.source_key)
                    if cur is not None and cur.updated_at and ref.updated_at and ref.updated_at <= cur.updated_at:
                        continue
                    if (self.state.get_conversation(cid) or {}).get("publish_mode") in ("manual", "paused"):
                        continue  # published only on the user's explicit request
                    counts["t3_candidates"] += 1
                    counts["queued"] += int(self._discover_candidate(cid, ref, trigger="discover"))
        history: dict[str, int] = {}
        for kind in NATIVE_SOURCES:
            if source not in (None, kind):
                continue
            projects = [p for p in selected if kind in p.enabled_sources]
            if not projects:
                continue  # V02: zero access to disabled native roots
            # Ownership is always judged against every project enabling this source (longest root wins), never just
            # the --project selection: a session of another project is neither processed nor measured by our boundary.
            owners = [p for p in self.config.projects if kind in p.enabled_sources]
            try:
                a = self.adapter(kind)
                if a.probe().health == "unsupported":
                    continue
                roots = sorted({r for p in projects for r in p.allowed_roots})
                found = list(a.discover(DiscoveryScope(allowed_roots=roots, include_unattributed=project is None)))
            except (ImportError, ServiceError):
                continue
            earliest = min((p.enabled_at for p in owners if parse_iso(p.enabled_at)), key=parse_iso, default=None)
            live: list[SourceRef] = []
            for ref in found:
                target = self._ref_project(ref, owners)
                if project is not None and (target is None or target.slug != project):
                    continue  # --project: only sessions that belong to exactly that project
                boundary = target.enabled_at if target is not None else self._touched_boundary(ref, owners, earliest)
                if _is_before(ref.updated_at, boundary):
                    if target is not None:
                        history[kind] = history.get(kind, 0) + 1  # stat only: nothing bound, nothing read
                    continue
                live.append(ref)
            bound = [(ref, self._bind_ref(ref)) for ref in live]  # bind all first: parents found in this pass count
            for ref, cid in bound:
                if self.state.is_private(cid):
                    counts["skipped_private"] += 1
                    continue
                gate = self._fork_parent_gate(ref, cid)
                if gate == "private":
                    counts["skipped_private"] += 1
                    continue
                if gate == "unknown":
                    counts["skipped_unverified_origin"] = counts.get("skipped_unverified_origin", 0) + 1
                    continue
                decision = self._scope(cid, [ref], cwds=self._ref_cwds(ref))
                conv = self.state.get_conversation(cid) or {}
                if conv.get("publish_mode") == "follow" and decision.verdict == "allow":
                    cur = self.state.get_cursor(ref.source_key)
                    if not (cur and cur.updated_at and ref.updated_at and ref.updated_at <= cur.updated_at):
                        counts["queued"] += int(self._discover_candidate(cid, ref, trigger="follow"))
                    continue
                if decision.verdict == "deny":
                    if decision.reason == "unverified_origin":
                        counts["skipped_unverified_origin"] = counts.get("skipped_unverified_origin", 0) + 1
                    continue
                before = self._triage_row(cid, ref.source_key)
                if (
                    self.state.upsert_triage_item(
                        cid,
                        ref.source_key,
                        adapter=kind,
                        surface=ref.surface,
                        title=ref.title,
                        cwd=ref.cwd,
                        suggested_project=decision.project_slug,
                        reason=decision.reason,
                    )
                    and before is None
                ):
                    counts["triage_items"] += 1
        if counts["triage_items"] == 0 and counts["queued"] == 0:
            counts["history_available"] = history
            counts["history_available_total"] = sum(history.values())
        return ok(counts)

    def _discover_history(
        self, *, project: str | None, source: str | None, since_at: datetime | None, limit: int | None
    ) -> ResponseEnvelope:
        """``discover --include-history``: sessions from before their project's ``enabled_at``, as triage items only."""
        from team_git.adapters.registry import NATIVE_SOURCES

        counts: dict[str, Any] = {"history_items": 0, "triage_items": 0, "skipped_private": 0, "scanned": 0}
        selected = [p for p in self.config.projects if project is None or p.slug == project]
        candidates: list[tuple[str, SourceRef, ProjectBinding]] = []
        seen: dict[str, SourceRef] = {}  # every session seen in this pass, by source key (fork parents)
        for kind in NATIVE_SOURCES:
            if source not in (None, kind):
                continue
            projects = [p for p in selected if kind in p.enabled_sources]
            if not projects:
                continue
            owners = [p for p in self.config.projects if kind in p.enabled_sources]
            try:
                a = self.adapter(kind)
                if a.probe().health == "unsupported":
                    continue
                roots = sorted({r for p in projects for r in p.allowed_roots})
                found = list(a.discover(DiscoveryScope(allowed_roots=roots, include_unattributed=False)))
            except (ImportError, ServiceError):
                continue
            for ref in found:
                seen[ref.source_key] = ref
                target = self._ref_project(ref, owners)
                if target is None or all(target.slug != p.slug for p in projects):
                    continue  # unattributed (or another project's) sessions are never imported as history
                if since_at is not None and _is_before(ref.updated_at, _iso_precise(since_at)):
                    continue
                if not _is_before(ref.updated_at, target.enabled_at):
                    continue  # live (or of unknown age): left to the regular discover
                row = self._triage_row_for_source(ref.source_key)
                if row is not None and not (row["status"] == "pending" and row["origin"] == "history"):
                    continue  # already decided (dismissed / approved) or waiting as a live item: not new history
                candidates.append((kind, ref, target))
        counts["scanned"] = len(candidates)
        candidates.sort(key=lambda c: parse_iso(c[1].updated_at) or datetime.min.replace(tzinfo=UTC), reverse=True)
        imported = 0
        for kind, ref, target in candidates:
            if limit is not None and imported >= limit:
                break
            cid = self._bind_ref(ref)
            parent = self._native_fork_parent(ref)
            if parent is not None:
                # A parent seen in this same pass (same store) is known locally: bind it before judging the fork.
                pkey = SourceRef(
                    adapter=ref.adapter, environment=ref.environment, store_id=ref.store_id, native_id=parent
                ).source_key
                if pkey in seen and self.state.get_conversation_for_source(pkey) is None:
                    self._bind_ref(seen[pkey])
            if self.state.is_private(cid):
                counts["skipped_private"] += 1
                continue
            gate = self._fork_parent_gate(ref, cid)
            if gate == "private":
                counts["skipped_private"] += 1
                continue
            if gate == "unknown":
                counts["skipped_unverified_origin"] = counts.get("skipped_unverified_origin", 0) + 1
                continue
            decision = self._scope(cid, [ref], cwds=self._ref_cwds(ref))
            if decision.verdict == "deny":
                if decision.reason == "unverified_origin":
                    counts["skipped_unverified_origin"] = counts.get("skipped_unverified_origin", 0) + 1
                continue
            before = self._triage_row(cid, ref.source_key)
            if self.state.upsert_triage_item(
                cid,
                ref.source_key,
                adapter=kind,
                surface=ref.surface,
                title=ref.title,
                cwd=ref.cwd,
                suggested_project=target.slug,
                reason="history",
                origin="history",
            ):
                imported += 1
                if before is None:
                    counts["history_items"] += 1
        counts["triage_items"] = counts["history_items"]
        return ok(counts)

    @staticmethod
    def _ref_cwds(ref: SourceRef) -> list[str]:
        """Every working directory a session was observed in (Claude Code records each ``cwd`` it moved to)."""
        cwds = [str(c) for c in (ref.metadata.get("cwds") or []) if c]
        if ref.cwd:
            cwds.append(str(ref.cwd))
        return list(dict.fromkeys(cwds))

    def _ref_project(self, ref: SourceRef, projects: list[ProjectBinding]) -> ProjectBinding | None:
        """The single project owning every observed location of ``ref`` (``None``: none, ambiguous or forbidden).

        Ownership is the longest registered root (a nested project owns its subtree), judged over every observed
        location: workspaces, every recorded cwd and the session cwd. One location outside, in another project or
        under a forbidden root makes the session unattributed.
        """
        from team_git.scope import _match_cwd

        locations = [str(p) for p in (ref.metadata.get("workspace_paths") or []) if p]
        locations += self._ref_cwds(ref)
        if not locations or ref.metadata.get("workspace_issues"):
            return None
        if any(forbidden_root_reason(loc) for loc in locations):
            return None
        owner: ProjectBinding | None = None
        for loc in dict.fromkeys(locations):
            best = _match_cwd(projects, loc, adapter=ref.adapter, home=None)
            if len(best) != 1:
                return None
            hit = best[0][0]
            if owner is not None and owner.slug != hit.slug:
                return None
            owner = hit
        return owner

    def _touched_boundary(self, ref: SourceRef, projects: list[ProjectBinding], default: str | None) -> str | None:
        """Boundary of a session no single project owns: the latest ``enabled_at`` of any project it touched.

        A session straddling two projects is never judged by the older project's boundary (which would turn the
        younger project's history into "live" items). Untouched sessions keep ``default``.
        """
        from team_git.scope import cwd_inside_project

        locations = [str(p) for p in (ref.metadata.get("workspace_paths") or []) if p] + self._ref_cwds(ref)
        touched = [
            p.enabled_at
            for p in projects
            if parse_iso(p.enabled_at) and any(cwd_inside_project(p, loc) for loc in locations)
        ]
        return max(touched, key=parse_iso) if touched else default

    def _fork_parent_gate(self, ref: SourceRef, cid: str) -> str | None:
        """Privacy contagion of a native fork before anything is triaged: ``"private"``, ``"unknown"`` or ``None``.

        A fork of a private session becomes private (linked, never triaged); a fork whose parent is unknown in the
        very same store cannot have its origin verified and is skipped (fail-closed).
        """
        parent = self._native_fork_parent(ref)
        if parent is None:
            return None
        owners = self._fork_parent_owners(ref, parent, cid)
        private_owner = next((c for c in owners if self.state.is_private(c)), None)
        if private_owner is not None:
            self.state.link_derived_conversation(cid, private_owner)
            return "private"
        return None if owners else "unknown"

    def _triage_row(self, cid: str, source_key: str) -> dict[str, Any] | None:
        row = self.state._one(
            "SELECT status, origin FROM triage_items WHERE conversation_id=? AND source_key=?", (cid, source_key)
        )
        return dict(row) if row is not None else None

    def _triage_row_for_source(self, source_key: str) -> dict[str, Any] | None:
        """Triage state of a source before anything is bound (nothing is created for sessions not imported)."""
        cid = self.state.get_conversation_for_source(source_key)
        return self._triage_row(cid, source_key) if cid else None

    def _fork_parent_owners(self, ref: SourceRef, parent: str, cid: str) -> list[str]:
        """Known conversations of a native fork parent, only ever within the same ``(adapter, environment, store)``."""
        if ref.adapter in NATIVE_FORK_ADAPTERS:
            # Native ids are only unique inside one store: the parent is looked up there and nowhere else.
            owner = self._store_scoped_owner(ref, parent)
            return [owner] if owner is not None and owner != cid else []
        return [c for c in self.state.conversations_for_native_id(parent) if c != cid]

    @staticmethod
    def _native_fork_parent(ref: SourceRef) -> str | None:
        md = ref.metadata or {}
        for key in (
            "forked_from_session_id",
            "forked_from_id",
            "forked_from_thread_id",
            "derived_from",
            "parent_native_id",
        ):
            v = md.get(key)
            if isinstance(v, dict):
                v = v.get("native_id") or v.get("session_id") or v.get("thread_id")
            if v:
                return str(v)
        return None

    def triage_list(self, *, origin: str | None = None) -> ResponseEnvelope:
        if origin in ("all", ""):
            origin = None
        if origin not in (None, "live", "history"):
            return err("invalid_argument", "origin must be live, history or all")
        items = [
            {
                k: i.get(k)
                for k in (
                    "conversation_id",
                    "adapter",
                    "surface",
                    "title",
                    "suggested_project",
                    "status",
                    "reason",
                    "discovered_at",
                    "origin",
                )
            }
            for i in self.state.list_triage_items(status="pending", origin=origin)
        ]
        return ok({"items": items})

    def _history_scope(self, cid: str) -> dict[str, Any]:
        """Turn count and time span of a conversation, read-only, for the user to choose what to share."""
        merged, _ = self._collect(cid)
        events = list(merged.get("events") or [])
        main = next((st.stream_id for st in merged.get("streams") or [] if st.kind == "main"), None)
        turns = list(dict.fromkeys(e.turn_id for e in events if e.stream_id == main and e.turn_id))
        stamps = sorted((at, e.created_at) for e in events if (at := parse_iso(e.created_at)) is not None)
        return {
            "turn_count": len(turns),
            "first_at": stamps[0][1] if stamps else None,
            "last_at": stamps[-1][1] if stamps else None,
        }

    def approve_triage(
        self,
        conversation_id: str,
        *,
        project_slug: str,
        follow: bool = False,
        turn_range: str | None = None,
        all_turns: bool = False,
    ) -> ResponseEnvelope:
        """Approve one triaged conversation. Default: publish it once (the next turns need another decision).

        ``follow`` opts into continuous publishing; it cannot be combined with ``turn_range`` and is refused for a
        conversation imported from history, which also needs an explicit scope (``turn_range`` or ``all_turns``).
        """
        if follow and turn_range:
            return err("invalid_argument", "--follow cannot be combined with --turns")
        if turn_range and all_turns:
            return err("invalid_argument", "--turns cannot be combined with --all-turns")
        project = self.config.get_project(project_slug)
        if project is None:
            return err("unknown_project")
        try:
            parse_turn_range(turn_range)  # nothing is recorded for a request that cannot even be read
        except ServiceError as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        try:
            if self.state.is_private(conversation_id):
                return held("private")
            rows = [i for i in self.state.list_triage_items(status=None) if i["conversation_id"] == conversation_id]
            if any(i.get("origin") == "history" for i in rows) and not any(i.get("origin") == "live" for i in rows):
                if follow:
                    return err("history_follow_refused", "a conversation imported from history is shared only once")
                if not turn_range and not all_turns:
                    try:
                        span = self._history_scope(conversation_id)
                    except ServiceError as exc:
                        return err(exc.code, str(exc), retryable=exc.retryable)
                    return held(
                        "history_scope_required",
                        {
                            "conversation_id": conversation_id,
                            **span,
                            "message": "specify --turns N-M or --all-turns",
                        },
                    )
            before = self.state.get_conversation(conversation_id) or {}
            undo = {
                "binding_slug": before.get("binding_slug"),
                "publish_mode": before.get("publish_mode"),
                "native_approved": (before.get("metadata") or {}).get("native_approved"),
                "triage": [(i["source_key"], i["status"]) for i in rows],
            }
            self.state.set_binding(conversation_id, project_slug)
            extra: dict[str, Any] = {}
            if follow and self._locked_roots(conversation_id, project):
                # Approved is the CLI / Desktop session; the T3 thread it belongs to keeps its own lock.
                self.state.update_metadata(conversation_id, native_approved=True)
                self.state.set_publish_mode(conversation_id, "manual")
                extra = {"follow_effective": False, "follow_blocked_reason": "t3_thread_locked"}
            elif follow:
                self.state.set_publish_mode(conversation_id, "follow")
                extra = {"follow_effective": True}
            else:
                self.state.set_publish_mode(conversation_id, "manual")  # never ``native_approved``: one shot only
                extra = {"follow_effective": False}
            self.state.set_triage_status(conversation_id, "approved")
        except StateError as exc:
            return err("state_error", str(exc))
        env = self.stage(
            conversation_id,
            trigger="manual",  # the user picked exactly this conversation
            actor="user",
            project_slug=project_slug,
            now=True,
            turn_range=turn_range,
            one_shot_approved=not follow,
        )
        if env.status == "error" or (env.status == "held" and env.error_code != "confirm_required"):
            # Nothing was approved in the end (refused, held by the gate, source gap, ...): the decision stays open.
            # A follow that never started must not make discover retry it on its own.
            self._undo_triage_approval(conversation_id, undo)
            return env
        return replace(
            env, data={**env.data, **extra, "publish_mode": "follow" if extra.get("follow_effective") else "manual"}
        )

    def _undo_triage_approval(self, cid: str, undo: dict[str, Any]) -> None:
        try:
            self.state.set_binding(cid, undo["binding_slug"])
            if undo["publish_mode"] and not self.state.is_private(cid):
                self.state.set_publish_mode(cid, undo["publish_mode"])
            meta = (self.state.get_conversation(cid) or {}).get("metadata") or {}
            if meta.get("native_approved") != undo["native_approved"]:
                self.state.update_metadata(cid, native_approved=undo["native_approved"])
            for source_key, status in undo["triage"]:
                self.state.set_triage_status(cid, status, source_key=source_key)
        except StateError:
            pass  # e.g. marked private meanwhile: that decision wins

    def dismiss_history_triage(self) -> ResponseEnvelope:
        return ok({"dismissed": self.state.dismiss_history_triage(), "origin": "history"})

    def dismiss_triage(self, conversation_id: str) -> ResponseEnvelope:
        n = self.state.set_triage_status(conversation_id, "dismissed")
        return ok({"dismissed": n})

    def bind_triage_project(self, conversation_id: str, project_slug: str) -> ResponseEnvelope:
        if self.config.get_project(project_slug) is None:
            return err("unknown_project")
        if self.state.is_private(conversation_id):
            return held("private")
        self.state.set_binding(conversation_id, project_slug)
        return ok({"conversation_id": conversation_id, "project_slug": project_slug})

    # ---------------------------------------------------------------- privacy

    def mark_private(self, conversation_ref: str) -> ResponseEnvelope:
        try:
            cid = self.resolve_conversation(conversation_ref)
        except ServiceError as exc:
            return err(exc.code)
        res = self.state.mark_private(cid, reason="user")
        conv = self.state.get_conversation(cid) or {}
        published = bool(conv.get("share_id") and self.state.list_catalog(share_id=conv["share_id"]))
        env = ok(
            {
                "conversation_id": cid,
                "cancelled_queue_items": res["cancelled_queue_items"],
                "descendants": len(res["conversations"]) - 1,
                "already_published_share_id": conv.get("share_id") if published else None,
            }
        )
        return self._with_thread_status(env, conversation_ref)

    def unprivate(self, conversation_ref: str, *, confirm: bool = False) -> ResponseEnvelope:
        """Lift the private mark of exactly this conversation. A user command: never offered through MCP.

        Nothing is published by it: the conversation becomes ``manual``, a T3 thread is locked, and cancelled queue
        items stay cancelled.
        """
        return self._with_thread_status(self._unprivate(conversation_ref, confirm=confirm), conversation_ref)

    def _unprivate(self, conversation_ref: str, *, confirm: bool) -> ResponseEnvelope:
        try:
            cid = self.resolve_conversation(conversation_ref)
        except ServiceError as exc:
            return err(exc.code)
        if not self.state.is_private(cid):
            return ok({"conversation_id": cid, "private": False, "changed": False})
        if not confirm:
            return held("confirmation_required", {"conversation_id": cid, "message": "repeat with --confirm"})
        if (self.state.get_conversation(cid) or {}).get("privacy_state") == "private":
            self.state.clear_private(cid)
        if self.state.is_private(cid):  # an ancestor is private; its mark has to be lifted on its own
            return held("inherited_private", {"conversation_id": cid, "private": True})
        return ok({"conversation_id": cid, "private": False, "changed": True, "publish_mode": "manual"})

    # ------------------------------------------------------------------ sync

    def sync_push(self) -> ResponseEnvelope:
        """Bring the remote up to this device's branch. ``offline_discarded`` counts conversations to push again.

        With a remote, revisions reach the branch only through their own push, so what is left to send here are
        withdrawal markers written while the remote could not be reached.
        """
        from team_git.git_sync.plumbing import (
            GitSyncError,
            member_branch_ref,
            push_member_branch,
            repo_lock,
            resolve_ref,
        )

        def unsent(code: str) -> ResponseEnvelope:
            push = {"ok": False, "status": "error", "error_code": code, "retryable": True}
            return ok({"push": push, "offline_discarded": self._offline_discarded()})

        if not self._has_remote():
            return err("no_remote")
        uid, did = self.config.author, self.config.device_id
        try:
            with repo_lock(self.bare, "publish"):
                if not self._reconcile_own_branch(True):
                    return unsent("remote_unavailable")
                if self._unsent_revisions(resolve_ref(self.bare, member_branch_ref(uid, did))):
                    return unsent("unsent_revisions")
                data = {
                    "push": push_member_branch(self.bare, uid, did, remote=self.remote),
                    "offline_discarded": self._offline_discarded(),
                }
            if self._main_pending():
                data["push_main"] = self._update_registry(lambda reg: None).data.get("push", {})
            return ok(data)
        except GitSyncError as exc:
            return err(exc.code, retryable=True)
        except ServiceError as exc:
            return err(exc.code, retryable=exc.retryable)

    def sync_pull(self) -> ResponseEnvelope:
        from team_git.git_sync.plumbing import GitSyncError, fetch_team_refs, remote_member_ref, resolve_ref
        from team_git.git_sync.verify import verify_member_branch

        if not self._has_remote():
            return err("no_remote")
        try:
            fetched = fetch_team_refs(
                self.bare,
                self.registry(),
                remote=self.remote,
                accept_main=self._accept_main,
                exclude=frozenset({(self.config.author, self.config.device_id)}),
            )
        except GitSyncError as exc:
            return err(exc.code, retryable=True)
        registry = self.registry()
        report: dict[str, Any] = {"branches": [], "fetch_errors": len(fetched.errors)}
        untrusted = "refs/team-remote/main" in fetched.errors
        if untrusted:
            # The previous trusted TEAM.toml stays in force; members it names are still synchronized below.
            report["errors"] = ["team_toml_unverified"]
        for m in registry.members:
            if m.revoked or (m.uid == self.config.author and m.did == self.config.device_id):
                continue
            branch = f"members/{m.uid}/{m.did}"
            candidate = remote_member_ref(m.uid, m.did)
            if resolve_ref(self.bare, candidate) is None:
                continue
            trusted = self.state.get_trusted_tip(branch)
            res = verify_member_branch(
                self.bare, uid=m.uid, did=m.did, candidate_ref=candidate, trusted_tip_oid=trusted, registry=registry
            )
            entry: dict[str, Any] = {"branch": branch, "ok": bool(res.get("ok"))}
            if not res.get("ok"):
                entry["errors"] = sorted({str(e).split(":", 1)[0] for e in res.get("errors") or []})
                report["branches"].append(entry)
                continue  # bad branch: alert, do not block other members, do not advance trusted tip
            # Withdrawals first, then index new revisions.
            withdrawn: set[tuple[str, str]] = set()
            for w in res.get("withdrawals") or []:
                rid = None if w["revision_id"] in ("*", "_all") else w["revision_id"]
                self._apply_withdrawal(w["share_id"], rid, branch=branch)
                withdrawn.add((w["share_id"], w["revision_id"]))
            added = 0
            for rev in res.get("revisions") or []:
                gone = (
                    rev.get("withdrawn")
                    or (rev["share_id"], rev["revision_id"]) in withdrawn
                    or (rev["share_id"], "*") in withdrawn
                    or self.state.is_withdrawn(rev["share_id"], rev["revision_id"], branch=branch)
                )
                self.state.upsert_catalog(branch=branch, revision={**rev, "withdrawn": gone})
                if gone:
                    continue
                try:
                    view, bundle_files, objects = self._load_revision(
                        self.state.get_catalog(rev["share_id"], rev["revision_id"], branch=branch)
                    )
                except ServiceError:
                    continue
                self._index_revision(view.manifest, view.events, bundle_files, objects)
                added += 1
            if res.get("verified_tip"):
                self.state.set_trusted_tip(branch, res["verified_tip"])
            entry.update(new_revisions=added, withdrawals=len(withdrawn))
            report["branches"].append(entry)
        self.state.set_sync_status("last_pull", {"at": _iso(self.now())})
        return replace(ok(report), error_code="team_toml_unverified" if untrusted else None)

    def sync(self, *, pull: bool = True, push: bool = True) -> ResponseEnvelope:
        try:  # find what changed while nobody was looking (registered projects only), then send what is due
            data: dict[str, Any] = {"discover": self.discover_and_triage().data}
        except Exception as exc:  # an unreadable source must not stop the queue, the push or the pull
            data = {"discover": {"error_code": "discover_failed", "error_type": type(exc).__name__}}
        data["due"] = self.process_due().data
        if push:
            p = self.sync_push()
            data["push"] = p.data if p.status != "error" else {"error_code": p.error_code}
        if pull:
            p = self.sync_pull()
            data["pull"] = p.data if p.status != "error" else {"error_code": p.error_code}
            if p.error_code == "team_toml_unverified":
                return replace(ok(data), error_code=p.error_code)
        return ok(data)

    def _apply_withdrawal(self, share_id: str, revision_id: str | None, *, branch: str) -> None:
        """A marker only reaches what its own branch published: share ids are chosen by their authors (F9)."""
        _, author, device_id = branch.split("/")
        self.state.record_withdrawal(share_id, revision_id=revision_id, branch=branch)
        self.state.mark_catalog_withdrawn(share_id, revision_id, branch=branch)
        self.index.remove_share_or_revision(share_id, revision_id, author=author, device_id=device_id)
        self._purge_managed_sources(share_id, revision_id, author=author, device_id=device_id)

    def _purge_managed_sources(self, share_id: str, revision_id: str | None, *, author: str, device_id: str) -> int:
        """Remove read-only managed ``source/`` copies of withdrawn revisions; NEVER touch ``work/``."""
        from team_git.fork import DEV_SOURCE_DIRNAME, _rmtree

        n = 0
        for f in self.state.list_forks(source_share_id=share_id):
            if (f["source_author"], f["source_device_id"]) != (author, device_id):
                continue
            if revision_id and f["source_revision_id"] != revision_id:
                continue
            for cand in (
                Path(f["target_dir"]) / "source" if f.get("target_dir") else None,
                Path(f["work_dir"]) / DEV_SOURCE_DIRNAME if f.get("work_dir") and f["kind"] == "dev" else None,
            ):
                if cand is not None and cand.exists() and cand.name in ("source", DEV_SOURCE_DIRNAME):
                    _rmtree(cand)
                    n += 1
            self.state.update_fork_status(f["fork_id"], "withdrawn")
        return n

    def _own_revisions(self, share_id: str, revision_id: str | None) -> bool:
        rows = self.state.list_catalog(branch=self.branch, share_id=share_id, include_withdrawn=True)
        return any(revision_id in (None, c["revision_id"]) for c in rows)

    def unshare(self, share_id: str, revision_id: str | None = None, reason: str = "") -> ResponseEnvelope:
        from team_git.git_sync.plumbing import GitSyncError, commit_withdrawal_to_bare_repo, repo_lock
        from team_git.security.signing import SigningError

        cid = self.state.get_conversation_by_share(share_id)
        if cid is None:
            return err("not_own_share", "only shares published from this device can be withdrawn here")
        if revision_id in ("", "*", "all"):
            revision_id = None
        if revision_id is None:
            # Pause first (fail-safe): even if the marker cannot be written, nothing is published again. Withdrawing a
            # single revision only hides that one; the conversation goes on (U3).
            self.state.set_publish_mode(cid, "paused")
            self.state.cancel_conversation(cid, reason="unshared")
        key = self.config.signing_key_path
        if not key or not Path(key).is_file():
            return err("signing_key_missing", "withdrawal markers must be signed")
        try:
            # Same lock as publishing: a withdrawal never interleaves with a publish of the same share.
            with repo_lock(self.bare, "publish"):
                known = self._own_revisions(share_id, revision_id)
                self._reconcile_own_branch()
                commit = None
                if self._own_revisions(share_id, revision_id) or not known:  # else it was discarded: nothing to mark
                    commit = commit_withdrawal_to_bare_repo(
                        self.bare,
                        uid=self.config.author,
                        did=self.config.device_id,
                        share_id=share_id,
                        revision_id=revision_id or "",
                        reason=(reason or "")[:200],
                        signing_key_path=Path(key),
                    )
                self._apply_withdrawal(share_id, revision_id, branch=self.branch)
        except (GitSyncError, ServiceError) as exc:
            return err(exc.code, retryable=exc.retryable)
        except (SigningError, OSError):
            return err("withdrawal_failed")
        push: dict[str, Any] = {"ok": False, "status": "no_remote"}
        if self._has_remote():
            p = self.sync_push()
            push = p.data.get("push", {}) if p.status != "error" else {"ok": False, "error_code": p.error_code}
        return ok(
            {
                "share_id": share_id,
                "revision_id": revision_id or "*",
                "commit": commit,
                "push": push,
                "note": "Git history and manual copies cannot be erased remotely; rotate leaked secrets.",
            }
        )

    # --------------------------------------------------------------- reading

    def _load_revision(self, cat: dict[str, Any] | None) -> tuple[BundleView, dict[str, bytes], dict[str, bytes]]:
        from team_git.git_sync.plumbing import read_blob_from_commit

        if cat is None:
            raise ServiceError("revision_not_found")
        commit = cat["commit_oid"]
        mpath = cat["manifest_path"]
        prefix = mpath.rsplit("/", 1)[0]
        try:
            raw = read_blob_from_commit(self.bare, commit, mpath)
        except Exception as exc:
            raise ServiceError("revision_unreadable") from exc
        manifest = RevisionManifest.from_dict(json.loads(raw.decode("utf-8")))
        files: dict[str, bytes] = {"manifest.json": raw}
        for e in manifest.entries:
            try:
                files[e.path] = read_blob_from_commit(self.bare, commit, f"{prefix}/{e.path}")
            except Exception:
                continue
        objects: dict[str, bytes] = {}
        for a in manifest.attachments:
            if a.object_path:
                try:
                    objects[a.object_path] = read_blob_from_commit(self.bare, commit, a.object_path)
                except Exception:
                    continue
        events: list[EventRecord] = []
        for s in manifest.streams:
            data = files.get(s.messages_path or "messages.jsonl", b"")
            for line in data.decode("utf-8").split("\n"):
                if line.strip():
                    events.append(EventRecord.from_dict(json.loads(line)))
        return BundleView(manifest=manifest, events=events), files, objects

    def _delta(self, cat: dict[str, Any], view: BundleView, base_rid: str | None) -> Any:
        """Delta vs the read baseline; a forked share without a baseline is compared along ``forked_from``."""
        if base_rid and base_rid == cat["revision_id"]:
            return None
        base = None
        if base_rid:
            bc = self.state.get_catalog(cat["share_id"], base_rid, branch=cat["branch"])
            base = self._load_revision(bc)[0] if bc else None
        forked = None
        ff = view.manifest.forked_from
        if base is None and ff is not None:
            origin = f"members/{ff.author}/{ff.device_id}"
            fc = self.state.get_catalog(ff.share_id, ff.revision_id, branch=origin)
            if fc and not fc["withdrawn"] and not self.state.is_withdrawn(ff.share_id, ff.revision_id, branch=origin):
                try:
                    forked = self._load_revision(fc)[0]
                except ServiceError:
                    forked = None
        return compute_delta(base, view, forked_from_bundle=forked)

    def feed(
        self, *, project: str | None = None, author: str | None = None, unread_only: bool = False, limit: int = 50
    ) -> ResponseEnvelope:
        latest: dict[tuple[str, str], dict[str, Any]] = {}
        for c in self.state.list_catalog(project=project, author=author):
            if unread_only and c["is_own"]:
                continue  # what this device published itself is never news
            latest[(c["branch"], c["share_id"])] = c
        items = []
        for (branch, sid), c in sorted(latest.items(), key=lambda kv: kv[1]["created_at"], reverse=True)[:limit]:
            if self.state.is_withdrawn(sid, c["revision_id"], branch=branch):
                continue
            base_rid = self.state.get_read_baseline(branch, sid)
            summary: dict[str, Any] = {}
            try:
                target, _, _ = self._load_revision(c)
                d = self._delta(c, target, base_rid)
                if d is None:
                    summary = {"new_turns": 0, "first_view": False, "up_to_date": True}
                else:
                    summary = {
                        **d.summary(),
                        "first_view": d.first_view,
                        "new_turns_by_kind": d.new_turns,
                        "compared_files_against": d.compared_files_against,
                    }
            except ServiceError:
                summary = {"unavailable": True}
            if unread_only and summary.get("up_to_date"):
                continue
            items.append(
                {
                    "branch": branch,
                    "author": c["author"],
                    "device_id": c["device_id"],
                    "project": c["project"],
                    "share_id": sid,
                    "revision_id": c["revision_id"],
                    "title": c["title"],
                    "created_at": c["created_at"],
                    "is_own": c["is_own"],
                    "last_seen_revision_id": base_rid,
                    "delta": summary,
                }
            )
        unread = sum(1 for i in items if not i["is_own"] and not i["delta"].get("up_to_date"))
        return ok({"items": items, "unread": unread})

    def export_feed_inbox(
        self,
        *,
        project: str | None = None,
        author: str | None = None,
        unread_only: bool = False,
        limit: int = 50,
        out_dir: Path | None = None,
    ) -> ResponseEnvelope:
        """``feed --html``: a static, script-free inbox of the feed. Never advances a read baseline."""
        from team_git.export_static import InboxExportError, export_feed_inbox

        feed = self.feed(project=project, author=author, unread_only=unread_only, limit=limit)
        items = [i for i in feed.data.get("items") or [] if not i.get("withdrawn")]
        views: dict[tuple[str, str], BundleView] = {}
        for item in items:
            cat = self.state.get_catalog(item["share_id"], item["revision_id"], branch=item["branch"])
            if cat is None or cat["withdrawn"]:
                continue
            try:
                views[(item["share_id"], item["revision_id"])] = self._load_revision(cat)[0]
            except ServiceError:
                continue
        target = Path(out_dir) if out_dir else self.default_export_dir() / "inbox"
        try:
            res = export_feed_inbox(items, views, target)
        except InboxExportError as exc:
            return err(exc.code, str(exc))
        return ok({**res, "unread": feed.data.get("unread", 0)})

    def search(
        self,
        query: str,
        *,
        project: str | None = None,
        author: str | None = None,
        share_id: str | None = None,
        revision_id: str | None = None,
        limit: int = 20,
    ) -> ResponseEnvelope:
        hits = [
            h.to_dict()
            for h in self.index.search(
                query, project=project, author=author, share_id=share_id, revision_id=revision_id, limit=limit
            )
            if not self.state.is_withdrawn(h.share_id, h.revision_id, branch=f"members/{h.author}/{h.device_id}")
        ]
        return ok({"hits": hits})

    def read(
        self,
        share_id: str,
        *,
        revision_id: str | None = None,
        since_revision_id: str | None = None,
        offset: int = 0,
        limit: int = 500,
    ) -> ResponseEnvelope:
        cat = self.state.get_catalog(share_id, revision_id)
        if cat is None:
            return err("revision_not_found")
        if cat["withdrawn"] or self.state.is_withdrawn(share_id, cat["revision_id"], branch=cat["branch"]):
            return err("withdrawn")
        try:
            view, files, objects = self._load_revision(cat)
        except ServiceError as exc:
            return err(exc.code)
        base_rid = since_revision_id or self.state.get_read_baseline(cat["branch"], share_id)
        delta = self._delta(cat, view, base_rid)
        m = view.manifest
        evs = [e.to_dict() for e in view.events]
        return ok(
            {
                "branch": cat["branch"],
                "share_id": share_id,
                "revision_id": cat["revision_id"],
                "manifest": {k: v for k, v in m.to_canonical_dict().items() if k not in ("entries", "signature")},
                "verification": {
                    "verified": True,
                    "commit": cat["commit_oid"],
                    "signed": bool(m.signature),
                    "is_own": cat["is_own"],
                },
                "delta": delta.to_dict() if delta else {"first_view": False, "up_to_date": True},
                "events": evs[offset : offset + limit],
                "total_events": len(evs),
                "files": [
                    {**a.to_dict(), "available": a.mode != "reference" and (a.object_path or "") in objects}
                    for a in m.attachments
                ],
                "handoff": files.get("HANDOFF.md", b"").decode("utf-8", "replace"),
                "since_revision_id": base_rid if base_rid != cat["revision_id"] else None,
                "revisions": [
                    {
                        "revision_id": r["revision_id"],
                        "parent_revision_id": r["parent_revision_id"],
                        "created_at": r["created_at"],
                        "title": r["title"],
                    }
                    for r in self.state.list_catalog(share_id=share_id, branch=cat["branch"])
                    if not self.state.is_withdrawn(share_id, r["revision_id"], branch=cat["branch"])
                ],
            }
        )

    def mark_read(self, branch: str, share_id: str, revision_id: str) -> ResponseEnvelope:
        if self.state.get_catalog(share_id, revision_id, branch=branch) is None:
            return err("revision_not_found")
        self.state.set_read_baseline(branch, share_id, revision_id)
        return ok({"branch": branch, "share_id": share_id, "last_seen_revision_id": revision_id})

    # ------------------------------------------------------------------ fork

    def fork(
        self,
        share_id: str,
        revision_id: str | None = None,
        *,
        mode: str | None = None,
        confirm_gaps: bool = False,
        request_id: str | None = None,
        title: str | None = None,
        launcher: Any = None,
        allow_launch: bool = True,
    ) -> ResponseEnvelope:
        """``allow_launch=False`` (MCP) never launches anything, whatever launcher this service was built with."""
        cat = self.state.get_catalog(share_id, revision_id)
        if cat is None:
            return err("revision_not_found", request_id=request_id)
        # Withdrawal beats any cached fork request (C34).
        if cat["withdrawn"] or self.state.is_withdrawn(share_id, cat["revision_id"], branch=cat["branch"]):
            return err("withdrawn", request_id=request_id)
        if request_id:
            prev = self.state.get_sync_status(f"fork_request:{request_id}")
            if prev and prev.get("status") in ("prepared", "launched"):
                return ok(prev, status=prev["status"], request_id=request_id)
        try:
            view, files, objects = self._load_revision(cat)
        except ServiceError as exc:
            return err(exc.code, request_id=request_id)
        m = view.manifest
        fork_mode = mode or ("dev" if m.kind == "dev" and m.code_ref else "relay")
        if fork_mode not in ("dev", "relay"):
            return err("invalid_mode", request_id=request_id)
        proj = self.config.get_project(m.project)
        fork_id = ("f_" + hashlib.sha256(request_id.encode()).hexdigest()[:16]) if request_id else None
        res = prepare_or_launch_fork(
            manifest=m,
            bundle_files=files,
            object_files=objects,
            mode=fork_mode,  # type: ignore[arg-type]
            forks_root=Path(self.config.forks_root or Path.home() / "TeamShare" / "forks"),
            trusted_repositories=dict(proj.trusted_repositories) if proj else {},
            source_git_commit=cat["commit_oid"],
            project_slug=m.project,
            confirm_gaps=confirm_gaps,
            fork_id=fork_id,
            launcher=None if not allow_launch else (launcher if launcher is not None else self.launcher),
            state=self.state,
            title=title,
            registry=None if cat["is_own"] else self.registry(),
        )
        data = res.to_dict()
        if res.status in ("prepared", "launched") and not res.readonly_degraded:
            self.state.set_read_baseline(cat["branch"], share_id, cat["revision_id"])
            origin = Origin(
                author=m.author,
                device_id=m.device_id,
                share_id=m.share_id,
                revision_id=m.revision_id,
                git_commit=cat["commit_oid"],
            )
            cid = self.state.create_conversation(
                binding_slug=m.project if proj else None,
                publish_mode="manual",
                metadata={
                    "forked_from": origin.to_dict(),
                    "kind": fork_mode,
                    "code_ref": m.code_ref.to_dict() if m.code_ref and fork_mode == "dev" else None,
                    "work_dir": res.work_dir,
                    "worktree_dir": res.worktree_dir,
                    "fork_id": res.fork_id,
                },
            )
            for a in m.attachments:
                self.state.seed_file_version(cid, a.logical_path, a.file_version, a.sha256, a.bytes)
            if res.t3_thread_id:
                t3 = self.adapter("t3")
                sref = SourceRef(
                    adapter="t3",
                    environment=t3.environment_id,
                    store_id=t3.store_id,
                    native_id=res.t3_thread_id,
                    surface="t3",
                )
                self._bind_ref(sref, conversation_id=cid)
            data["conversation_id"] = cid
        if request_id and res.status in ("prepared", "launched"):
            self.state.set_sync_status(f"fork_request:{request_id}", data)
        if res.status == "error":
            return ResponseEnvelope(status="error", data=data, error_code=res.error_code, request_id=request_id)
        if res.status == "held":
            return ResponseEnvelope(status="held", data=data, error_code=res.error_code, request_id=request_id)
        return ok(data, status=res.status, request_id=request_id)

    def link_fork_thread(self, fork_id: str, thread_id: str) -> ResponseEnvelope:
        """Bind a user-created T3 thread (prepared path) to the fork's local conversation."""
        rec = self.state.get_fork(fork_id)
        if rec is None:
            return err("fork_not_found")
        t3 = self.adapter("t3")
        sref = t3.ref_for_thread(thread_id)
        if sref is None:
            return err("thread_not_found")
        target = None
        for row in self.state._all("SELECT conversation_id, metadata_json FROM conversations"):
            if json.loads(row["metadata_json"] or "{}").get("fork_id") == fork_id:
                target = str(row["conversation_id"])
        if target is None:
            return err("fork_conversation_missing")
        self._bind_ref(sref, conversation_id=target)
        self.state.update_fork_status(fork_id, rec["status"], t3_thread_id=thread_id)
        return ok({"conversation_id": target, "fork_id": fork_id})

    # ------------------------------------------------------------- registry

    def _t3_project_info(self, project_id: str | None) -> dict[str, Any] | None:
        if not project_id:
            return None
        try:
            for item in self.adapter("t3").list_projects():
                if item["project_id"] == project_id:
                    return item
        except Exception:
            return None
        return None

    def _unregistered_t3_project_payload(self, refs: list[SourceRef]) -> dict[str, Any] | None:
        primary = next((r for r in refs if r.adapter == "t3" and r.project_id), None)
        if primary is None or not primary.project_id:
            return None
        info = self._t3_project_info(primary.project_id) or {}
        return project_candidate(
            self.config,
            primary.project_id,
            title=str(info.get("title") or ""),
            workspace_root=str(info.get("workspace_root") or primary.cwd or ""),
        )

    def list_projects(self, *, include_t3: bool = False) -> ResponseEnvelope:
        """Read-only list of registered project bindings, plus local T3 projects when T3 is in use.

        Local T3 projects are looked up only when a project enables T3 or ``include_t3`` asks for them: otherwise
        nothing under the T3 data directory is touched.
        """

        by_t3_id: dict[str, ProjectBinding] = {}
        for p in self.config.projects:
            for pid in p.t3_project_ids:
                by_t3_id[pid] = p
        taken = {p.slug for p in self.config.projects}
        items: list[dict[str, Any]] = []
        seen_slugs: set[str] = set()
        t3_projects: list[dict[str, Any]] = []
        if include_t3 or self.t3_allowed():
            if include_t3:
                self.include_t3 = True  # ``projects --include-t3`` is this command's opt-in
            try:
                t3_projects = self.adapter("t3").list_projects()
            except Exception:
                t3_projects = []
        for tp in t3_projects:
            pid = str(tp["project_id"])
            title = str(tp.get("title") or "")
            workspace_root = str(tp.get("workspace_root") or "")
            reg = by_t3_id.get(pid)
            forbidden_reason = forbidden_root_reason(workspace_root) if workspace_root else None
            if reg is not None:
                seen_slugs.add(reg.slug)
                slug = reg.slug
                suggested = reg.slug
            else:
                slug = ""
                suggested = suggest_project_slug(title, workspace_root, taken=taken)
                taken.add(suggested)
            items.append(
                {
                    "t3_project_id": pid,
                    "title": title or (Path(workspace_root).name if workspace_root else pid),
                    "workspace_root": workspace_root,
                    "registered": reg is not None,
                    "slug": slug,
                    "suggested_slug": suggested,
                    "forbidden_reason": forbidden_reason,
                    "can_register": forbidden_reason is None,
                    "allowed_roots": list(reg.allowed_roots)
                    if reg is not None
                    else ([workspace_root] if workspace_root and forbidden_reason is None else []),
                    "enabled_sources": list(reg.enabled_sources) if reg is not None else ["t3"],
                    "binary_policy": reg.binary_policy if reg is not None else "confirm",
                    "auto_publish": bool(reg.auto_publish) if reg is not None else True,
                    "source": "t3",
                }
            )
        for p in self.config.projects:
            if p.slug in seen_slugs:
                continue
            items.append(
                {
                    "t3_project_id": p.t3_project_ids[0] if p.t3_project_ids else "",
                    "t3_project_ids": list(p.t3_project_ids),
                    "title": p.slug,
                    "workspace_root": p.allowed_roots[0] if p.allowed_roots else "",
                    "registered": True,
                    "slug": p.slug,
                    "suggested_slug": p.slug,
                    "forbidden_reason": None,
                    "can_register": True,
                    "allowed_roots": list(p.allowed_roots),
                    "enabled_sources": list(p.enabled_sources),
                    "binary_policy": p.binary_policy,
                    "auto_publish": bool(p.auto_publish),
                    "source": "config",
                }
            )
        registered_count = sum(1 for item in items if item["registered"])
        return ok({"items": items, "registered_count": registered_count, "total_count": len(items)})

    def _save_projects(self) -> None:
        self.save()
        self._adapters.clear()
        self.state.consent_changed()  # after saving: a push that starts over because of it must find the new file

    def register(self, slug: str, *, require_explicit_sources: bool = False, **kwargs: Any) -> ResponseEnvelope:
        """Register (or with ``replace=True`` update) a project.

        ``require_explicit_sources``: a new project must name its sources (``source_required`` otherwise, with a
        stat-only probe of the clients installed here in ``data.detected``).
        """
        t3_ids = kwargs.get("t3_project_ids") or []
        if t3_ids and not self.t3_allowed():
            # The forbidden-root check of a T3 project reads T3. Registering a project that enables T3 is itself the
            # opt-in; anything else must not touch ~/.t3 and is refused rather than left unchecked (fail-closed).
            sources = kwargs.get("enabled_sources")
            existing = self.config.get_project(slug)
            if isinstance(sources, list):
                enables_t3 = "t3" in sources
            else:  # sources not given: a new project defaults to ["t3"] unless explicit sources are required
                enables_t3 = existing is None and not require_explicit_sources
            if not enables_t3 and not (existing is None and require_explicit_sources and not isinstance(sources, list)):
                return err("t3_not_enabled", "no project enables T3: pass --include-t3 to register a T3 project")
            if not enables_t3:
                t3_ids = []  # refused below as source_required, without reading T3
        for pid in t3_ids:
            info = self._t3_project_info(str(pid))
            root = str((info or {}).get("workspace_root") or "")
            if root:
                reason = forbidden_root_reason(root)
                if reason:
                    return err("register_refused", f"refusing forbidden T3 project root ({reason})")
        try:
            binding = register_project(self.config, slug, require_explicit_sources=require_explicit_sources, **kwargs)
        except ConfigError as exc:
            if str(exc).startswith("source_required"):
                from team_git.adapters.registry import probe_installed_sources

                return err(
                    "source_required",
                    "pass --source claude_code|codex|antigravity|t3 (repeatable)",
                    data={"detected": probe_installed_sources(self.config, include_t3=False)},
                )
            return err("register_refused", str(exc))
        self._save_projects()
        return ok({"project": asdict(binding), "readers": "all members of the team repository"})

    def unregister(self, slug: str) -> ResponseEnvelope:
        """Stop future publishing for ``slug`` without deleting already-published history.

        Consent is withdrawn before the configuration changes: a crash in between leaves threads locked, never shared.
        """
        if self.config.get_project(slug) is None:
            return err("unknown_project", f"project {slug!r} is not registered")
        cancelled = 0
        with self.state.transaction():
            revoked = self.state.revoke_project_grants(slug)
            for item in self.state.list_publish_queue():
                if item["status"] not in PENDING_QUEUE_STATUSES:
                    continue
                conv = self.state.get_conversation(item["conversation_id"]) or {}
                found = item["project_slug"] or conv.get("binding_slug")
                if found is None:  # a push that is running right now only knows its T3 project
                    project = self._thread_project(item["conversation_id"])
                    found = project.slug if project else None
                if slug in (found, conv.get("binding_slug")):
                    cancelled += int(self.state.cancel_publish(item["request_id"], reason="project_unregistered"))
            self.state.clear_binding_for_project(slug)
        unregister_project(self.config, slug)
        self._save_projects()
        return ok(
            {
                "slug": slug,
                "unregistered": True,
                "cancelled_queued": cancelled,
                "locked_threads": revoked,
                "history_preserved": True,
            }
        )

    def add_member(self, uid: str, did: str, key_id: str, public_key: str, role: str = "member") -> ResponseEnvelope:
        """Admin: register a device in ``main:TEAM.toml`` (signed) and push main."""
        device = TeamMemberDevice(uid=uid, did=did, key_id=key_id, public_key=public_key, role=role)
        return self._update_registry(lambda reg: upsert_member_device(reg, device))

    def revoke_member(self, uid: str, did: str, *, explicit_admin: bool = False) -> ResponseEnvelope:
        """Admin: mark a device ``revoked`` in ``main:TEAM.toml`` (signed) and push main.

        The device is looked up in the newest verified ``main`` (fetched first), never in a stale local copy.
        ``explicit_admin`` (``members revoke``) requires a ``role = "admin"`` device like the other members commands.
        """

        def change(reg: TeamRegistry) -> None:
            if not revoke_member_device(reg, uid, did):
                raise ConfigError(f"device_not_found: {uid}/{did}")

        env = self._update_registry(change, explicit_admin=explicit_admin)
        return replace(env, data={**env.data, "revoked": f"{uid}/{did}"}) if env.status == "ok" else env

    def _main_pending(self) -> bool:
        """True while this admin's own ``TEAM.toml`` changes have not reached the remote."""
        from team_git.git_sync.plumbing import MAIN_REF, REMOTE_PREFIX, is_ancestor, resolve_ref

        local, remote = resolve_ref(self.bare, MAIN_REF), resolve_ref(self.bare, REMOTE_PREFIX + "main")
        return local is not None and local != remote and not (remote and is_ancestor(self.bare, local, remote))

    def _update_registry(
        self, change: Callable[[TeamRegistry], Any], *, explicit_admin: bool = False
    ) -> ResponseEnvelope:
        """Apply ``change`` on top of the newest trusted ``TEAM.toml`` *and* everything this admin did offline (F8)."""
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.verify import active_admins, verify_main_chain

        has_remote = self._has_remote()
        me = (self.config.author, self.config.device_id)
        try:
            with pl.repo_lock(self.bare, "team-admin"):
                if has_remote:
                    try:
                        fetched = pl.fetch_team_refs(
                            self.bare,
                            self.registry(),
                            remote=self.remote,
                            accept_main=self._accept_main,
                            main_only=True,
                        )
                    except pl.GitSyncError as exc:
                        if not exc.retryable:
                            raise  # offline is fine: the change is kept locally and pushed later
                    else:
                        if f"{pl.REMOTE_PREFIX}main" in fetched.errors:
                            # The remote main failed verification: never build a change on an older copy of it.
                            return err("main_unverified", fetched.errors[f"{pl.REMOTE_PREFIX}main"][:500])
                tip, reg = self.trusted_main()
                if tip is None:
                    unverified = self.state.get_sync_status("main_unverified")
                    return err(
                        "team_toml_unverified" if unverified else "team_toml_missing",
                        "no trusted TEAM.toml: pull it, or run `team-git init --bootstrap` for a new team",
                    )
                original_local = pl.resolve_ref(self.bare, pl.MAIN_REF)
                reparent_from = self._rebase_offline_changes(reg, tip)
                admins = active_admins(reg)
                if explicit_admin and (refused := self._require_explicit_admin(reg)):
                    return refused
                if not any((m.uid, m.did) == me for m in admins):
                    return err("not_admin", "only an active admin device can change TEAM.toml")
                try:
                    change(reg)
                except ConfigError as exc:
                    code = str(exc).split(":", 1)[0]
                    if code in ("device_key_conflict", "device_revoked", "device_not_found", "device_case_collision"):
                        return err(code, str(exc))
                    raise
                # Dropping the last admin role would silently turn every member into an admin, so it counts as well.
                had_role = any(m.role == "admin" for m in admins)
                if not active_admins(reg) or (had_role and not any(m.role == "admin" for m in reg.members)):
                    return err("last_admin", "the team would be left without an active admin")
                if reparent_from is not None:
                    pl.set_ref(self.bare, pl.MAIN_REF, tip, reparent_from)
                try:
                    oid = pl.init_or_update_team_toml(
                        self.bare, reg, signing_key_path=Path(self.config.signing_key_path or "")
                    )
                except Exception:
                    if reparent_from is not None:
                        pl.set_ref(self.bare, pl.MAIN_REF, original_local, pl.resolve_ref(self.bare, pl.MAIN_REF))
                    raise
                res = verify_main_chain(self.bare, candidate_oid=oid, trusted_tip_oid=tip)
                if not res["ok"]:  # e.g. the local key is not the registered one: nobody would accept this commit
                    pl.set_ref(self.bare, pl.MAIN_REF, original_local, pl.resolve_ref(self.bare, pl.MAIN_REF))
                    return err("team_toml_update_failed", "; ".join(res["errors"]))
                self.trusted_main()  # in force on this device from now on, however long pushing it takes
                push: dict[str, Any] = {"ok": False, "status": "no_remote"}
                if has_remote:
                    try:
                        push = pl.push_main_branch(self.bare, remote=self.remote)
                    except pl.GitSyncError as exc:
                        push = {"ok": False, "status": "error", "error_code": exc.code, "retryable": exc.retryable}
                self.trusted_main()
        except (ConfigError, ServiceError, pl.GitSyncError) as exc:
            return err("team_toml_update_failed", str(exc))
        if has_remote and not push.get("ok"):
            # The change is committed locally (and delivered by a later ``sync_push``), but the team does not have it.
            return err(
                push.get("error_code") or "push_failed",
                push.get("message") or "remote push failed",
                retryable=bool(push.get("retryable", True)),
                data={"commit": oid, "push": push, "remote_confirmed": False, "local_committed": True},
            )
        return ok({"commit": oid, "push": push, "remote_confirmed": has_remote})

    def _rebase_offline_changes(self, reg: TeamRegistry, tip: str) -> str | None:
        """Another admin pushed while this one changed members offline: replay the local changes onto ``reg`` in memory.

        Returns the local ``MAIN_REF`` OID when the caller must reparent ``MAIN_REF`` to ``tip`` before committing,
        so a later validation failure never drops offline admin commits.
        """
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.verify import verify_own_chain

        local = pl.resolve_ref(self.bare, pl.MAIN_REF)
        if local is None or local == tip or pl.is_ancestor(self.bare, local, tip):
            return None
        base = pl.merge_base(self.bare, local, tip)
        if base is None or verify_own_chain(self.bare, base=base, tip=local, device=self._own_device()):
            raise pl.GitSyncError("branch_diverged", "local main has commits this device did not make")
        old = {(m.uid, m.did): m for m in pl.read_team_toml_from_repo(self.bare, base).members}
        for m in pl.read_team_toml_from_repo(self.bare, local).members:
            if old.get((m.uid, m.did)) != m:
                upsert_member_device(reg, m)
        return local

    # ------------------------------------------------------------------ join

    def _join(
        self,
        *,
        trust_admin: str | None,
        replace: bool,
        offline: bool,
        out: Path | None,
        status: bool,
        confirm_trust: Callable[[dict[str, Any]], bool] | None,
    ) -> ResponseEnvelope:
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.join import create_join_commit, join_branch_ref, push_join_request
        from team_git.git_sync.verify import first_main_signers, main_genesis_oid, verify_main_chain
        from team_git.security.join_signing import JOIN_BUNDLE_FILENAME, dump_join_bundle, export_join_bundle
        from team_git.security.signing import fingerprints_match

        cfg = self.config
        uid, did = cfg.author, cfg.device_id
        me = self._own_device()
        mine = self._fingerprints(me.public_key)
        if status:
            return self._join_status(mine)
        if not self._has_remote():
            return err("no_remote", "the team repository is not configured")
        try:
            advertised = pl.ls_remote_refs(self.bare, self.remote, [pl.MAIN_REF]).get(pl.MAIN_REF)
        except pl.GitSyncError as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        if advertised is None:
            return err("team_main_missing", "the team repository has no main yet: an admin runs init --bootstrap")
        candidate_ref = pl.CANDIDATE_PREFIX + "join-main"
        if pl.resolve_ref(self.bare, advertised) is None:
            pl._fetch(self.bare, self.remote, [f"+{pl.MAIN_REF}:{candidate_ref}"])
        try:
            if pl.resolve_ref(self.bare, advertised) is None:
                return err("fetch_failed", "main could not be downloaded", retryable=True)
            trusted = self.state.get_trusted_tip("main")
            check = verify_main_chain(self.bare, candidate_oid=advertised, trusted_tip_oid=trusted)
            if not check["ok"]:
                return err("main_unverified", "; ".join(check["errors"])[:500])
            registry: TeamRegistry = check["registry"]
            genesis = main_genesis_oid(self.bare, advertised)
            if genesis is None:
                return err("main_unverified", "the genesis of main could not be located")
            if trusted is None or trust_admin:
                signers = first_main_signers(self.bare, advertised)
                info = {
                    "team_name": registry.team_name,
                    "genesis_oid": genesis,
                    "admin_signers": [
                        {"uid": m.uid, "did": m.did, **self._fingerprints(m.public_key)} for m in signers
                    ],
                }
                if not signers:
                    return err("main_unverified", "no admin signature on the first TEAM.toml", data=info)
                if trust_admin:
                    # Checked even when main was pinned before (e.g. silently by a legacy `sync --pull`): an explicit
                    # fingerprint the team does not have is never ignored (M-1).
                    if not any(fingerprints_match(trust_admin, m.public_key) for m in signers):
                        return err("trust_mismatch", "--trust-admin matches no admin who signed this team", data=info)
                elif confirm_trust is None or not confirm_trust(info):
                    return err(
                        "trust_admin_required",
                        "verify an admin fingerprint out of band and pass --trust-admin <fingerprint>",
                        data=info,
                    )
                if trusted is None or self.state.get_sync_status(MAIN_TRUST_ORIGIN) in (None, "tofu_silent"):
                    self.state.set_sync_status(MAIN_TRUST_ORIGIN, "explicit_confirmed")
            # Trusted now (first trust confirmed, or a verified continuation of what was trusted before).
            pl.run_git(self.bare, ["update-ref", pl.REMOTE_PREFIX + "main", advertised])
            self.state.set_trusted_tip("main", advertised)
            self.state.set_sync_status("main_unverified", False)
            self._main_cache = None
            self._join_main_trusted = True
        finally:
            pl.run_git(self.bare, ["update-ref", "-d", candidate_ref], check=False)
        _, registry = self.trusted_main()
        base = {
            "uid": uid,
            "did": did,
            "team_name": registry.team_name,
            "genesis_oid": genesis,
            **mine,
        }
        known = registry.find_device(uid, did)
        if known is not None:
            if known.revoked:
                return err("device_revoked", "this device was revoked: join again with a new --device-id", data=base)
            if not fingerprints_match(str(mine["fingerprint"] or ""), known.public_key):
                return err("device_key_conflict", "this device id is registered with another key", data=base)
            return ok({**base, "state": "already_joined", "remote_confirmed": True})
        key = Path(cfg.signing_key_path or "")
        oid, _payload = create_join_commit(
            self.bare,
            uid=uid,
            did=did,
            key_id=cfg.signer_key_id or f"{uid}-{did}",
            public_key=me.public_key,
            private_key_path=key,
            genesis_oid=genesis,
        )

        def export(extra: dict[str, Any] | None = None) -> ResponseEnvelope:
            target = Path(out) if out else Path.cwd() / JOIN_BUNDLE_FILENAME
            from team_git.config import atomic_write_bytes

            atomic_write_bytes(target, dump_join_bundle(export_join_bundle(self.bare, oid)))
            return ok(
                {
                    **base,
                    "state": "export_required",
                    "join_file": str(target),
                    "oid": oid,
                    "remote_confirmed": False,
                    **(extra or {}),
                }
            )

        if offline:
            return export()
        expected: str | None = None
        if replace:
            try:
                expected = pl.ls_remote_refs(self.bare, self.remote, [join_branch_ref(uid, did)]).get(
                    join_branch_ref(uid, did)
                )
            except pl.GitSyncError as exc:
                return err(exc.code, str(exc), retryable=exc.retryable)
        res = push_join_request(
            self.bare,
            uid=uid,
            did=did,
            commit_oid=oid,
            remote=self.remote,
            replace=bool(replace and expected),
            expected_old_oid=expected if replace and expected else None,
        )
        if res.get("ok"):
            return ok(
                {
                    **base,
                    "state": res.get("state"),
                    "status_detail": res.get("status"),
                    "ref": res.get("ref"),
                    "oid": res.get("oid"),
                    "remote_confirmed": True,
                }
            )
        if res.get("error_code") == "push_rejected":
            return export({"push_error_code": "push_rejected"})
        return err(
            res.get("error_code") or "join_failed",
            res.get("message") or "",
            retryable=bool(res.get("retryable")),
            data={**base, "remote_confirmed": False, "push": res},
        )

    def _join_status(self, mine: dict[str, Any]) -> ResponseEnvelope:
        """Where this device stands: ``joined``, ``revoked``, ``pending`` or ``not_requested`` (never pins trust)."""
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.join import join_branch_ref
        from team_git.security.signing import fingerprints_match

        uid, did = self.config.author, self.config.device_id
        # A status query never pins trust: without an anchor nothing local is read as the team's main (L-1).
        tip, reg = self.trusted_main() if self.state.get_trusted_tip("main") is not None else (None, TeamRegistry())
        data: dict[str, Any] = {"uid": uid, "did": did, "trusted": tip is not None, **mine}
        remote_ok = self._has_remote()
        if tip is not None and remote_ok:
            try:  # a verified continuation of the trusted main only
                pl.fetch_team_refs(self.bare, reg, remote=self.remote, accept_main=self._accept_main, main_only=True)
                tip, reg = self.trusted_main()
            except pl.GitSyncError:
                data["remote_reachable"] = False
        known = reg.find_device(uid, did) if tip is not None else None
        if known is not None:
            if not known.revoked and not fingerprints_match(str(mine.get("fingerprint") or ""), known.public_key):
                return ok({**data, "state": "key_conflict", "error_code": "device_key_conflict"})
            return ok({**data, "state": "revoked" if known.revoked else "joined", "role": known.role})
        if remote_ok:
            try:
                pending = pl.ls_remote_refs(self.bare, self.remote, [join_branch_ref(uid, did)])
            except pl.GitSyncError as exc:
                return err(exc.code, str(exc), retryable=exc.retryable, data=data)
            if pending:
                return ok({**data, "state": "pending", "oid": next(iter(pending.values()))})
        return ok({**data, "state": "not_requested"})

    # --------------------------------------------------------------- members

    def _fingerprints(self, public_key: str) -> dict[str, str | None]:
        from team_git.security.signing import SigningError, public_key_fingerprint, public_key_short_fingerprint

        try:
            return {
                "fingerprint": public_key_fingerprint(public_key),
                "fingerprint_short": public_key_short_fingerprint(public_key),
            }
        except (SigningError, ValueError):
            return {"fingerprint": None, "fingerprint_short": None}

    def list_members(self) -> ResponseEnvelope:
        """Every device of the trusted ``TEAM.toml`` with both fingerprint formats."""
        tip, reg = self.trusted_main()
        if tip is None:
            return err("team_toml_missing", "no trusted TEAM.toml yet: run `team-git sync --pull` or `team-git join`")
        me = (self.config.author, self.config.device_id)
        members = [
            {
                "uid": m.uid,
                "did": m.did,
                "role": m.role,
                "revoked": bool(m.revoked),
                "key_id": m.key_id,
                **self._fingerprints(m.public_key),
                "this_device": (m.uid, m.did) == me,
            }
            for m in reg.members
        ]
        return ok({"team_name": reg.team_name, "members": members, "total": len(members)})

    def _require_explicit_admin(self, reg: TeamRegistry) -> ResponseEnvelope | None:
        from team_git.git_sync.verify import explicit_active_admins

        admins = explicit_active_admins(reg)
        if not admins:
            return err(
                "explicit_admin_required",
                "this team names no admin explicitly; an admin must first give a device role=admin",
            )
        if not any((m.uid, m.did) == (self.config.author, self.config.device_id) for m in admins):
            return err("not_admin", "only an active admin device can do this")
        return None

    def invite_member(self) -> ResponseEnvelope:
        """The exact command a newcomer runs, pinned to the fingerprint of an admin who signed the team's genesis."""
        from team_git.git_sync.verify import first_main_signers, main_genesis_oid

        tip, reg = self.trusted_main()
        if tip is None:
            return err("team_toml_missing", "no trusted TEAM.toml yet")
        if refused := self._require_explicit_admin(reg):
            return refused
        url = self.config.team_repo_url
        if not url:
            return err("no_remote", "configure the team repository URL first (team-git init --team-repo-url)")
        signers = first_main_signers(self.bare, tip)
        if not signers:
            return err("genesis_signer_unknown", "no admin signature on the team's first TEAM.toml was found")
        me = (self.config.author, self.config.device_id)
        admin = next((m for m in signers if (m.uid, m.did) == me), signers[0])
        fps = self._fingerprints(admin.public_key)
        command = f"team-git join {_shell_quote(url)} --trust-admin {fps['fingerprint_short']}"
        return ok(
            {
                "command": command,
                "team_repo_url": url,
                "team_name": reg.team_name,
                "genesis_oid": main_genesis_oid(self.bare, tip),
                "admin": f"{admin.uid}/{admin.did}",
                **fps,
            }
        )

    def _genesis(self, tip: str) -> str | None:
        from team_git.git_sync.verify import main_genesis_oid

        return main_genesis_oid(self.bare, tip)

    def pending_members(self, *, fetch: bool = True, limit: int = 100) -> ResponseEnvelope:
        """Join requests waiting on the remote, each verified on its own (admin only)."""
        from team_git.git_sync.join import fetch_and_verify_join_requests

        tip, reg = self.trusted_main()
        if tip is None:
            return err("team_toml_missing", "no trusted TEAM.toml yet")
        if refused := self._require_explicit_admin(reg):
            return refused
        if fetch and not self._has_remote():
            return err("no_remote")
        genesis = self._genesis(tip)
        if genesis is None:
            return err("team_toml_unverified", "the genesis of main could not be located")
        res = fetch_and_verify_join_requests(
            self.bare, expected_genesis_oid=genesis, remote=self.remote, fetch=fetch, limit=limit
        )
        if not res.get("ok"):
            return err(
                res.get("error_code") or "fetch_failed", res.get("message") or "", retryable=bool(res.get("retryable"))
            )
        requests = []
        for r in res.get("requests") or []:
            known = reg.find_device(r["uid"], r["did"]) if r.get("uid") and r.get("did") else None
            requests.append(
                {
                    k: r.get(k)
                    for k in (
                        "uid",
                        "did",
                        "oid",
                        "state",
                        "code",
                        "key_id",
                        "public_key",
                        "fingerprint",
                        "fingerprint_short",
                        "created_at",
                    )
                }
                | {
                    "valid": r.get("state") == "valid",
                    "expired": r.get("state") == "expired",
                    "invalid": r.get("state") == "invalid",
                    "already_member": known is not None,
                }
            )
        states = {s: sum(1 for r in requests if r["state"] == s) for s in ("valid", "expired", "invalid")}
        return ok(
            {
                "requests": requests,
                "total": res.get("total", len(requests)),
                "truncated": bool(res.get("truncated")),
                "counts": states,
                "genesis_oid": genesis,
            }
        )

    def _admin_main(self) -> tuple[str | None, TeamRegistry, str | None, ResponseEnvelope | None]:
        """Call under ``repo_lock("team-admin")``: ``(trusted tip, registry, remote main, refusal)``, freshly fetched."""
        from team_git.git_sync import plumbing as pl

        tip, reg = self.trusted_main()
        if tip is None:
            code = "team_toml_unverified" if self.state.get_sync_status("main_unverified") else "team_toml_missing"
            return None, reg, None, err(code, "no trusted TEAM.toml")
        if refused := self._require_explicit_admin(reg):
            return tip, reg, None, refused
        has_remote = self._has_remote()
        if has_remote and self._main_pending():
            return (
                tip,
                reg,
                None,
                err(
                    "admin_changes_pending",
                    "this device has TEAM.toml changes the remote does not have: run sync first",
                ),
            )
        remote_main: str | None = None
        if has_remote:
            try:
                fetched = pl.fetch_team_refs(
                    self.bare, reg, remote=self.remote, accept_main=self._accept_main, main_only=True
                )
            except pl.GitSyncError as exc:
                return tip, reg, None, err(exc.code, str(exc), retryable=exc.retryable)
            if f"{pl.REMOTE_PREFIX}main" in fetched.errors:
                return tip, reg, None, err("main_changed", "the remote main could not be verified")
            tip, reg = self.trusted_main()
            remote_main = pl.resolve_ref(self.bare, pl.REMOTE_PREFIX + "main")
            if remote_main != tip or self._main_pending():
                return tip, reg, remote_main, err("main_changed", "main moved; verify it again before approving")
            if refused := self._require_explicit_admin(reg):  # the fetched TEAM.toml decides from now on
                return tip, reg, remote_main, refused
        return tip, reg, remote_main, None

    def _commit_member(
        self,
        tip: str,
        reg: TeamRegistry,
        remote_main: str | None,
        device: TeamMemberDevice,
        *,
        message: str,
    ) -> tuple[str | None, dict[str, Any], ResponseEnvelope | None]:
        """Sign ``TEAM.toml`` with ``device`` on a candidate ref; with a remote push it by CAS, then advance ``main``.

        Local ``main`` and the trusted tip move only after the remote confirmed. Returns ``(commit, push, refusal)``.
        """
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.join import push_main_cas
        from team_git.git_sync.verify import verify_main_chain

        try:
            upsert_member_device(reg, device)
        except ConfigError as exc:
            code = str(exc).split(":", 1)[0]
            known = ("device_key_conflict", "device_revoked", "device_case_collision")
            code = code if code in known else "team_toml_update_failed"
            return None, {}, err(code, str(exc))
        key = self.config.signing_key_path
        if not key or not Path(key).is_file():
            return None, {}, err("signing_key_missing")
        candidate_ref = pl.CANDIDATE_PREFIX + "main-approve"
        data = pl._dump_team_toml(reg)
        with pl.repo_lock(self.bare, "main"):
            tree = pl._write_tree(self.bare, tip, {pl.TEAM_TOML: data})
            cand = pl._create_commit(
                self.bare,
                tree,
                tip,
                message,
                name="team-git",
                email="team-git@local",
                when=None,
                signing_key_path=Path(key),
            )
            pl.run_git(self.bare, ["update-ref", "-m", "team-git: candidate main", candidate_ref, cand])

        def drop_candidate() -> None:
            pl.run_git(self.bare, ["update-ref", "-d", candidate_ref], check=False)

        check = verify_main_chain(self.bare, candidate_oid=cand, trusted_tip_oid=tip)
        if not check["ok"]:
            drop_candidate()
            return None, {}, err("team_toml_update_failed", "; ".join(check["errors"]))
        push: dict[str, Any] = {"ok": False, "status": "no_remote"}
        if remote_main is not None or self._has_remote():
            push = push_main_cas(self.bare, new_oid=cand, expected_old_oid=remote_main, remote=self.remote)
            if not push.get("ok"):
                drop_candidate()  # local main and the trusted tip stay exactly where they were
                return (
                    None,
                    push,
                    err(
                        push.get("error_code") or "push_failed",
                        push.get("message") or "the remote did not take main",
                        retryable=bool(push.get("retryable")),
                        data={"remote_confirmed": False, "push": push},
                    ),
                )
        local = pl.resolve_ref(self.bare, pl.MAIN_REF)
        pl.set_ref(self.bare, pl.MAIN_REF, cand, local)
        if push.get("ok"):
            pl.run_git(self.bare, ["update-ref", pl.REMOTE_PREFIX + "main", cand])
            self.state.set_trusted_tip("main", cand)
        drop_candidate()
        self._main_cache = None
        self.trusted_main()
        self.state.consent_changed()
        return cand, push, None

    def _join_case_collision(self, uid: str, did: str) -> bool:
        """Does any other pending ``refs/heads/join/*`` differ from ``uid/did`` only by case or Unicode form?"""
        from team_git.git_sync import plumbing as pl
        from team_git.security.paths import case_key

        prefix = "refs/heads/join/"
        for ref in pl.ls_remote_refs(self.bare, self.remote, [prefix + "*"]):
            parts = ref[len(prefix) :].split("/")
            if len(parts) != 2 or (parts[0], parts[1]) == (uid, did):
                continue
            other_uid, other_did = parts
            if case_key(other_uid) == case_key(uid) and other_uid != uid:
                return True
            if other_uid == uid and case_key(other_did) == case_key(did):
                return True
        return False

    def _resolve_fingerprint(
        self, public_key: str, fingerprint: str | None, confirm: Callable[[dict[str, Any]], bool] | None
    ) -> ResponseEnvelope | None:
        from team_git.security.signing import fingerprints_match

        fps = self._fingerprints(public_key)
        if fingerprint:
            if not fingerprints_match(fingerprint, public_key):
                return err("fingerprint_mismatch", "the fingerprint does not match the requesting key", data=fps)
            return None
        if confirm is not None and confirm(fps):
            return None
        return err("fingerprint_required", "verify the fingerprint out of band and pass --fingerprint", data=fps)

    def approve_member(
        self,
        uid: str,
        did: str,
        *,
        fingerprint: str | None = None,
        expected_oid: str | None = None,
        role: str = "member",
        confirm: Callable[[dict[str, Any]], bool] | None = None,
    ) -> ResponseEnvelope:
        """Atomically admit a verified join request (PRD 4.3 #4). ``confirm`` is the CLI's interactive TTY check."""
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.join import delete_remote_join_branch, fetch_and_verify_join_requests

        if role not in ("member", "admin"):
            return err("invalid_argument", "role must be member or admin")
        if not self._has_remote():
            return err("no_remote", "approving a join request needs the team repository")
        try:
            with pl.repo_lock(self.bare, "team-admin"):
                tip, reg, remote_main, refused = self._admin_main()
                if refused is not None:
                    return refused
                assert tip is not None
                genesis = self._genesis(tip)
                if genesis is None:
                    return err("team_toml_unverified", "the genesis of main could not be located")
                listing = fetch_and_verify_join_requests(
                    self.bare, expected_genesis_oid=genesis, remote=self.remote, only=(uid, did)
                )
                if not listing.get("ok"):
                    return err(
                        listing.get("error_code") or "fetch_failed",
                        listing.get("message") or "",
                        retryable=bool(listing.get("retryable")),
                    )
                req = next((r for r in listing["requests"] if (r.get("uid"), r.get("did")) == (uid, did)), None)
                if req is None:
                    return err("join_not_found", f"no join request for {uid}/{did}")
                if req["state"] == "expired":
                    return err("join_expired", "the join request is older than seven days: ask for a new one")
                if req["state"] != "valid":
                    return err(req.get("code") or "join_invalid", req.get("detail") or "")
                if expected_oid and expected_oid != req["oid"]:
                    return err("join_changed", "the join request is not the one that was reviewed")
                if self._join_case_collision(uid, did):
                    # Judged over every pending request, not just the one asked for (H-4).
                    return err("case_collision", "another join request differs from this one only by letter case")
                if refused := self._resolve_fingerprint(req["public_key"], fingerprint, confirm):
                    return refused
                device = TeamMemberDevice(
                    uid=uid, did=did, key_id=str(req["key_id"]), public_key=str(req["public_key"]), role=role
                )
                commit, push, refused = self._commit_member(
                    tip, reg, remote_main, device, message=f"team: approve {uid}/{did}\n"
                )
                if refused is not None:
                    return refused
                try:
                    deleted = delete_remote_join_branch(
                        self.bare, uid=uid, did=did, expected_oid=req["oid"], remote=self.remote
                    )
                except pl.GitSyncError as exc:
                    # main is pushed: the approval stands, only the cleanup is left for later (PRD §4.4 #4).
                    deleted = {"ok": False, "error_code": exc.code, "retryable": exc.retryable}
        except (pl.GitSyncError, ServiceError) as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        return ok(
            {
                "approved": True,
                "uid": uid,
                "did": did,
                "role": role,
                "commit": commit,
                "push": push,
                "remote_confirmed": True,
                "cleanup": "deleted" if deleted.get("ok") else "pending",
                "delete": deleted,
                **self._fingerprints(str(req["public_key"])),
            }
        )

    def reject_member(self, uid: str, did: str, *, expected_oid: str | None = None) -> ResponseEnvelope:
        """Delete a pending join request on the remote, only while it still is the one looked at.

        Like ``approve``: under the ``team-admin`` lock and only for an explicit admin of the freshly fetched,
        verified ``main`` (a device demoted or revoked meanwhile cannot delete anyone's request).
        """
        from team_git.git_sync import plumbing as pl
        from team_git.git_sync.join import delete_remote_join_branch, fetch_and_verify_join_requests

        if not self._has_remote():
            return err("no_remote")
        try:
            with pl.repo_lock(self.bare, "team-admin"):
                tip, _reg, _remote_main, refused = self._admin_main()
                if refused is not None:
                    return refused
                assert tip is not None
                if not expected_oid:
                    genesis = self._genesis(tip) or ""
                    listing = fetch_and_verify_join_requests(
                        self.bare, expected_genesis_oid=genesis, remote=self.remote, only=(uid, did)
                    )
                    if not listing.get("ok"):
                        return err(
                            listing.get("error_code") or "fetch_failed", retryable=bool(listing.get("retryable"))
                        )
                    req = next((r for r in listing["requests"] if (r.get("uid"), r.get("did")) == (uid, did)), None)
                    if req is None or not req.get("oid"):
                        return err("join_not_found", f"no join request for {uid}/{did}")
                    expected_oid = str(req["oid"])
                res = delete_remote_join_branch(
                    self.bare, uid=uid, did=did, expected_oid=expected_oid, remote=self.remote
                )
        except (pl.GitSyncError, ServiceError) as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        if not res.get("ok"):
            return err(
                res.get("error_code") or "reject_failed",
                res.get("message") or "",
                retryable=bool(res.get("retryable")),
                data={"remote_confirmed": False, "delete": res},
            )
        return ok({"rejected": True, "uid": uid, "did": did, "status": res.get("status"), "remote_confirmed": True})

    def add_member_from_bundle(
        self,
        bundle: bytes | str,
        *,
        fingerprint: str | None = None,
        role: str = "member",
        confirm: Callable[[dict[str, Any]], bool] | None = None,
    ) -> ResponseEnvelope:
        """Admit a device from an offline ``.team-git-join.json`` (all 11 checks plus both signatures)."""
        from team_git.git_sync import plumbing as pl
        from team_git.security.join_signing import verify_join_bundle

        if role not in ("member", "admin"):
            return err("invalid_argument", "role must be member or admin")
        try:
            with pl.repo_lock(self.bare, "team-admin"):
                tip, reg, remote_main, refused = self._admin_main()
                if refused is not None:
                    return refused
                assert tip is not None
                genesis = self._genesis(tip)
                if genesis is None:
                    return err("team_toml_unverified", "the genesis of main could not be located")
                result = verify_join_bundle(bundle, expected_genesis_oid=genesis)
                if result.state == "expired":
                    return err("join_expired", "the join file is older than seven days: ask for a new one")
                if not result.ok or result.payload is None:
                    return err(result.code or "join_invalid", result.detail or "")
                payload = result.payload
                uid, did = str(payload["uid"]), str(payload["did"])
                if refused := self._resolve_fingerprint(str(payload["public_key"]), fingerprint, confirm):
                    return refused
                device = TeamMemberDevice(
                    uid=uid, did=did, key_id=str(payload["key_id"]), public_key=str(payload["public_key"]), role=role
                )
                commit, push, refused = self._commit_member(
                    tip, reg, remote_main, device, message=f"team: add {uid}/{did}\n"
                )
                if refused is not None:
                    return refused
        except (pl.GitSyncError, ServiceError) as exc:
            return err(exc.code, str(exc), retryable=exc.retryable)
        return ok(
            {
                "approved": True,
                "uid": uid,
                "did": did,
                "role": role,
                "commit": commit,
                "push": push,
                "remote_confirmed": bool(push.get("ok")),
                **self._fingerprints(str(payload["public_key"])),
            }
        )

    # --------------------------------------------------------------- export

    def default_export_dir(self) -> Path:
        base = Path(self.config.forks_root) if self.config.forks_root else Path.home() / "TeamShare" / "forks"
        return base.parent / "exports"

    def export(
        self,
        share_id: str,
        out_dir: Path | None = None,
        *,
        revision_id: str | None = None,
        formats: Iterable[str] = ("md", "html"),
    ) -> ResponseEnvelope:
        from team_git.export_static import InboxExportError, export_revision

        cat = self.state.get_catalog(share_id, revision_id)
        if cat is None:
            return err("revision_not_found")
        if cat["withdrawn"] or self.state.is_withdrawn(share_id, cat["revision_id"], branch=cat["branch"]):
            return err("withdrawn")
        view, files, objects = self._load_revision(cat)
        target_root = Path(out_dir) if out_dir else self.default_export_dir()
        try:
            written = export_revision(view, files, target_root, formats=tuple(formats), object_files=objects)
        except InboxExportError as exc:
            return err(exc.code, str(exc))
        folder = written[0].parent if written else target_root
        return ok({"files": [p.name for p in written], "count": len(written), "dir": str(folder)})

    # --------------------------------------------------------------- doctor

    def doctor(self) -> ResponseEnvelope:
        """Health report with fixed codes only: no content, paths, titles or ids of conversations.

        ``can_read`` and ``can_publish`` are separate: a missing or broken scanner blocks publishing (fail-closed)
        while verified team content stays readable.
        """
        checks: list[dict[str, str]] = []
        blockers: dict[str, list[str]] = {"read": [], "publish": []}

        def add(name: str, status: str, code: str = "") -> None:
            checks.append({"name": name, "status": status, **({"code": code} if code else {})})

        add("config", "ok")
        add("bare_repo", "ok" if self.bare.exists() else "fail", "" if self.bare.exists() else "missing")
        if not self.bare.exists():
            blockers["read"].append("bare_repo_missing")
        key_ok = bool(self.config.signing_key_path and Path(self.config.signing_key_path).exists())
        add("device_key", "ok" if key_ok else "fail", "" if key_ok else "missing")
        if not key_ok:
            blockers["publish"].append("device_key_missing")
        reg = self.registry()
        dev = reg.find_device(self.config.author, self.config.device_id)
        if self.state.get_sync_status("main_unverified"):
            add("team_toml", "fail", "unverified")
            blockers["read"].append("team_toml_unverified")
        add(
            "device_registered",
            "ok" if dev and not dev.revoked else "warn",
            "" if dev and not dev.revoked else ("revoked" if dev else "not_in_team_toml"),
        )
        if dev is not None and dev.revoked:
            blockers["publish"].append("device_revoked")
        if self.state.get_sync_status(MAIN_TRUST_ORIGIN) == "tofu_silent":
            add("team_trust", "warn", "tofu_silent")
        add("remote", "ok" if self._has_remote() else "warn", "" if self._has_remote() else "no_remote")
        gitleaks = probe_gitleaks(self.config.gitleaks_bin)
        if gitleaks["available"] and gitleaks["compatible"]:
            add("gitleaks", "ok")
        else:
            code = "missing_fail_closed" if not gitleaks["available"] else "capability_missing"
            add("gitleaks", "fail", code)
            blockers["publish"].append(f"gitleaks_{code}")
        add("projects", "ok" if self.config.projects else "warn", "" if self.config.projects else "none_registered")
        sources: dict[str, Any] = {}
        for kind in sorted(self.enabled_sources()):
            try:
                adapter = self.adapter(kind)
                pr = adapter.probe()
                raw_roots = (getattr(pr, "metadata", None) or {}).get("roots")
                if raw_roots is None and callable(getattr(adapter, "probe_roots", None)):
                    raw_roots = adapter.probe_roots()  # per-root status (PRD §3.2): {id, surface, status, code}
                roots = _doctor_roots(raw_roots)
                if roots is not None:
                    sources[kind] = {"health": pr.health, "roots": roots}
                if pr.health == "unsupported" and pr.error in _NOT_INSTALLED_ERRORS:
                    # A client that is simply not installed (yet) is not a failure of team-git.
                    add(f"source:{kind}", "warn", "not_installed")
                    continue
                add(
                    f"source:{kind}",
                    {"healthy": "ok", "degraded": "warn"}.get(pr.health, "fail"),
                    pr.health if pr.health != "healthy" else "",
                )
            except Exception as exc:
                add(f"source:{kind}", "fail", type(exc).__name__)
        q = self.state.list_publish_queue()
        counts: dict[str, int] = {}
        for i in q:
            counts[i["status"]] = counts.get(i["status"], 0) + 1
        blockers["publish"] = list(dict.fromkeys([*blockers["read"], *blockers["publish"]]))
        return ok(
            {
                "version": __version__,
                "checks": checks,
                "queue": counts,
                "healthy": all(c["status"] != "fail" for c in checks),
                "can_read": not blockers["read"],
                "can_publish": not blockers["publish"],
                "blockers": blockers,
                "capabilities": {
                    "gitleaks": {k: gitleaks[k] for k in ("available", "version", "compatible", "min_version")},
                    "sources": sources,
                },
            }
        )

    def dump_schema(self, source: str | None = None) -> ResponseEnvelope:
        """Redacted structure of the local client stores for a bug report: names, types and coarse counts only.

        No stored value, title, path or id is included. Without ``source`` only enabled sources are described, so
        an unused T3 data directory is never touched; ``source="t3"`` is an explicit request for it.
        """
        from team_git.adapters.registry import ALL_SOURCES, build_adapter

        if source is not None and source not in ALL_SOURCES:
            return err("unknown_source", f"unknown source {source!r}")
        kinds = [source] if source else sorted(self.enabled_sources())
        out: dict[str, Any] = {}
        for kind in kinds:
            try:
                if kind == "antigravity":
                    adapter = (
                        self.adapter(kind)
                        if kind in self.enabled_sources()
                        else build_adapter(
                            kind,
                            self.config,
                            is_thread_private=self._t3_thread_private,
                            is_source_private=self.state.is_source_private,
                        )
                    )
                    out[kind] = _redact_antigravity_schema(adapter.dump_schema())
                elif kind == "t3":
                    root = Path(self.config.t3_data_dir) if self.config.t3_data_dir else None
                    out[kind] = {"databases": [_sqlite_schema(root / "statev2.sqlite")] if root else []}
                elif kind == "codex":
                    root = Path(self.config.codex_home) if self.config.codex_home else None
                    dbs = (
                        sorted(p for p in root.glob("state*.sqlite") if not p.is_symlink())
                        if root and root.is_dir() and not root.is_symlink()
                        else []
                    )
                    sessions = _jsonl_files(root / "sessions", 4) if root else []
                    out[kind] = {
                        "databases": [_sqlite_schema(db) for db in dbs[:4]],
                        "transcripts": _jsonl_schema(sessions),
                    }
                else:
                    root = Path(self.config.claude_config_dir) if self.config.claude_config_dir else None
                    files = _jsonl_files(root / "projects", 2) if root else []
                    out[kind] = {"transcripts": _jsonl_schema(files)}
            except Exception as exc:  # a broken store is described by its error class, never its message
                out[kind] = {"error": type(exc).__name__}
        return ok({"version": __version__, "sources": out})


_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
GITLEAKS_MIN_VERSION = (8, 19, 0)
# Probe errors that mean "this client is not installed here": a warning in ``doctor``, never a failure.
_NOT_INSTALLED_ERRORS = frozenset(
    {"not_installed", "statev2_missing", "projects directory not found", "no rollout directory found"}
)
# Antigravity transcript record types a schema dump may name; any other ``type`` value is folded into ``<other>``.
_ANTIGRAVITY_RECORD_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "GENERIC", "SYSTEM_MESSAGE"})
_ROOT_FIELD = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


def _fixed(value: Any) -> str:
    """A fixed lower-case code (surface, status, code); anything else is redacted."""
    return value if isinstance(value, str) and _ROOT_FIELD.fullmatch(value) else "<redacted>"


def _doctor_roots(roots: Any) -> list[dict[str, str]] | None:
    """Per-root health for ``doctor``: ``[{id, surface, status, code}]`` (``id`` is the opaque store hash)."""
    if not isinstance(roots, list):
        return None
    out = []
    for r in roots:
        if isinstance(r, dict):
            rid = str(r.get("id") or "")
            out.append(
                {
                    "id": rid if re.fullmatch(r"[A-Za-z0-9_-]{0,128}", rid) else "<redacted>",
                    "surface": _fixed(r.get("surface")),
                    "status": _fixed(r.get("status")),
                    "code": _fixed(r.get("code")),
                }
            )
    return out


def _redact_antigravity_schema(raw: Any) -> dict[str, Any]:
    """Second redaction pass over ``AntigravityAdapter.dump_schema()``: coarse counts, whitelisted names only."""
    raw = raw if isinstance(raw, dict) else {}
    roots: list[dict[str, Any]] = []
    for item in raw.get("roots") or []:
        if not isinstance(item, dict):
            continue
        root: dict[str, Any] = {k: _fixed(item.get(k)) for k in ("surface", "status", "code")}
        if isinstance(item.get("sidecars"), dict):
            root["sidecars"] = {k: bool(v) for k, v in item["sidecars"].items() if k in ("wal", "shm", "journal")}
        if isinstance(item.get("tables"), dict):
            tables: dict[str, Any] = {}
            for name, t in item["tables"].items():
                if not isinstance(name, str) or not _IDENT.fullmatch(name) or not isinstance(t, dict):
                    continue
                table: dict[str, Any] = {
                    "columns": [
                        {
                            "name": _ident(c.get("name")),
                            "type": str(c.get("type")) if re.fullmatch(r"[A-Z ]{0,24}", str(c.get("type"))) else "?",
                            "pk": bool(c.get("pk")),
                        }
                        for c in t.get("columns") or []
                        if isinstance(c, dict)
                    ]
                }
                if "rows" in t:
                    table["rows"] = _coarse(t["rows"])
                tables[name] = table
            root["tables"] = tables
        if isinstance(item.get("transcripts"), dict):
            tr = item["transcripts"]
            keys: dict[str, set[str]] = {}
            for kind, names in (tr.get("record_keys") or {}).items():
                bucket = kind if kind in _ANTIGRAVITY_RECORD_TYPES else "<other>"
                keys.setdefault(bucket, set()).update(_ident(n) for n in names or [])
            root["transcripts"] = {
                **{k: _coarse(tr.get(k)) for k in ("conversations", "full", "compact")},
                "record_keys": {k: sorted(v) for k, v in sorted(keys.items())},
            }
        roots.append(root)
    return {
        "adapter": "antigravity",
        "version": v if re.fullmatch(r"[0-9A-Za-z.+-]{0,32}", v := str(raw.get("version") or "")) else "<redacted>",
        "format_version": raw.get("format_version") if isinstance(raw.get("format_version"), int) else None,
        "roots": roots,
    }


_COARSE_LABELS = frozenset({"0", "1-9", "10-99", "100-999", "1000+"})


def _coarse(n: Any) -> str:
    """A count without telling it: ``0``, ``1-9``, ``10-99``, ``100-999`` or ``1000+``.

    An adapter may already bucket at the source: such a label passes through; anything else that is no int is ``0``.
    """
    if isinstance(n, str):
        return n if n in _COARSE_LABELS else "0"
    if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
        return "0"
    for limit, label in ((10, "1-9"), (100, "10-99"), (1000, "100-999")):
        if n < limit:
            return label
    return "1000+"


def _ident(name: Any) -> str:
    return name if isinstance(name, str) and _IDENT.fullmatch(name) else "<redacted>"


def _sqlite_schema(path: Path) -> dict[str, Any]:
    from team_git.adapters.base import read_sqlite_readonly

    if path.is_symlink():
        return {"status": "symlink_refused"}  # never follow a link to a database somewhere else
    if not path.is_file():
        return {"status": "missing"}

    def reader(conn: sqlite3.Connection) -> dict[str, Any]:
        tables: dict[str, Any] = {}
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
            if not isinstance(name, str) or not _IDENT.fullmatch(name):
                continue
            cols = [
                {
                    "name": _ident(r[1]),
                    "type": str(r[2]).upper() if re.fullmatch(r"[A-Za-z ]{0,24}", str(r[2])) else "?",
                }
                for r in conn.execute(f"PRAGMA table_info({name})")
            ]
            rows = int(conn.execute(f"SELECT count(*) FROM {name}").fetchone()[0])
            tables[name] = {"columns": cols, "rows": _coarse(rows)}
        return tables

    return {"status": "ok", "tables": read_sqlite_readonly(path, reader)}


def _jsonl_files(root: Path, depth: int, cap: int = 2000) -> list[Path]:
    """Transcript files at most ``depth`` levels below ``root``, newest first (paths never leave this process)."""
    if not root.is_dir():
        return []
    found: list[Path] = []
    level = [root]
    for _ in range(depth + 1):
        nxt: list[Path] = []
        for d in level:
            try:
                for entry in os.scandir(d):
                    if entry.is_symlink():
                        continue
                    if entry.is_dir():
                        nxt.append(Path(entry.path))
                    elif entry.name.endswith((".jsonl", ".jsonl.zst")):
                        found.append(Path(entry.path))
            except OSError:
                continue
            if len(found) >= cap:
                break
        level = nxt
    return sorted(found, key=lambda f: f.stat().st_mtime if f.exists() else 0, reverse=True)


def _shape(value: Any, depth: int = 0) -> Any:
    """Key names and value types of a JSON record; strings, numbers and ids are replaced by their type."""
    if isinstance(value, dict):
        if depth >= 3:
            return "object"
        return {_ident(k): _shape(v, depth + 1) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))[:64]}
    if isinstance(value, list):
        return [_shape(value[0], depth + 1)] if value and depth < 3 else "array"
    if value is None:
        return "null"
    return type(value).__name__.replace("str", "string").replace("float", "number").replace("int", "integer")


def _jsonl_schema(files: list[Path], sample: int = 5) -> dict[str, Any]:
    from team_git.adapters.base import read_first_record

    shapes: list[Any] = []
    for f in files[:sample]:
        for rec in read_first_record(f, max_lines=3):
            shape = _shape(rec)
            if shape not in shapes:
                shapes.append(shape)
    return {"files": _coarse(len(files)), "record_shapes": shapes[:12]}


def probe_gitleaks(gitleaks_bin: str, *, timeout: float = 5.0) -> dict[str, Any]:
    """Can this scanner really guard a publish? Version >= 8.19.0, a clean dir passes and a planted key is caught.

    Runs exactly the command of the publish gate. The synthetic key is assembled at runtime and never stored.
    """
    import subprocess

    out: dict[str, Any] = {
        "available": False,
        "version": None,
        "compatible": False,
        "min_version": ".".join(map(str, GITLEAKS_MIN_VERSION)),
    }
    exe = shutil.which(gitleaks_bin) if gitleaks_bin else None
    if exe is None:
        out["code"] = "missing_fail_closed"
        return out
    out["available"] = True
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS")}

    def run(args: list[str], cwd: str) -> subprocess.CompletedProcess[bytes] | None:
        try:
            return subprocess.run(
                [exe, *args],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return None

    with tempfile.TemporaryDirectory(prefix="team-git-probe-") as tmp:
        base = Path(tmp)
        proc = run(["version"], tmp)
        text = (proc.stdout + proc.stderr).decode("utf-8", "replace") if proc is not None else ""
        m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
        if proc is None or proc.returncode != 0 or m is None:
            out["code"] = "capability_missing"
            return out
        version = tuple(int(x) for x in m.groups())
        out["version"] = ".".join(map(str, version))
        if version < GITLEAKS_MIN_VERSION:
            out["code"] = "capability_missing"
            return out
        clean, canary = base / "clean", base / "canary"
        clean.mkdir()
        canary.mkdir()
        (clean / "notes.txt").write_text("team-git scanner probe: nothing to see here\n", encoding="utf-8")
        pem = (
            "-----BEGIN "
            + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7x9k2mPq8vLw4nRt6yBc0dFgHjKlMnOpQrStUvWxYz123456\n-----END "
            + "RSA PRIVATE KEY-----\n"
        )
        (canary / "id_rsa.txt").write_text(pem, encoding="utf-8")
        cmd = ["dir", "--no-banner", "--redact", "--ignore-gitleaks-allow"]
        ok_clean = run([*cmd, str(clean.resolve())], tmp)
        ok_leak = run([*cmd, str(canary.resolve())], tmp)
        if ok_clean is None or ok_clean.returncode != 0 or ok_leak is None or ok_leak.returncode != 1:
            out["code"] = "capability_missing"
            return out
    out["compatible"] = True
    return out


__all__ = [
    "ServiceError",
    "TeamGitService",
    "err",
    "held",
    "initialize",
    "join",
    "ok",
    "parse_turn_range",
    "probe_gitleaks",
]
