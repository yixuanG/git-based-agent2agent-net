"""Strictly read-only share state of T3 threads (``team-git thread-status``).

The T3 plugin asks for this on every thread switch, so it must never have side effects: no ``TeamGitService``, no
``StateDB``, no conversation binding, no write statement, and no database / WAL / SHM file that was not there before.

- A database whose ``-wal`` and ``-shm`` exist is opened with ``mode=ro`` (which sees committed WAL content).
- SQLite creates both files for a *cleanly closed* WAL database even with ``mode=ro``, and fails in a read-only
  directory. Without side files the main file is complete on its own, so a consistent copy is read into memory instead.
  ``immutable=1`` is never used: it would silently ignore a writer that starts meanwhile.
- When neither is possible (too large to copy, or only one of the side files is there) the database counts as
  unavailable: ``t3_unavailable`` / ``state_unavailable``.

The answer carries states, codes, counters and opaque ids. Message bodies are never read.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

from team_git.config import forbidden_root_reason, load_config, parse_iso, suggest_project_slug
from team_git.models import USER_ACTORS, LocalConfig, ProjectBinding, ResponseEnvelope, SourceRef
from team_git.scope import effective_config, grant_is_valid, independent_roots, project_for_thread, resolve_scope
from team_git.state import READABLE_SCHEMA_VERSIONS

# Beyond this size a closed WAL database is not copied into memory but reported as unavailable.
MAX_SNAPSHOT_BYTES = 256 * 1024 * 1024
# Side files appear and disappear one after the other while a writer starts or ends: look again before giving up.
OPEN_ATTEMPTS, OPEN_RETRY_SECONDS = 5, 0.02
# A ``pending`` row belongs to a running publish; an older one was left behind by a process that died.
STALE_PENDING = timedelta(minutes=30)


# ---------------------------------------------------------------------------
# read-only SQLite
# ---------------------------------------------------------------------------


def _side_files(path: Path) -> tuple[bool, bool]:
    return path.with_name(path.name + "-wal").exists(), path.with_name(path.name + "-shm").exists()


def _snapshot(path: Path) -> sqlite3.Connection | None:
    """In-memory copy of a database nobody has open, or ``None`` when that cannot be guaranteed."""
    for _ in range(3):
        before = path.stat()
        if before.st_size > MAX_SNAPSHOT_BYTES:
            return None
        data = bytearray(path.read_bytes())
        after = path.stat()
        if any(_side_files(path)):
            return None  # a writer appeared: its WAL is authoritative now
        if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size) or len(data) != after.st_size:
            continue
        if data[18:20] == b"\x02\x02":  # file format "WAL"; an in-memory database only knows the rollback journal
            data[18:20] = b"\x01\x01"
        conn = sqlite3.connect(":memory:", isolation_level=None)
        try:
            conn.deserialize(bytes(data))
            return conn
        except (AttributeError, sqlite3.Error):
            conn.close()
            return None
    return None


def _is_wal(path: Path) -> bool:
    with path.open("rb") as f:
        return 2 in f.read(20)[18:20]


def _connect(path: Path) -> sqlite3.Connection:
    """A connection that has no reason to create a side file, or ``sqlite3.OperationalError``."""
    for attempt in range(OPEN_ATTEMPTS):
        if attempt:
            time.sleep(OPEN_RETRY_SECONDS)
        side_files = _side_files(path)
        # Nothing is missing, or (rollback journal) nothing would be added.
        if all(side_files) or not (any(side_files) or _is_wal(path)):
            return sqlite3.connect(
                f"file:{quote(path.resolve().as_posix(), safe='/:')}?mode=ro",
                uri=True,
                timeout=5.0,
                isolation_level=None,
            )
        conn = None if any(side_files) else _snapshot(path)
        if conn is not None:
            return conn
    raise sqlite3.OperationalError("the database cannot be read without creating files next to it")


@contextmanager
def open_readonly(path: Path | str | None) -> Iterator[sqlite3.Connection | None]:
    """``None`` when the database does not exist. Never creates, changes or locks out anything.

    Raises ``sqlite3.Error`` / ``OSError`` when it cannot be read under these conditions.
    """
    p = Path(path) if path else None
    if p is None or not p.is_file():
        yield None
        return
    conn = _connect(p)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=1")
        conn.execute("BEGIN")  # one consistent view for all queries below
        # Attach to the side files now, while they are there: from here on no writer removes them.
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        yield conn
    finally:
        conn.close()


class _State:
    """The few reads of ``state.sqlite`` needed here; a missing database or table simply has no rows."""

    def __init__(self, conn: sqlite3.Connection | None) -> None:
        self.conn = conn
        self.tables: set[str] = set()
        if conn is not None:
            self.tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            version = self.one("meta", "k='schema_version'", (), "v")
            # Version 1 waits for its upgrade: without grants every thread is locked, which is what it will be.
            if version is not None and str(version["v"]) not in READABLE_SCHEMA_VERSIONS:
                raise sqlite3.DatabaseError("unsupported state schema_version")

    def rows(self, table: str, where: str = "1=1", params: tuple[Any, ...] = (), cols: str = "*") -> list[dict]:
        if self.conn is None or table not in self.tables:
            return []
        return [dict(r) for r in self.conn.execute(f"SELECT {cols} FROM {table} WHERE {where}", params)]

    def one(self, table: str, where: str, params: tuple[Any, ...], cols: str = "*") -> dict | None:
        found = self.rows(table, where, params, cols)
        return found[0] if found else None

    def conversation(self, cid: str | None) -> dict | None:
        row = self.one("conversations", "conversation_id=?", (cid,)) if cid else None
        if row is not None:
            try:
                row["metadata"] = json.loads(row.pop("metadata_json") or "{}")
            except ValueError:
                row["metadata"] = {}
        return row

    def conversation_of_source(self, source_key: str) -> str | None:
        row = self.one("source_aliases", "source_key=?", (source_key,), "conversation_id")
        return str(row["conversation_id"]) if row else None

    def t3_aliases(self, cid: str) -> list[dict]:
        return self.rows("source_aliases", "conversation_id=? AND adapter='t3' ORDER BY source_key", (cid,))

    def grant(self, source_key: str) -> dict | None:
        return self.one("thread_grants", "t3_source_key=?", (source_key,))

    def privacy(self, conv: dict) -> str | None:
        """``conversation_private`` / ``inherited_private`` / ``None``; a dangling ancestor counts as private."""
        if conv["privacy_state"] == "private":
            return "conversation_private"
        seen = {conv["conversation_id"]}
        parent = conv["metadata"].get("parent_conversation_id")
        while parent and parent not in seen:
            seen.add(parent)
            row = self.conversation(parent)
            if row is None or row["privacy_state"] == "private":
                return "inherited_private"
            parent = row["metadata"].get("parent_conversation_id")
        return None

    def own_revisions(self, share_id: str | None) -> list[dict]:
        if not share_id:
            return []
        return self.rows(
            "revision_catalog",
            "share_id=? AND is_own=1 AND withdrawn=0 ORDER BY created_at",
            (share_id,),
            "created_at, project",
        )


# ---------------------------------------------------------------------------
# building blocks shared with the service
# ---------------------------------------------------------------------------


def project_candidate(
    config: LocalConfig, project_id: str, *, title: str = "", workspace_root: str = ""
) -> dict[str, Any]:
    """What the user needs to register the T3 project of a thread (same safe fields as ``team-git projects``)."""
    reason = forbidden_root_reason(workspace_root) if workspace_root else None
    name = title or (Path(workspace_root).name if workspace_root else project_id)
    return {
        "t3_project_id": project_id,
        "name": name,
        "title": name,
        "workspace_root": workspace_root,
        "suggested_slug": suggest_project_slug(title, workspace_root, taken={p.slug for p in config.projects}),
        "forbidden_reason": reason,
        "can_register": reason is None,
    }


class ThreadStatusReader:
    """Answers for many threads over one pair of read-only connections."""

    def __init__(
        self,
        config: LocalConfig,
        state: sqlite3.Connection | None,
        t3: sqlite3.Connection | None,
        *,
        trust_worktrees: bool = True,
    ) -> None:
        from team_git.adapters.t3 import T3ProjectionAdapter

        self.config = config
        self.state = _State(state)
        self.t3 = t3
        self.trust_worktrees = trust_worktrees
        self.adapter = T3ProjectionAdapter(config.t3_data_dir)
        self._threads: dict[str, dict[str, Any] | None] = {}

    def thread(self, thread_id: str) -> dict[str, Any] | None:
        """T3 metadata of a thread; ``None`` if unknown or deleted. Raises ``sqlite3.Error`` when unreadable."""
        if self.t3 is None:
            raise sqlite3.OperationalError("t3_unavailable")
        if thread_id not in self._threads:
            info = self.adapter.describe_thread(self.t3, thread_id)
            self._threads[thread_id] = None if info is None or info["deleted"] else info
        return self._threads[thread_id]

    def _conversation_id(self, thread_id: str, info: dict[str, Any] | None) -> str | None:
        """The conversation this thread belongs to, or would join because its native session is already known."""
        from team_git.adapters.base import store_id_for

        cid = self.state.conversation_of_source(self.adapter.source_key_for(thread_id))
        if cid is not None or info is None:
            return cid
        roots = {"claude_code": self.config.claude_config_dir, "codex": self.config.codex_home}
        for kind, native_id in info["native"]:
            if roots.get(kind):
                ref = SourceRef(
                    adapter=kind, environment="local", store_id=store_id_for(Path(roots[kind])), native_id=native_id
                )
                cid = cid or self.state.conversation_of_source(ref.source_key)
        return cid

    def _lineage(self, thread_id: str) -> dict[str, Any] | None:
        try:
            return self.thread(thread_id)
        except sqlite3.Error:
            return None

    def _pending(self, cid: str) -> dict[str, Any] | None:
        rows = self.state.rows(
            "publish_queue",
            "conversation_id=? AND actor<>'mcp' AND status IN ('pending','queued') ORDER BY created_at DESC",
            (cid,),
        )
        fresh = datetime.now(UTC) - STALE_PENDING
        for row in sorted(rows, key=lambda r: r["status"] != "pending"):  # a running publish first
            changed = parse_iso(row["updated_at"])
            if row["status"] == "pending" and changed is not None and changed < fresh:
                continue
            kind = "publishing" if row["status"] == "pending" else "retry" if row["held_reason"] else "cooldown"
            return {
                "kind": kind,
                "request_id": row["request_id"],
                "execute_after": row["execute_after"] if row["status"] == "queued" else None,
            }
        return None

    def status(self, thread_id: str) -> dict[str, Any]:
        out: dict[str, Any] = {
            "thread_id": thread_id,
            "share_state": "locked",
            "registered": False,
            "project_slug": None,
            "auto_sync": False,
            "auto_publish": False,
            "generation": 0,
            "has_published": False,
            "previously_shared": False,
            "has_inherited_history": False,
            "locked_root_count": 0,
            "root_unlocked": False,
            "reason": None,
            "pending": None,
            "project_candidate": None,
        }

        def blocked(reason: str) -> dict[str, Any]:
            out.update(share_state="blocked", reason=reason)
            return out

        info, problem = None, None
        try:
            info = self.thread(thread_id)
            problem = None if info else "thread_not_found"
        except sqlite3.Error:
            problem = "t3_unavailable"
        key = self.adapter.source_key_for(thread_id)
        cid = self._conversation_id(thread_id, info)
        conv = self.state.conversation(cid)
        grant = self.state.grant(key) or {}
        out["generation"] = int(grant.get("generation") or 0)
        out["has_inherited_history"] = bool(info and info["inherits_history"])
        privacy = None
        if conv is not None:
            privacy = self.state.privacy(conv)
            out["has_published"] = bool(self.state.own_revisions(conv["share_id"]))
            out["pending"] = self._pending(conv["conversation_id"])

        project: ProjectBinding | None = None
        slug = conv["binding_slug"] if conv else None
        if info is not None or slug:
            project = project_for_thread(self.config, slug, info["project_id"] if info else None)
        if project is not None:
            out.update(registered=True, project_slug=project.slug, auto_publish=bool(project.auto_publish))
        if conv is not None and not privacy and problem != "thread_not_found":
            # This thread's own consent, whatever else blocks the conversation: the user can always withdraw it.
            given_for = project or (self.config.get_project(grant.get("project_slug") or "") if problem else None)
            out["root_unlocked"] = grant_is_valid(grant, conv["conversation_id"], given_for)
        if privacy:
            out.update(share_state="private", reason=privacy)
            return out
        if problem or info is None:
            return blocked(problem or "thread_not_found")
        if conv is not None and conv["publish_mode"] == "paused":
            return blocked("paused")

        # The history of a thread is the user's to approve, so its age never blocks a status.
        decision = resolve_scope(
            effective_config(self.config, conv, "t3", info["project_id"], trust_worktrees=self.trust_worktrees),
            adapter="t3",
            t3_project_id=info["project_id"],
            cwds=[info["cwd"]] if info["cwd"] else [],
            explicit_project_slug=slug,
            created_at=info["created_at"],
            history_approved=True,
        )
        if decision.reason == "unregistered_t3_project" and info["project_id"]:
            out["project_candidate"] = project_candidate(
                self.config,
                info["project_id"],
                title=info["project_title"],
                workspace_root=info["workspace_root"] or info["cwd"] or "",
            )
        if decision.verdict != "allow" or project is None:
            return blocked(decision.reason.split(":", 1)[0])

        granted = out["root_unlocked"]
        if conv is not None:
            natives = {a["native_id"]: a["source_key"] for a in self.state.t3_aliases(conv["conversation_id"])}
            natives = {n: k if n != thread_id else key for n, k in natives.items()}
            others = [natives[n] for n in independent_roots(natives, self._lineage) if natives[n] != key]
            out["locked_root_count"] = sum(
                not grant_is_valid(self.state.grant(k), conv["conversation_id"], project) for k in others
            )
        out["previously_shared"] = out["has_published"] and not granted
        if granted and out["locked_root_count"]:
            return blocked("merged_thread_locked")
        if granted and conv is not None and conv["publish_mode"] == "follow":
            out["share_state"] = "unlocked"
            out["auto_sync"] = out["auto_publish"]
        return out

    def previously_shared(self) -> list[dict[str, Any]]:
        """Threads shared from here whose automatic sync is not allowed (any more)."""
        items: list[dict[str, Any]] = []
        convs = self.state.rows(
            "conversations",
            "share_id IS NOT NULL AND privacy_state<>'private' AND publish_mode<>'paused' ORDER BY conversation_id",
            cols="conversation_id, share_id",
        )
        for conv in convs:
            cid = conv["conversation_id"]
            revisions = self.state.own_revisions(conv["share_id"])
            if not revisions:
                continue
            for alias in self.state.t3_aliases(cid):
                status = self.status(alias["native_id"])
                slug = status["project_slug"]
                offline = status["reason"] == "t3_unavailable"
                if offline and slug is None and self.config.get_project(revisions[-1]["project"]):
                    slug = revisions[-1]["project"]
                if not slug or not (status["previously_shared"] or (offline and not self._granted(alias, slug))):
                    continue
                info = self._lineage(alias["native_id"]) or {}
                items.append(
                    {
                        "thread_id": alias["native_id"],
                        "conversation_id": cid,
                        "share_id": conv["share_id"],
                        "project_slug": slug,
                        "title": info.get("title") or "",
                        "last_published_at": revisions[-1]["created_at"] or None,
                        "had_manual_publish": self._had_manual_publish(cid),
                    }
                )
        items.sort(key=lambda i: (i["last_published_at"] or "", i["thread_id"]), reverse=True)
        return items

    def _granted(self, alias: dict[str, Any], slug: str) -> bool:
        return grant_is_valid(
            self.state.grant(alias["source_key"]), alias["conversation_id"], self.config.get_project(slug)
        )

    def _had_manual_publish(self, cid: str) -> bool:
        rows = self.state.rows(
            "publish_queue", "conversation_id=? AND status='published' AND trigger='manual'", (cid,), "actor"
        )
        return any(r["actor"] in USER_ACTORS for r in rows)


@contextmanager
def open_reader(config: LocalConfig, *, trust_worktrees: bool = True) -> Iterator[ThreadStatusReader]:
    state_path = config.state_db_path or Path(config.data_dir) / "state.sqlite"
    t3_path = Path(config.t3_data_dir) / "statev2.sqlite" if config.t3_data_dir else None
    with open_readonly(state_path) as state, _open_t3(t3_path) as t3:
        yield ThreadStatusReader(config, state, t3, trust_worktrees=trust_worktrees)


@contextmanager
def _open_t3(path: Path | None) -> Iterator[sqlite3.Connection | None]:
    """An unreadable T3 database is a status (``t3_unavailable``), not a failure."""
    ctx = open_readonly(path)
    try:
        conn = ctx.__enter__()
    except (OSError, sqlite3.Error):
        yield None
        return
    try:
        yield conn
    finally:
        ctx.__exit__(None, None, None)


def thread_status(config: LocalConfig, thread_id: str, *, trust_worktrees: bool = True) -> dict[str, Any]:
    """``ThreadStatusPayload`` of one T3 thread."""
    with open_reader(config, trust_worktrees=trust_worktrees) as reader:
        return reader.status(thread_id)


def run_thread_status(
    config_path: Path, *, thread_id: str | None = None, previously_shared: bool = False, include_t3: bool = False
) -> ResponseEnvelope:
    """CLI entry. Raises ``FileNotFoundError`` (not initialized) / ``ConfigError`` like every other command.

    While no project enables T3 the T3 data directory is not touched unless ``include_t3`` (``--include-t3``) is
    given: ``t3_not_enabled`` (PRD §1.3 #5).
    """
    from team_git.adapters.registry import t3_enabled

    if bool(thread_id) == bool(previously_shared):
        raise ValueError("use either --thread or --previously-shared")
    config = load_config(config_path)
    if not include_t3 and not t3_enabled(config):
        return ResponseEnvelope(status="error", error_code="t3_not_enabled")
    try:
        with open_reader(config) as reader:
            data = {"items": reader.previously_shared()} if previously_shared else reader.status(str(thread_id))
    except (OSError, sqlite3.Error):
        return ResponseEnvelope(status="error", error_code="state_unavailable", retryable=True)
    return ResponseEnvelope(status="ok", data=data)


__all__ = [
    "ThreadStatusReader",
    "open_reader",
    "open_readonly",
    "project_candidate",
    "run_thread_status",
    "thread_status",
]
