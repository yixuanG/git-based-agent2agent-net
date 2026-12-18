"""Local private SQLite state (``~/.team-git/state.sqlite``, WAL, atomic transactions).

Identity is decoupled into four core tables (roadmap §2.1 / hook #2):

- ``conversations``   logical conversation (random ``conversation_id``) carrying privacy & publish mode
- ``source_aliases``  physical sources (T3 thread / CLI session ...) bound to a conversation
- ``source_cursors``  per-source incremental cursor
- ``event_aliases``   source event -> team-side opaque ``stream_id / turn_id / event_id``

Anti-pattern #1: team-facing IDs are random opaque short IDs stored in alias tables and are NEVER derived
from T3 ``thread_id`` / ``turn_item_id`` or any native identifier.

Privacy lives on ``conversation_id``: :meth:`StateDB.mark_private` persists immediately, cancels pending
``publish_queue`` items of the conversation *and every derived descendant*, and removes them from triage.

Sharing consent lives in ``thread_grants``, one row per T3 root thread; a missing row means locked. ``generation`` counts
every change. Withdrawing consent sets ``revoked_generation`` to the new generation, which invalidates all requests
recorded under an earlier one, even if the thread is unlocked again later.

Schema version 2 (v1.3) is version 1 plus that table and the triggers below; ``StateDB`` upgrades in place, in a single
transaction. Later additions stay within version 2 as defaulted columns added after a ``PRAGMA table_info`` check
(``triage_items.origin``: ``'live'`` or ``'history'``), so a v1.3 database opens unchanged and ``thread-status`` keeps
reading it without writing. The number is what keeps older versions away: they know nothing of grants and would deliver what has been
locked since, but they refuse every schema version except 1. There is no way back to version 1.

``consent_epoch`` (a ``sync_status`` key) counts everything that may change what is allowed to be sent. Triggers raise it
in the transaction of the change itself, so no writer can forget it. Whoever reads the same number before and after
checking several things knows that all of it was true at the same time.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from team_git.models import AUTO_TRIGGERS, USER_ACTORS, AdapterCursor

STATE_SCHEMA_VERSION = 2
READABLE_SCHEMA_VERSIONS = ("1", "2")  # 1 is upgraded when opened, and read as it is by ``thread-status``

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations(
  conversation_id TEXT PRIMARY KEY,
  binding_slug TEXT,
  share_id TEXT UNIQUE,
  privacy_state TEXT NOT NULL DEFAULT 'inherit'
    CHECK (privacy_state IN ('inherit','public_eligible','private')),
  publish_mode TEXT NOT NULL DEFAULT 'auto'
    CHECK (publish_mode IN ('auto','manual','follow','paused')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS source_aliases(
  source_key TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES conversations(conversation_id),
  adapter TEXT NOT NULL,
  store_id TEXT NOT NULL,
  native_id TEXT NOT NULL,
  sub_id TEXT,
  surface TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_aliases_conv ON source_aliases(conversation_id);
CREATE INDEX IF NOT EXISTS idx_source_aliases_native ON source_aliases(adapter, store_id, native_id);

CREATE TABLE IF NOT EXISTS source_cursors(
  source_key TEXT PRIMARY KEY,
  cursor_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS stream_aliases(
  conversation_id TEXT NOT NULL,
  local_stream_key TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('main','subagent','sidechat')),
  PRIMARY KEY (conversation_id, local_stream_key)
);

CREATE TABLE IF NOT EXISTS turn_aliases(
  conversation_id TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  local_turn_key TEXT NOT NULL,
  turn_id TEXT NOT NULL,
  PRIMARY KEY (conversation_id, stream_id, local_turn_key)
);

CREATE TABLE IF NOT EXISTS event_aliases(
  conversation_id TEXT NOT NULL,
  source_key TEXT NOT NULL,
  source_event_key TEXT NOT NULL,
  stream_id TEXT NOT NULL,
  turn_id TEXT,
  event_id TEXT NOT NULL,
  PRIMARY KEY (conversation_id, source_key, source_event_key)
);
CREATE INDEX IF NOT EXISTS idx_event_aliases_event ON event_aliases(event_id);

CREATE TABLE IF NOT EXISTS publish_queue(
  request_id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  project_slug TEXT,
  trigger TEXT NOT NULL,
  actor TEXT NOT NULL,
  status TEXT NOT NULL,
  execute_after TEXT,
  held_reason TEXT,
  pending_confirm_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_publish_queue_conv ON publish_queue(conversation_id, status);
CREATE INDEX IF NOT EXISTS idx_publish_queue_due ON publish_queue(status, execute_after);

CREATE TABLE IF NOT EXISTS read_baselines(
  branch TEXT NOT NULL,
  share_id TEXT NOT NULL,
  last_seen_revision_id TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (branch, share_id)
);

CREATE TABLE IF NOT EXISTS fork_records(
  fork_id TEXT PRIMARY KEY,
  project_slug TEXT,
  source_author TEXT NOT NULL,
  source_device_id TEXT NOT NULL,
  source_share_id TEXT NOT NULL,
  source_revision_id TEXT NOT NULL,
  source_git_commit TEXT,
  kind TEXT NOT NULL,
  target_dir TEXT,
  work_dir TEXT,
  t3_thread_id TEXT,
  client_request_id TEXT,
  status TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fork_records_source ON fork_records(source_share_id, source_revision_id);

CREATE TABLE IF NOT EXISTS triage_items(
  conversation_id TEXT NOT NULL,
  source_key TEXT NOT NULL,
  adapter TEXT NOT NULL,
  surface TEXT,
  title TEXT,
  cwd TEXT,
  suggested_project TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  reason TEXT,
  discovered_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  origin TEXT NOT NULL DEFAULT 'live',
  PRIMARY KEY (conversation_id, source_key)
);

CREATE TABLE IF NOT EXISTS file_versions(
  conversation_id TEXT NOT NULL,
  logical_path TEXT NOT NULL,
  file_version INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (conversation_id, logical_path, file_version)
);

CREATE TABLE IF NOT EXISTS withdrawals_local(
  share_id TEXT NOT NULL,
  revision_id TEXT NOT NULL DEFAULT '',
  branch TEXT NOT NULL DEFAULT '',
  withdrawn_at TEXT NOT NULL,
  reason TEXT,
  PRIMARY KEY (share_id, revision_id, branch)
);

CREATE TABLE IF NOT EXISTS trusted_tips(
  branch TEXT PRIMARY KEY,
  commit_oid TEXT NOT NULL,
  verified_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revision_catalog(
  branch TEXT NOT NULL,
  share_id TEXT NOT NULL,
  revision_id TEXT NOT NULL,
  commit_oid TEXT NOT NULL,
  manifest_path TEXT NOT NULL,
  project TEXT NOT NULL,
  author TEXT NOT NULL,
  device_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  parent_revision_id TEXT,
  kind TEXT,
  title TEXT,
  summary TEXT,
  forked_from_json TEXT,
  withdrawn INTEGER NOT NULL DEFAULT 0,
  is_own INTEGER NOT NULL DEFAULT 0,
  verified_at TEXT NOT NULL,
  PRIMARY KEY (branch, share_id, revision_id)
);
CREATE INDEX IF NOT EXISTS idx_catalog_share ON revision_catalog(share_id, created_at);

CREATE TABLE IF NOT EXISTS sync_status(
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS thread_grants(
  t3_source_key TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL,
  project_slug TEXT,
  t3_project_id TEXT,
  binding_epoch TEXT,
  active INTEGER NOT NULL DEFAULT 0,
  generation INTEGER NOT NULL DEFAULT 0,
  revoked_generation INTEGER NOT NULL DEFAULT 0,
  granted_at TEXT,
  baseline_at TEXT,
  granted_via TEXT,
  updated_at TEXT NOT NULL
);
"""

CONSENT_EPOCH = "consent_epoch"
_BUMP_CONSENT_EPOCH = (
    f"INSERT INTO sync_status(key, value_json, updated_at) VALUES('{CONSENT_EPOCH}', '1', datetime('now'))"
    " ON CONFLICT(key) DO UPDATE SET value_json=CAST(value_json AS INTEGER)+1, updated_at=excluded.updated_at"
)
# What counts: lock / unlock / revoke (every one starts a new generation), private, unprivate, pause, publish mode,
# moving a conversation to another project, cancelling a request, and who belongs to a conversation: every T3 thread in
# it needs its own consent. Discovery adds conversations all the time; the first source of a new one changes nothing for
# a running push, unless the conversation is private or derived (citing it has consequences from then on).
# Another ``TEAM.toml`` brings other content rules. ``trusted_tips`` only holds the one the remote has; an admin's own
# change is in force on this device before that, so the version in force is noted as ``team_policy`` (``trusted_main``).
# Changes of ``config.toml`` are reported by the service (``StateDB.consent_changed``). A baseline is no consent: it only
# tells what automation has sent already.
_SCHEMA += "".join(
    f"CREATE TRIGGER IF NOT EXISTS consent_epoch_{name} AFTER {event} WHEN {condition}\n"
    f"BEGIN {_BUMP_CONSENT_EPOCH}; END;\n"
    for name, event, condition in (
        ("granted", "INSERT ON thread_grants", "1"),
        (
            "grant",
            "UPDATE ON thread_grants",
            "(OLD.generation, OLD.active, OLD.conversation_id, OLD.project_slug, OLD.binding_epoch) IS NOT"
            " (NEW.generation, NEW.active, NEW.conversation_id, NEW.project_slug, NEW.binding_epoch)",
        ),
        (
            "conversation",
            "UPDATE ON conversations",
            "(OLD.privacy_state, OLD.publish_mode, OLD.binding_slug) IS NOT"
            " (NEW.privacy_state, NEW.publish_mode, NEW.binding_slug)",
        ),
        ("cancel", "UPDATE ON publish_queue", "NEW.status='cancelled' AND OLD.status<>'cancelled'"),
        (
            "joined",
            "INSERT ON source_aliases",
            "EXISTS(SELECT 1 FROM source_aliases"
            " WHERE conversation_id=NEW.conversation_id AND source_key<>NEW.source_key)"
            " OR EXISTS(SELECT 1 FROM conversations WHERE conversation_id=NEW.conversation_id"
            " AND (privacy_state<>'inherit' OR metadata_json<>'{}'))",
        ),
        (
            "member",
            "UPDATE ON source_aliases",
            "(OLD.source_key, OLD.conversation_id, OLD.adapter, OLD.store_id, OLD.native_id, OLD.sub_id) IS NOT"
            " (NEW.source_key, NEW.conversation_id, NEW.adapter, NEW.store_id, NEW.native_id, NEW.sub_id)",
        ),
        ("left", "DELETE ON source_aliases", "1"),
        ("team", "UPDATE ON trusted_tips", "NEW.branch='main' AND OLD.commit_oid<>NEW.commit_oid"),
        ("team_pinned", "INSERT ON trusted_tips", "NEW.branch='main'"),
        ("policy_found", "INSERT ON sync_status", "NEW.key IN ('team_policy', 'main_unverified')"),
        (
            "policy",
            "UPDATE ON sync_status",
            "NEW.key IN ('team_policy', 'main_unverified') AND OLD.value_json<>NEW.value_json",
        ),
    )
)

PENDING_QUEUE_STATUSES = ("queued", "held", "confirm_required", "pending")
TRIAGE_ORIGINS = ("live", "history")
# Additive, defaulted columns of schema version 2: ``(table, column, definition)``. Added only when missing.
_ADDITIVE_COLUMNS = (("triage_items", "origin", "TEXT NOT NULL DEFAULT 'live'"),)


class StateError(RuntimeError):
    """Raised on state integrity violations (e.g. alias already bound elsewhere)."""


def _statements(script: str) -> Iterator[str]:
    """The statements of a script one by one: ``executescript`` would commit the transaction it is called in."""
    statement = ""
    for line in script.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            yield statement
            statement = ""
    if statement.strip():
        raise StateError("incomplete schema statement")


def is_busy(exc: sqlite3.Error) -> bool:
    """Somebody else holds the database right now; everything else is a real failure."""
    return getattr(exc, "sqlite_errorcode", 0) & 0xFF in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


def when_not_busy[T](step: Callable[[], T], timeout: float) -> T:
    """Repeat ``step`` while the database is busy, for ``timeout`` seconds at most.

    SQLite's own ``busy_timeout`` does not cover everything: switching a new database to WAL fails at once when several
    processes open it at the same time.
    """
    deadline = time.monotonic() + timeout
    delay = 0.005
    while True:
        try:
            return step()
        except sqlite3.OperationalError as exc:
            if not is_busy(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(delay * (0.5 + secrets.randbelow(1000) / 1000))
        delay = min(delay * 2, 0.1)


def _now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_utc(ts: str | datetime | None) -> str | None:
    """Normalize a timestamp to ``YYYY-MM-DDTHH:MM:SSZ`` (UTC). ``None`` stays ``None``; garbage raises."""
    if ts is None or ts == "":
        return None
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo else ts.replace(tzinfo=UTC)
    else:
        raw = str(ts).strip()
        if raw.endswith(("Z", "z")):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
        except ValueError as exc:
            raise StateError(f"invalid timestamp {ts!r}") from exc
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def new_opaque_id(prefix: str, nbytes: int = 8) -> str:
    """Random opaque team-side ID, e.g. ``s_3f9a1c0b7d2e4a61`` (never derived from native IDs)."""
    return f"{prefix}_{secrets.token_hex(nbytes)}"


class StateDB:
    """Thread-safe wrapper around the local state SQLite database."""

    def __init__(self, path: Path | str, *, timeout: float = 10.0) -> None:
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), timeout=timeout, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._depth = 0
        try:
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.execute(f"PRAGMA busy_timeout={int(timeout * 1000)}")
            when_not_busy(self._found_version, timeout)  # the journal mode is part of the file: look before changing it
            if str(path) != ":memory:":
                when_not_busy(lambda: self._conn.execute("PRAGMA journal_mode=WAL").fetchone(), timeout)
            self._conn.execute("PRAGMA synchronous=NORMAL")
            when_not_busy(self._prepare_schema, timeout)
        except BaseException:
            self._conn.close()
            raise

    # ------------------------------------------------------------------ infra

    def _found_version(self) -> str | None:
        """Schema version of the file, ``None`` for a new one. Refuses what this version cannot read."""
        found = None
        if self._one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'"):
            row = self._one("SELECT v FROM meta WHERE k='schema_version'")
            found = str(row["v"]) if row else None
        if found is not None and found not in READABLE_SCHEMA_VERSIONS:
            raise StateError(f"unsupported state schema_version {found!r}")
        return found

    def _prepare_schema(self) -> None:
        """Create the schema or upgrade version 1, all or nothing. Any other version is left as it is.

        The write lock is taken before looking, so of several processes starting at once only one upgrades.
        """
        with self.transaction() as c:
            found = self._found_version()
            for statement in _statements(_SCHEMA):
                c.execute(statement)
            for table, column, definition in _ADDITIVE_COLUMNS:
                have = {str(r["name"]) for r in c.execute(f"PRAGMA table_info({table})").fetchall()}
                if column not in have:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            if found != str(STATE_SCHEMA_VERSION):
                c.execute(
                    "INSERT INTO meta(k, v) VALUES('schema_version', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                    (str(STATE_SCHEMA_VERSION),),
                )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> StateDB:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Re-entrant ``BEGIN IMMEDIATE`` transaction (nested calls join the outer one)."""
        with self._lock:
            outer = self._depth == 0
            if outer:
                self._conn.execute("BEGIN IMMEDIATE")
            self._depth += 1
            try:
                yield self._conn
            except BaseException:
                self._depth -= 1
                if outer:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                self._depth -= 1
                if outer:
                    self._conn.execute("COMMIT")

    def _one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, params).fetchone()

    def _all(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    # ------------------------------------------------------------ conversations

    def create_conversation(
        self,
        *,
        binding_slug: str | None = None,
        publish_mode: str = "auto",
        privacy_state: str = "inherit",
        metadata: dict[str, Any] | None = None,
        parent_conversation_id: str | None = None,
    ) -> str:
        """Create a logical conversation. A child of a private parent is born private (contagion)."""
        cid = new_opaque_id("c")
        now = _now()
        meta = dict(metadata or {})
        with self.transaction() as c:
            if parent_conversation_id:
                if self.get_conversation(parent_conversation_id) is None:
                    raise StateError("unknown parent conversation (fail-closed)")
                meta["parent_conversation_id"] = parent_conversation_id
                if self.is_private(parent_conversation_id):
                    privacy_state, publish_mode = "private", "paused"
            c.execute(
                "INSERT INTO conversations(conversation_id, binding_slug, share_id, privacy_state, publish_mode,"
                " created_at, updated_at, metadata_json) VALUES(?,?,NULL,?,?,?,?,?)",
                (cid, binding_slug, privacy_state, publish_mode, now, now, json.dumps(meta, sort_keys=True)),
            )
        return cid

    def get_conversation(self, conversation_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM conversations WHERE conversation_id=?", (conversation_id,))
        if row is None:
            return None
        out = dict(row)
        out["metadata"] = json.loads(out.pop("metadata_json") or "{}")
        return out

    def get_conversation_for_source(self, source_key: str) -> str | None:
        row = self._one("SELECT conversation_id FROM source_aliases WHERE source_key=?", (source_key,))
        return str(row["conversation_id"]) if row else None

    def get_conversation_by_share(self, share_id: str) -> str | None:
        row = self._one("SELECT conversation_id FROM conversations WHERE share_id=?", (share_id,))
        return str(row["conversation_id"]) if row else None

    def get_or_create_conversation(
        self,
        source_key: str,
        *,
        adapter: str,
        store_id: str,
        native_id: str,
        sub_id: str | None = None,
        surface: str = "",
        binding_slug: str | None = None,
        publish_mode: str = "auto",
    ) -> str:
        """Return the conversation bound to ``source_key``, creating conversation + alias atomically if absent."""
        with self.transaction():
            existing = self.get_conversation_for_source(source_key)
            if existing:
                return existing
            cid = self.create_conversation(binding_slug=binding_slug, publish_mode=publish_mode)
            self.bind_source_alias(
                cid,
                source_key,
                adapter=adapter,
                store_id=store_id,
                native_id=native_id,
                sub_id=sub_id,
                surface=surface,
            )
            return cid

    def bind_source_alias(
        self,
        conversation_id: str,
        source_key: str,
        *,
        adapter: str,
        store_id: str,
        native_id: str,
        sub_id: str | None = None,
        surface: str = "",
        status: str = "active",
        rebind: bool = False,
    ) -> None:
        """Bind a physical source to a conversation.

        Re-binding a source already attached to another conversation requires ``rebind=True``; privacy is the
        highest-priority field across aliases, so if the previous conversation was private the target becomes
        private too (never the other way round).
        """
        now = _now()
        with self.transaction() as c:
            if self.get_conversation(conversation_id) is None:
                raise StateError(f"unknown conversation {conversation_id!r}")
            prev = self.get_conversation_for_source(source_key)
            if prev and prev != conversation_id:
                if not rebind:
                    raise StateError("source alias already bound to another conversation")
                if self.is_private(prev):
                    self.mark_private(conversation_id, reason="alias_private_contagion")
                if self.get_thread_grant(source_key) is not None:
                    self.revoke_thread(source_key, conversation_id)  # consent never moves to another conversation
            c.execute(
                "INSERT INTO source_aliases(source_key, conversation_id, adapter, store_id, native_id, sub_id, surface,"
                " status, updated_at) VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(source_key) DO UPDATE SET"
                " conversation_id=excluded.conversation_id, adapter=excluded.adapter, store_id=excluded.store_id,"
                " native_id=excluded.native_id, sub_id=excluded.sub_id, surface=excluded.surface,"
                " status=excluded.status, updated_at=excluded.updated_at",
                (source_key, conversation_id, adapter, store_id, native_id, sub_id, surface, status, now),
            )

    def set_source_status(self, source_key: str, status: str) -> None:
        """E.g. ``source_unavailable`` when a native log disappears (NEVER interpreted as withdrawal)."""
        with self.transaction() as c:
            c.execute(
                "UPDATE source_aliases SET status=?, updated_at=? WHERE source_key=?", (status, _now(), source_key)
            )

    def list_source_aliases(self, conversation_id: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self._all(
                "SELECT * FROM source_aliases WHERE conversation_id=? ORDER BY source_key", (conversation_id,)
            )
        ]

    def conversations_for_native_id(self, native_id: str, *, adapter: str | None = None) -> list[str]:
        """Conversations having an alias with this native id (e.g. a cited T3 ``thread_id``)."""
        if adapter:
            rows = self._all(
                "SELECT DISTINCT conversation_id FROM source_aliases WHERE native_id=? AND adapter=? ORDER BY 1",
                (native_id, adapter),
            )
        else:
            rows = self._all(
                "SELECT DISTINCT conversation_id FROM source_aliases WHERE native_id=? ORDER BY 1", (native_id,)
            )
        return [str(r["conversation_id"]) for r in rows]

    def set_share_id(self, conversation_id: str, share_id: str) -> None:
        with self.transaction() as c:
            row = c.execute("SELECT share_id FROM conversations WHERE conversation_id=?", (conversation_id,)).fetchone()
            if row is None:
                raise StateError(f"unknown conversation {conversation_id!r}")
            if row["share_id"] and row["share_id"] != share_id:
                raise StateError("conversation already has a different share_id")
            c.execute(
                "UPDATE conversations SET share_id=?, updated_at=? WHERE conversation_id=?",
                (share_id, _now(), conversation_id),
            )

    def get_or_alloc_share_id(self, conversation_id: str) -> str:
        with self.transaction():
            conv = self.get_conversation(conversation_id)
            if conv is None:
                raise StateError(f"unknown conversation {conversation_id!r}")
            if conv["share_id"]:
                return str(conv["share_id"])
            sid = new_opaque_id("sh")
            self.set_share_id(conversation_id, sid)
            return sid

    def set_binding(self, conversation_id: str, binding_slug: str | None) -> None:
        with self.transaction() as c:
            c.execute(
                "UPDATE conversations SET binding_slug=?, updated_at=? WHERE conversation_id=?",
                (binding_slug, _now(), conversation_id),
            )

    def clear_binding_for_project(self, slug: str) -> int:
        with self.transaction() as c:
            cur = c.execute(
                "UPDATE conversations SET binding_slug=NULL, updated_at=? WHERE binding_slug=?",
                (_now(), slug),
            )
            return int(cur.rowcount or 0)

    def set_publish_mode(self, conversation_id: str, mode: str) -> None:
        if mode not in ("auto", "manual", "follow", "paused"):
            raise StateError(f"invalid publish_mode {mode!r}")
        with self.transaction() as c:
            if mode != "paused" and self.is_private(conversation_id):
                raise StateError("cannot enable publishing for a private conversation")
            c.execute(
                "UPDATE conversations SET publish_mode=?, updated_at=? WHERE conversation_id=?",
                (mode, _now(), conversation_id),
            )

    def update_metadata(self, conversation_id: str, **fields: Any) -> None:
        with self.transaction() as c:
            conv = self.get_conversation(conversation_id)
            if conv is None:
                raise StateError(f"unknown conversation {conversation_id!r}")
            meta = conv["metadata"]
            meta.update(fields)
            c.execute(
                "UPDATE conversations SET metadata_json=?, updated_at=? WHERE conversation_id=?",
                (json.dumps(meta, sort_keys=True), _now(), conversation_id),
            )

    # --------------------------------------------------------------- privacy

    def link_derived_conversation(self, child_conversation_id: str, parent_conversation_id: str) -> None:
        """Record that ``child`` derives from ``parent`` (fork / cited / summarized). Private parent => private child."""
        with self.transaction():
            if self.get_conversation(parent_conversation_id) is None:
                raise StateError("unknown parent conversation (fail-closed)")
            self.update_metadata(child_conversation_id, parent_conversation_id=parent_conversation_id)
            if self.is_private(parent_conversation_id):
                self.mark_private(child_conversation_id, reason="derived_from_private")

    def _ancestors(self, conversation_id: str) -> list[str]:
        out: list[str] = []
        seen = {conversation_id}
        cur = conversation_id
        while True:
            conv = self.get_conversation(cur)
            if conv is None:
                return out
            parent = conv["metadata"].get("parent_conversation_id")
            if not parent or parent in seen:
                return out
            seen.add(parent)
            out.append(parent)
            cur = parent

    def descendants(self, conversation_id: str) -> list[str]:
        """All conversations deriving (transitively) from ``conversation_id`` — cycle-safe."""
        rows = self._all("SELECT conversation_id, metadata_json FROM conversations")
        children: dict[str, list[str]] = {}
        for r in rows:
            try:
                parent = json.loads(r["metadata_json"] or "{}").get("parent_conversation_id")
            except json.JSONDecodeError:
                parent = None
            if parent:
                children.setdefault(str(parent), []).append(str(r["conversation_id"]))
        out: list[str] = []
        seen = {conversation_id}
        stack = [conversation_id]
        while stack:
            cur = stack.pop()
            for ch in sorted(children.get(cur, [])):
                if ch not in seen:
                    seen.add(ch)
                    out.append(ch)
                    stack.append(ch)
        return out

    def privacy_state_of(self, conversation_id: str) -> str | None:
        """Effective privacy: ``"private"`` (self or any ancestor), the own state otherwise, ``None`` if unknown.

        A dangling ancestor link (parent row missing) is reported as ``"private"`` (fail-closed).
        """
        own = self._one("SELECT privacy_state FROM conversations WHERE conversation_id=?", (conversation_id,))
        if own is None:
            return None
        if own["privacy_state"] == "private":
            return "private"
        for cid in self._ancestors(conversation_id):
            row = self._one("SELECT privacy_state FROM conversations WHERE conversation_id=?", (cid,))
            if row is None or row["privacy_state"] == "private":
                return "private"
        return str(own["privacy_state"])

    def is_known(self, conversation_id: str) -> bool:
        return self._one("SELECT 1 FROM conversations WHERE conversation_id=?", (conversation_id,)) is not None

    def is_private(self, conversation_id: str) -> bool:
        """Private if marked private itself OR any ancestor is private. Unknown conversations count as private."""
        state = self.privacy_state_of(conversation_id)
        return state is None or state == "private"

    def is_source_private(self, source_key: str) -> bool:
        cid = self.get_conversation_for_source(source_key)
        return bool(cid) and self.is_private(cid)  # type: ignore[arg-type]

    def mark_private(self, conversation_id: str, *, reason: str = "user") -> dict[str, Any]:
        """Persist privacy immediately; cancel pending publish items & drop triage for it and all descendants."""
        now = _now()
        with self.transaction() as c:
            if self.get_conversation(conversation_id) is None:
                raise StateError(f"unknown conversation {conversation_id!r}")
            targets = [conversation_id, *self.descendants(conversation_id)]
            cancelled = 0
            removed = 0
            for cid in targets:
                c.execute(
                    "UPDATE conversations SET privacy_state='private', publish_mode='paused', updated_at=?"
                    " WHERE conversation_id=?",
                    (now, cid),
                )
                placeholders = ",".join("?" for _ in PENDING_QUEUE_STATUSES)
                cur = c.execute(
                    f"UPDATE publish_queue SET status='cancelled', held_reason=?, updated_at=?"
                    f" WHERE conversation_id=? AND status IN ({placeholders})",
                    ("private:" + reason, now, cid, *PENDING_QUEUE_STATUSES),
                )
                cancelled += cur.rowcount
                for alias in self.list_source_aliases(cid):
                    if alias["adapter"] == "t3":
                        self.revoke_thread(alias["source_key"], cid)
                cur = c.execute("DELETE FROM triage_items WHERE conversation_id=?", (cid,))
                removed += cur.rowcount
        return {"conversations": targets, "cancelled_queue_items": cancelled, "removed_triage_items": removed}

    def clear_private(self, conversation_id: str) -> None:
        """Explicit user action only. Publishing stays ``manual`` afterwards (never auto-resumes)."""
        with self.transaction() as c:
            c.execute(
                "UPDATE conversations SET privacy_state='inherit', publish_mode='manual', updated_at=?"
                " WHERE conversation_id=?",
                (_now(), conversation_id),
            )

    # -------------------------------------------------------- thread grants

    def consent_epoch(self) -> int:
        return int(self.get_sync_status(CONSENT_EPOCH) or 0)

    def consent_changed(self) -> None:
        """Something outside this database that decides what may be sent has changed (project registrations)."""
        with self.transaction() as c:
            c.execute(_BUMP_CONSENT_EPOCH)

    def get_thread_grant(self, source_key: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM thread_grants WHERE t3_source_key=?", (source_key,))
        return dict(row) if row else None

    def list_thread_grants(
        self, *, project_slug: str | None = None, conversation_id: str | None = None, active_only: bool = False
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM thread_grants WHERE 1=1"
        params: list[Any] = []
        for col, val in (("project_slug", project_slug), ("conversation_id", conversation_id)):
            if val is not None:
                sql += f" AND {col}=?"
                params.append(val)
        if active_only:
            sql += " AND active=1"
        return [dict(r) for r in self._all(sql + " ORDER BY t3_source_key", tuple(params))]

    def grant_thread(
        self,
        source_key: str,
        conversation_id: str,
        *,
        project_slug: str,
        t3_project_id: str | None,
        binding_epoch: str,
        baseline_at: str,
        via: str,
        request_generation: int | None = None,
    ) -> dict[str, Any] | None:
        """Unlock a thread. ``request_generation`` refuses (``None``) if it was locked after that request was made."""
        now = _now()
        with self.transaction() as c:
            prev = self.get_thread_grant(source_key)
            if prev and request_generation is not None and prev["revoked_generation"] > request_generation:
                return None
            c.execute(
                "INSERT INTO thread_grants(t3_source_key, conversation_id, project_slug, t3_project_id, binding_epoch,"
                " active, generation, revoked_generation, granted_at, baseline_at, granted_via, updated_at)"
                " VALUES(?,?,?,?,?,1,1,0,?,?,?,?) ON CONFLICT(t3_source_key) DO UPDATE SET"
                " conversation_id=excluded.conversation_id, project_slug=excluded.project_slug,"
                " t3_project_id=excluded.t3_project_id, binding_epoch=excluded.binding_epoch, active=1,"
                " generation=generation+1, granted_at=excluded.granted_at, baseline_at=excluded.baseline_at,"
                " granted_via=excluded.granted_via, updated_at=excluded.updated_at",
                (
                    source_key,
                    conversation_id,
                    project_slug,
                    t3_project_id,
                    binding_epoch,
                    now,
                    baseline_at,
                    via,
                    now,
                ),
            )
            return self.get_thread_grant(source_key)

    def advance_grant_baseline(self, source_key: str, baseline_at: str) -> None:
        """Everything up to ``baseline_at`` is published: only newer content is worth an automatic publish."""
        with self.transaction() as c:
            c.execute(
                "UPDATE thread_grants SET baseline_at=?, updated_at=? WHERE t3_source_key=? AND active=1",
                (baseline_at, _now(), source_key),
            )

    def revoke_thread(self, source_key: str, conversation_id: str) -> bool:
        """Lock a thread; returns whether it was unlocked. Always starts a new generation (stops running requests)."""
        now = _now()
        with self.transaction() as c:
            prev = self.get_thread_grant(source_key)
            c.execute(
                "INSERT INTO thread_grants(t3_source_key, conversation_id, active, generation, revoked_generation,"
                " updated_at) VALUES(?,?,0,1,1,?) ON CONFLICT(t3_source_key) DO UPDATE SET active=0,"
                " conversation_id=excluded.conversation_id, generation=generation+1,"
                " revoked_generation=generation+1, updated_at=excluded.updated_at",
                (source_key, conversation_id, now),
            )
        return bool(prev and prev["active"])

    def revoke_project_grants(self, project_slug: str) -> int:
        """Lock every thread granted under a project; its conversations fall back to ``manual``."""
        revoked = 0
        with self.transaction() as c:
            for grant in self.list_thread_grants(project_slug=project_slug):
                revoked += int(self.revoke_thread(grant["t3_source_key"], grant["conversation_id"]))
                c.execute(
                    "UPDATE conversations SET publish_mode='manual', updated_at=?"
                    " WHERE conversation_id=? AND publish_mode<>'paused'",
                    (_now(), grant["conversation_id"]),
                )
        return revoked

    def run_v13_thread_lock_migration(self) -> dict[str, int] | None:
        """Once per installation: threads shared automatically before v1.3 become locked. Grants nothing to anyone.

        Old automatic queue items of T3 conversations are cancelled; what the user queued or a model asked for stays.
        """
        done_key = "v13_thread_lock_migrated"
        if self.get_sync_status(done_key):  # every later start: no write lock needed
            return None
        with self.transaction() as c:
            if self.get_sync_status(done_key):
                return None
            t3 = "conversation_id IN (SELECT conversation_id FROM source_aliases WHERE adapter='t3')"
            now = _now()
            locked = c.execute(
                f"UPDATE conversations SET publish_mode='manual', updated_at=? WHERE publish_mode='auto' AND {t3}",
                (now,),
            ).rowcount
            marks = ",".join("?" for _ in PENDING_QUEUE_STATUSES)
            autos = ",".join("?" for _ in AUTO_TRIGGERS)
            actors = ",".join("?" for _ in (*USER_ACTORS, "mcp"))
            cancelled = c.execute(
                f"UPDATE publish_queue SET status='cancelled', held_reason='thread_locked', updated_at=?"
                f" WHERE status IN ({marks}) AND (trigger IN ({autos}) OR actor NOT IN ({actors})) AND {t3}",
                (now, *PENDING_QUEUE_STATUSES, *AUTO_TRIGGERS, *USER_ACTORS, "mcp"),
            ).rowcount
            done = {"locked_conversations": locked, "cancelled_queue_items": cancelled}
            self.set_sync_status(done_key, {"at": now, **done})
            return done

    # ------------------------------------------------------------- cursors

    def get_cursor(self, source_key: str) -> AdapterCursor | None:
        row = self._one("SELECT cursor_json FROM source_cursors WHERE source_key=?", (source_key,))
        if row is None:
            return None
        data = json.loads(row["cursor_json"])
        return AdapterCursor(**data)

    def save_cursor(self, cursor: AdapterCursor) -> None:
        with self.transaction() as c:
            c.execute(
                "INSERT INTO source_cursors(source_key, cursor_json, updated_at) VALUES(?,?,?)"
                " ON CONFLICT(source_key) DO UPDATE SET cursor_json=excluded.cursor_json, updated_at=excluded.updated_at",
                (cursor.source_key, json.dumps(asdict(cursor), sort_keys=True), _now()),
            )

    # ------------------------------------------------------- stable team IDs

    def get_or_alloc_stream_id(self, conversation_id: str, local_stream_key: str, kind: str) -> str:
        with self.transaction() as c:
            row = c.execute(
                "SELECT stream_id, kind FROM stream_aliases WHERE conversation_id=? AND local_stream_key=?",
                (conversation_id, local_stream_key),
            ).fetchone()
            if row:
                return str(row["stream_id"])
            sid = new_opaque_id("s")
            c.execute(
                "INSERT INTO stream_aliases(conversation_id, local_stream_key, stream_id, kind) VALUES(?,?,?,?)",
                (conversation_id, local_stream_key, sid, kind),
            )
            return sid

    def bind_stream_alias(self, conversation_id: str, local_stream_key: str, stream_id: str, kind: str) -> None:
        """Map an extra local stream key (e.g. native session of the same stream) to an existing ``stream_id``."""
        with self.transaction() as c:
            row = c.execute(
                "SELECT stream_id FROM stream_aliases WHERE conversation_id=? AND local_stream_key=?",
                (conversation_id, local_stream_key),
            ).fetchone()
            if row and row["stream_id"] != stream_id:
                raise StateError("local stream key already mapped to a different stream_id")
            if row:
                return
            c.execute(
                "INSERT INTO stream_aliases(conversation_id, local_stream_key, stream_id, kind) VALUES(?,?,?,?)",
                (conversation_id, local_stream_key, stream_id, kind),
            )

    def lookup_stream_id(self, conversation_id: str, local_stream_key: str) -> str | None:
        row = self._one(
            "SELECT stream_id FROM stream_aliases WHERE conversation_id=? AND local_stream_key=?",
            (conversation_id, local_stream_key),
        )
        return str(row["stream_id"]) if row else None

    def get_or_alloc_turn_id(self, conversation_id: str, stream_id: str, local_turn_key: str) -> str:
        with self.transaction() as c:
            row = c.execute(
                "SELECT turn_id FROM turn_aliases WHERE conversation_id=? AND stream_id=? AND local_turn_key=?",
                (conversation_id, stream_id, local_turn_key),
            ).fetchone()
            if row:
                return str(row["turn_id"])
            tid = new_opaque_id("t")
            c.execute(
                "INSERT INTO turn_aliases(conversation_id, stream_id, local_turn_key, turn_id) VALUES(?,?,?,?)",
                (conversation_id, stream_id, local_turn_key, tid),
            )
            return tid

    def bind_turn_alias(self, conversation_id: str, stream_id: str, local_turn_key: str, turn_id: str) -> None:
        """Map another source's turn key onto an existing team ``turn_id`` (cross-surface union)."""
        with self.transaction() as c:
            row = c.execute(
                "SELECT turn_id FROM turn_aliases WHERE conversation_id=? AND stream_id=? AND local_turn_key=?",
                (conversation_id, stream_id, local_turn_key),
            ).fetchone()
            if row:
                if row["turn_id"] != turn_id:
                    raise StateError("local turn key already mapped to a different turn_id")
                return
            c.execute(
                "INSERT INTO turn_aliases(conversation_id, stream_id, local_turn_key, turn_id) VALUES(?,?,?,?)",
                (conversation_id, stream_id, local_turn_key, turn_id),
            )

    def lookup_turn_id(self, conversation_id: str, stream_id: str, local_turn_key: str) -> str | None:
        row = self._one(
            "SELECT turn_id FROM turn_aliases WHERE conversation_id=? AND stream_id=? AND local_turn_key=?",
            (conversation_id, stream_id, local_turn_key),
        )
        return str(row["turn_id"]) if row else None

    def get_or_alloc_event_id(
        self,
        conversation_id: str,
        source_key: str,
        source_event_key: str,
        *,
        stream_id: str,
        turn_id: str | None = None,
    ) -> str:
        """Stable opaque ``event_id`` for ``(conversation, source, source_event_key)``; idempotent across re-reads."""
        with self.transaction() as c:
            row = c.execute(
                "SELECT event_id, turn_id FROM event_aliases WHERE conversation_id=? AND source_key=?"
                " AND source_event_key=?",
                (conversation_id, source_key, source_event_key),
            ).fetchone()
            if row:
                if turn_id and not row["turn_id"]:
                    c.execute(
                        "UPDATE event_aliases SET turn_id=? WHERE conversation_id=? AND source_key=? AND"
                        " source_event_key=?",
                        (turn_id, conversation_id, source_key, source_event_key),
                    )
                return str(row["event_id"])
            eid = new_opaque_id("e")
            c.execute(
                "INSERT INTO event_aliases(conversation_id, source_key, source_event_key, stream_id, turn_id, event_id)"
                " VALUES(?,?,?,?,?,?)",
                (conversation_id, source_key, source_event_key, stream_id, turn_id, eid),
            )
            return eid

    def bind_event_alias(
        self,
        conversation_id: str,
        source_key: str,
        source_event_key: str,
        *,
        event_id: str,
        stream_id: str,
        turn_id: str | None = None,
    ) -> None:
        """Map an event observed through another source onto an existing team ``event_id`` (union merge)."""
        with self.transaction() as c:
            row = c.execute(
                "SELECT event_id FROM event_aliases WHERE conversation_id=? AND source_key=? AND source_event_key=?",
                (conversation_id, source_key, source_event_key),
            ).fetchone()
            if row:
                if row["event_id"] != event_id:
                    raise StateError("source event already mapped to a different event_id")
                return
            c.execute(
                "INSERT INTO event_aliases(conversation_id, source_key, source_event_key, stream_id, turn_id, event_id)"
                " VALUES(?,?,?,?,?,?)",
                (conversation_id, source_key, source_event_key, stream_id, turn_id, event_id),
            )

    def lookup_event_id(self, conversation_id: str, source_key: str, source_event_key: str) -> str | None:
        row = self._one(
            "SELECT event_id FROM event_aliases WHERE conversation_id=? AND source_key=? AND source_event_key=?",
            (conversation_id, source_key, source_event_key),
        )
        return str(row["event_id"]) if row else None

    # ---------------------------------------------------------- file versions

    def allocate_file_version(self, conversation_id: str, logical_path: str, sha256: str, bytes_size: int) -> int:
        """``file_version`` starts at 1 and increments only when ``sha256`` differs from the latest version."""
        with self.transaction() as c:
            row = c.execute(
                "SELECT file_version, sha256 FROM file_versions WHERE conversation_id=? AND logical_path=?"
                " ORDER BY file_version DESC LIMIT 1",
                (conversation_id, logical_path),
            ).fetchone()
            if row and row["sha256"] == sha256:
                return int(row["file_version"])
            version = int(row["file_version"]) + 1 if row else 1
            c.execute(
                "INSERT INTO file_versions(conversation_id, logical_path, file_version, sha256, bytes, updated_at)"
                " VALUES(?,?,?,?,?,?)",
                (conversation_id, logical_path, version, sha256, int(bytes_size), _now()),
            )
            return version

    def seed_file_version(
        self, conversation_id: str, logical_path: str, file_version: int, sha256: str, bytes_size: int
    ) -> None:
        """Seed version history (e.g. a Fork's inherited files) so the next change continues numbering."""
        with self.transaction() as c:
            c.execute(
                "INSERT OR IGNORE INTO file_versions(conversation_id, logical_path, file_version, sha256, bytes,"
                " updated_at) VALUES(?,?,?,?,?,?)",
                (conversation_id, logical_path, int(file_version), sha256, int(bytes_size), _now()),
            )

    def list_file_versions(self, conversation_id: str, logical_path: str | None = None) -> list[dict[str, Any]]:
        if logical_path is None:
            rows = self._all(
                "SELECT * FROM file_versions WHERE conversation_id=? ORDER BY logical_path, file_version",
                (conversation_id,),
            )
        else:
            rows = self._all(
                "SELECT * FROM file_versions WHERE conversation_id=? AND logical_path=? ORDER BY file_version",
                (conversation_id, logical_path),
            )
        return [dict(r) for r in rows]

    # ----------------------------------------------------------- publish queue

    def enqueue_publish(
        self,
        conversation_id: str,
        *,
        project_slug: str | None,
        trigger: str,
        actor: str,
        execute_after: str | None = None,
        request_id: str | None = None,
        status: str = "queued",
        held_reason: str | None = None,
    ) -> dict[str, Any]:
        """Queue a publish request. Coalesces with an existing ``queued`` item (resets ``execute_after``).

        Private conversations are never queued: the request is recorded as ``cancelled``.
        """
        now = _now()
        execute_after = normalize_utc(execute_after)
        with self.transaction() as c:
            if not self.is_known(conversation_id):
                raise StateError("unknown conversation: refusing to queue (fail-closed)")
            if self.is_private(conversation_id):
                rid = request_id or new_opaque_id("rq")
                c.execute(
                    "INSERT OR IGNORE INTO publish_queue(request_id, conversation_id, project_slug, trigger, actor,"
                    " status, execute_after, held_reason, pending_confirm_json, created_at, updated_at)"
                    " VALUES(?,?,?,?,?,'cancelled',NULL,'private','[]',?,?)",
                    (rid, conversation_id, project_slug, trigger, actor, now, now),
                )
                return self.get_publish_request(rid) or {}
            if request_id:
                existing = self.get_publish_request(request_id)
                if existing:
                    return existing  # idempotent retry
            if status == "queued":
                row = c.execute(
                    "SELECT request_id FROM publish_queue WHERE conversation_id=? AND status='queued'"
                    " ORDER BY created_at LIMIT 1",
                    (conversation_id,),
                ).fetchone()
                if row and actor == "mcp":
                    # A model may never take over, postpone or relabel an item somebody else queued (F3).
                    return self.get_publish_request(str(row["request_id"])) or {}
                if row:
                    c.execute(
                        "UPDATE publish_queue SET execute_after=?, trigger=?, actor=?, updated_at=? WHERE request_id=?",
                        (execute_after, trigger, actor, now, row["request_id"]),
                    )
                    return self.get_publish_request(str(row["request_id"])) or {}
            rid = request_id or new_opaque_id("rq")
            c.execute(
                "INSERT INTO publish_queue(request_id, conversation_id, project_slug, trigger, actor, status,"
                " execute_after, held_reason, pending_confirm_json, created_at, updated_at)"
                " VALUES(?,?,?,?,?,?,?,?,'[]',?,?)",
                (rid, conversation_id, project_slug, trigger, actor, status, execute_after, held_reason, now, now),
            )
            return self.get_publish_request(rid) or {}

    def get_publish_request(self, request_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM publish_queue WHERE request_id=?", (request_id,))
        if row is None:
            return None
        out = dict(row)
        out["pending_confirm"] = json.loads(out.pop("pending_confirm_json") or "[]")
        return out

    def update_publish_status(
        self,
        request_id: str,
        status: str,
        *,
        held_reason: str | None = None,
        pending_confirm: list[str] | None = None,
    ) -> None:
        """Record an outcome. Only ``published`` (a fact) may replace ``cancelled`` (a user decision, F5)."""
        with self.transaction() as c:
            c.execute(
                "UPDATE publish_queue SET status=?, held_reason=?, pending_confirm_json=?, updated_at=?"
                " WHERE request_id=? AND (status<>'cancelled' OR ?='published')",
                (status, held_reason, json.dumps(list(pending_confirm or [])), _now(), request_id, status),
            )

    def take_over_publish(self, request_id: str, *, actor: str, trigger: str) -> None:
        """The user approved or repeated this request: from now on it is theirs."""
        with self.transaction() as c:
            c.execute(
                "UPDATE publish_queue SET actor=?, trigger=?, updated_at=? WHERE request_id=?",
                (actor, trigger, _now(), request_id),
            )

    def requeue_publish(self, request_id: str, *, execute_after: str | None, reason: str | None = None) -> bool:
        """Put an unfinished item back for a later attempt; a cancelled or published item is never resurrected."""
        with self.transaction() as c:
            cur = c.execute(
                "UPDATE publish_queue SET status='queued', execute_after=?, held_reason=?, updated_at=?"
                " WHERE request_id=? AND status NOT IN ('cancelled','published')",
                (normalize_utc(execute_after), reason, _now(), request_id),
            )
            return cur.rowcount > 0

    def cancel_publish(self, request_id: str, *, reason: str = "user_undo") -> bool:
        with self.transaction() as c:
            placeholders = ",".join("?" for _ in PENDING_QUEUE_STATUSES)
            cur = c.execute(
                f"UPDATE publish_queue SET status='cancelled', held_reason=?, updated_at=? WHERE request_id=?"
                f" AND status IN ({placeholders})",
                (reason, _now(), request_id, *PENDING_QUEUE_STATUSES),
            )
            return cur.rowcount > 0

    def cancel_conversation(self, conversation_id: str, *, reason: str = "user_undo") -> int:
        """Cancel every unfinished request of a conversation, including one that is being published right now."""
        with self.transaction() as c:
            marks = ",".join("?" for _ in PENDING_QUEUE_STATUSES)
            return c.execute(
                f"UPDATE publish_queue SET status='cancelled', held_reason=?, updated_at=? WHERE conversation_id=?"
                f" AND status IN ({marks})",
                (reason, _now(), conversation_id, *PENDING_QUEUE_STATUSES),
            ).rowcount

    def list_publish_queue(
        self, *, status: str | None = None, due_before: str | None = None, conversation_id: str | None = None
    ) -> list[dict[str, Any]]:
        due_before = normalize_utc(due_before)
        sql = "SELECT request_id FROM publish_queue WHERE 1=1"
        params: list[Any] = []
        if status:
            sql += " AND status=?"
            params.append(status)
        if due_before:
            sql += " AND (execute_after IS NULL OR execute_after<=?)"
            params.append(due_before)
        if conversation_id:
            sql += " AND conversation_id=?"
            params.append(conversation_id)
        sql += " ORDER BY created_at, rowid"  # arrival order within the same second
        return [r for r in (self.get_publish_request(str(x["request_id"])) for x in self._all(sql, tuple(params))) if r]

    # ---------------------------------------------------------- read baselines

    def get_read_baseline(self, branch: str, share_id: str) -> str | None:
        row = self._one(
            "SELECT last_seen_revision_id FROM read_baselines WHERE branch=? AND share_id=?", (branch, share_id)
        )
        return row["last_seen_revision_id"] if row else None

    def set_read_baseline(self, branch: str, share_id: str, revision_id: str) -> None:
        with self.transaction() as c:
            c.execute(
                "INSERT INTO read_baselines(branch, share_id, last_seen_revision_id, updated_at) VALUES(?,?,?,?)"
                " ON CONFLICT(branch, share_id) DO UPDATE SET last_seen_revision_id=excluded.last_seen_revision_id,"
                " updated_at=excluded.updated_at",
                (branch, share_id, revision_id, _now()),
            )

    # ------------------------------------------------------------ fork records

    def record_fork(self, **fields: Any) -> None:
        cols = (
            "fork_id",
            "project_slug",
            "source_author",
            "source_device_id",
            "source_share_id",
            "source_revision_id",
            "source_git_commit",
            "kind",
            "target_dir",
            "work_dir",
            "t3_thread_id",
            "client_request_id",
            "status",
            "created_at",
        )
        data = {k: fields.get(k) for k in cols}
        data["created_at"] = data["created_at"] or _now()
        with self.transaction() as c:
            c.execute(
                f"INSERT INTO fork_records({','.join(cols)}) VALUES({','.join('?' for _ in cols)})"
                " ON CONFLICT(fork_id) DO UPDATE SET target_dir=excluded.target_dir, work_dir=excluded.work_dir,"
                " t3_thread_id=excluded.t3_thread_id, client_request_id=excluded.client_request_id,"
                " status=excluded.status",
                tuple(data[k] for k in cols),
            )

    def get_fork(self, fork_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM fork_records WHERE fork_id=?", (fork_id,))
        return dict(row) if row else None

    def list_forks(self, *, source_share_id: str | None = None) -> list[dict[str, Any]]:
        if source_share_id:
            rows = self._all(
                "SELECT * FROM fork_records WHERE source_share_id=? ORDER BY created_at", (source_share_id,)
            )
        else:
            rows = self._all("SELECT * FROM fork_records ORDER BY created_at")
        return [dict(r) for r in rows]

    def update_fork_status(self, fork_id: str, status: str, *, t3_thread_id: str | None = None) -> None:
        with self.transaction() as c:
            c.execute(
                "UPDATE fork_records SET status=?, t3_thread_id=COALESCE(?, t3_thread_id) WHERE fork_id=?",
                (status, t3_thread_id, fork_id),
            )

    # ------------------------------------------------------------------ triage

    def upsert_triage_item(
        self,
        conversation_id: str,
        source_key: str,
        *,
        adapter: str,
        surface: str = "",
        title: str = "",
        cwd: str | None = None,
        suggested_project: str | None = None,
        reason: str = "",
        status: str = "pending",
        origin: str = "live",
    ) -> bool:
        """Add/refresh a triage (pending attribution) item. Private (or private-derived) conversations never enter.

        ``origin`` is ``"live"`` (seen after the project was enabled) or ``"history"`` (imported on request by
        ``discover --include-history``). A live sighting upgrades a history item; a history import never downgrades
        a live one.
        """
        if origin not in TRIAGE_ORIGINS:
            raise StateError(f"invalid triage origin {origin!r}")
        now = _now()
        with self.transaction() as c:
            # Checked inside the write transaction: a concurrent mark_private cannot slip in between (L-02).
            if not self.is_known(conversation_id):
                raise StateError("unknown conversation: refusing triage item (fail-closed)")
            if self.is_private(conversation_id):
                return False
            c.execute(
                "INSERT INTO triage_items(conversation_id, source_key, adapter, surface, title, cwd, suggested_project,"
                " status, reason, discovered_at, updated_at, origin) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(conversation_id, source_key) DO UPDATE SET surface=excluded.surface,"
                " title=excluded.title, cwd=excluded.cwd, suggested_project=excluded.suggested_project,"
                " reason=excluded.reason, updated_at=excluded.updated_at,"
                " status=CASE WHEN triage_items.status IN ('dismissed','approved') THEN triage_items.status"
                " ELSE excluded.status END,"
                " origin=CASE WHEN triage_items.origin='live' THEN 'live' ELSE excluded.origin END",
                (
                    conversation_id,
                    source_key,
                    adapter,
                    surface,
                    title,
                    cwd,
                    suggested_project,
                    status,
                    reason,
                    now,
                    now,
                    origin,
                ),
            )
        return True

    def set_triage_status(self, conversation_id: str, status: str, *, source_key: str | None = None) -> int:
        with self.transaction() as c:
            if source_key:
                cur = c.execute(
                    "UPDATE triage_items SET status=?, updated_at=? WHERE conversation_id=? AND source_key=?",
                    (status, _now(), conversation_id, source_key),
                )
            else:
                cur = c.execute(
                    "UPDATE triage_items SET status=?, updated_at=? WHERE conversation_id=?",
                    (status, _now(), conversation_id),
                )
            return cur.rowcount

    def list_triage_items(self, *, status: str | None = "pending", origin: str | None = None) -> list[dict[str, Any]]:
        """Triage items (each with its ``origin``), optionally filtered by ``status`` and ``origin``."""
        where: list[str] = []
        params: list[Any] = []
        if status:
            where.append("status=?")
            params.append(status)
        if origin:
            where.append("origin=?")
            params.append(origin)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = self._all(f"SELECT * FROM triage_items{clause} ORDER BY discovered_at, conversation_id", tuple(params))
        return [dict(r) for r in rows if not self.is_private(str(r["conversation_id"]))]

    def dismiss_history_triage(self) -> int:
        """Dismiss every pending history-import triage item at once; returns how many were dismissed."""
        with self.transaction() as c:
            cur = c.execute(
                "UPDATE triage_items SET status='dismissed', updated_at=? WHERE status='pending' AND origin='history'",
                (_now(),),
            )
            return cur.rowcount

    # ------------------------------------------------------------- withdrawals

    def record_withdrawal(
        self, share_id: str, *, revision_id: str | None = None, branch: str = "", reason: str = ""
    ) -> None:
        with self.transaction() as c:
            c.execute(
                "INSERT OR IGNORE INTO withdrawals_local(share_id, revision_id, branch, withdrawn_at, reason)"
                " VALUES(?,?,?,?,?)",
                (share_id, revision_id or "", branch, _now(), reason),
            )

    def is_withdrawn(self, share_id: str, revision_id: str | None = None, *, branch: str | None = None) -> bool:
        """``branch`` restricts the answer to markers of that member branch.

        ``share_id`` is chosen by its author, so another member can publish (and withdraw) the same id: every decision
        about a concrete share must pass the branch the share lives on (F9). ``None`` asks "withdrawn by anyone".
        """
        sql = "SELECT 1 FROM withdrawals_local WHERE share_id=? AND (revision_id='' OR revision_id=?)"
        params: tuple[Any, ...] = (share_id, revision_id or "")
        if branch is not None:
            sql += " AND branch IN (?, '')"
            params += (branch,)
        return self._one(sql + " LIMIT 1", params) is not None

    def list_withdrawals(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._all("SELECT * FROM withdrawals_local ORDER BY withdrawn_at, share_id")]

    # ------------------------------------------------------------ trusted tips

    def get_trusted_tip(self, branch: str) -> str | None:
        row = self._one("SELECT commit_oid FROM trusted_tips WHERE branch=?", (branch,))
        return str(row["commit_oid"]) if row else None

    def set_trusted_tip(self, branch: str, commit_oid: str) -> None:
        with self.transaction() as c:
            c.execute(
                "INSERT INTO trusted_tips(branch, commit_oid, verified_at) VALUES(?,?,?)"
                " ON CONFLICT(branch) DO UPDATE SET commit_oid=excluded.commit_oid, verified_at=excluded.verified_at",
                (branch, commit_oid, _now()),
            )

    # ------------------------------------------------------- revision catalog

    def upsert_catalog(self, *, branch: str, revision: dict[str, Any], is_own: bool = False) -> None:
        """Record a VERIFIED revision (receiver side) or one of our own published revisions."""
        ff = revision.get("forked_from")
        with self.transaction() as c:
            c.execute(
                "INSERT INTO revision_catalog(branch, share_id, revision_id, commit_oid, manifest_path, project, author,"
                " device_id, created_at, parent_revision_id, kind, title, summary, forked_from_json, withdrawn, is_own,"
                " verified_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                " ON CONFLICT(branch, share_id, revision_id) DO UPDATE SET commit_oid=excluded.commit_oid,"
                " manifest_path=excluded.manifest_path, parent_revision_id=excluded.parent_revision_id,"
                " forked_from_json=excluded.forked_from_json, verified_at=excluded.verified_at",
                (
                    branch,
                    revision["share_id"],
                    revision["revision_id"],
                    revision["commit_oid"],
                    revision["manifest_path"],
                    revision.get("project") or "",
                    revision.get("author") or "",
                    revision.get("device_id") or "",
                    revision.get("created_at") or "",
                    revision.get("parent_revision_id"),
                    revision.get("kind"),
                    revision.get("title"),
                    revision.get("summary"),
                    json.dumps(ff, sort_keys=True) if isinstance(ff, dict) else None,
                    1 if revision.get("withdrawn") else 0,
                    1 if is_own else 0,
                    _now(),
                ),
            )

    def mark_catalog_withdrawn(
        self, share_id: str, revision_id: str | None = None, *, branch: str | None = None
    ) -> int:
        with self.transaction() as c:
            sql = "UPDATE revision_catalog SET withdrawn=1 WHERE share_id=?"
            params: list[Any] = [share_id]
            if revision_id and revision_id not in ("*", "_all"):
                sql += " AND revision_id=?"
                params.append(revision_id)
            if branch:
                sql += " AND branch=?"
                params.append(branch)
            return c.execute(sql, tuple(params)).rowcount

    def _catalog_row(self, r: sqlite3.Row) -> dict[str, Any]:
        out = dict(r)
        ff = out.pop("forked_from_json", None)
        out["forked_from"] = json.loads(ff) if ff else None
        out["withdrawn"] = bool(out["withdrawn"])
        out["is_own"] = bool(out["is_own"])
        return out

    def list_catalog(
        self,
        *,
        share_id: str | None = None,
        branch: str | None = None,
        project: str | None = None,
        author: str | None = None,
        include_withdrawn: bool = False,
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM revision_catalog WHERE 1=1"
        params: list[Any] = []
        for col, val in (("share_id", share_id), ("branch", branch), ("project", project), ("author", author)):
            if val:
                sql += f" AND {col}=?"
                params.append(val)
        if not include_withdrawn:
            sql += " AND withdrawn=0"
        sql += " ORDER BY created_at, revision_id"
        return [self._catalog_row(r) for r in self._all(sql, tuple(params))]

    def share_branch(self, share_id: str) -> str | None:
        """Branch a bare ``share_id`` refers to: this device's own, else the first one it was ever seen on.

        Arrival order (``rowid``) is local knowledge; ``created_at`` is not used because its author controls it.
        """
        row = self._one(
            "SELECT branch FROM revision_catalog WHERE share_id=? ORDER BY is_own DESC, rowid LIMIT 1", (share_id,)
        )
        return str(row["branch"]) if row else None

    def get_catalog(
        self, share_id: str, revision_id: str | None = None, *, branch: str | None = None
    ) -> dict[str, Any] | None:
        """Latest (or the given) revision of a share; withdrawn entries are returned flagged, not hidden."""
        owner = branch or self.share_branch(share_id)
        if owner is None:
            return None
        if revision_id:
            row = self._one(
                "SELECT * FROM revision_catalog WHERE branch=? AND share_id=? AND revision_id=?",
                (owner, share_id, revision_id),
            )
            if row is None and branch is None:
                row = self._one(
                    "SELECT * FROM revision_catalog WHERE share_id=? AND revision_id=? ORDER BY rowid LIMIT 1",
                    (share_id, revision_id),
                )
        else:
            row = self._one(
                "SELECT * FROM revision_catalog WHERE branch=? AND share_id=?"
                " ORDER BY created_at DESC, revision_id DESC LIMIT 1",
                (owner, share_id),
            )
        return self._catalog_row(row) if row else None

    def delete_catalog(self, branch: str, share_id: str, revision_id: str) -> None:
        """Forget a revision that never reached the team (rolled back before it was pushed)."""
        with self.transaction() as c:
            c.execute(
                "DELETE FROM revision_catalog WHERE branch=? AND share_id=? AND revision_id=?",
                (branch, share_id, revision_id),
            )

    # ------------------------------------------------------------- sync status

    def get_sync_status(self, key: str) -> Any:
        row = self._one("SELECT value_json FROM sync_status WHERE key=?", (key,))
        return json.loads(row["value_json"]) if row else None

    def set_sync_status(self, key: str, value: Any) -> None:
        with self.transaction() as c:
            c.execute(
                "INSERT INTO sync_status(key, value_json, updated_at) VALUES(?,?,?)"
                " ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json, updated_at=excluded.updated_at",
                (key, json.dumps(value, sort_keys=True, ensure_ascii=False), _now()),
            )


def open_state(path: Path | str) -> StateDB:
    return StateDB(path)


__all__ = [
    "PENDING_QUEUE_STATUSES",
    "STATE_SCHEMA_VERSION",
    "TRIAGE_ORIGINS",
    "StateDB",
    "StateError",
    "new_opaque_id",
    "normalize_utc",
    "open_state",
]
