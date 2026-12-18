"""``T3ProjectionAdapter``: zero-copy, read-only ingestion of T3 Code ``statev2.sqlite`` projections.

Hard rules:

- Read-only WAL access via ``file:<db>?mode=ro`` (URI, NO ``immutable=1``), short read transactions,
  never copies the database and NEVER reads ``orchestration_v2_message_search``.
- ``probe()`` validates the projection tables/columns; incompatible schema -> ``health="unsupported"``.
- Tree walk from an approved main thread with ``visited`` de-dup (cycle-safe):
  * ``$.lineage.sideChat == true`` is checked BEFORE regular fork; side chats recurse via
    ``lineage.parentThreadId`` and are read with their own ``thread_id``.
  * ``subagents`` task edges are stored separately from child stream bodies (one ``RawStream`` per
    ``child_thread_id`` no matter how many delegations); no child / no visible messages -> ``RawTask`` only.
  * Threads with ``lineage.relationshipToParent == "subagent"`` lacking a task row -> ``RawTask(origin="lineage_only")``.
  * Every child node is checked independently for deletion, privacy and project scope; cross-project nodes
    are truncated; private subtrees are stripped completely (title, counts, refs, returned summaries).
  * Regular forks and workflow steps are never merged in.
- Privacy contagion signals (``forkedFrom`` / ``historyOrigin`` / ``context_transfers`` / cross-thread context
  records / cross-thread senders) are surfaced as ``RawEvent.cited_thread_ids``, ``provider_bindings`` entries
  of kind ``"cited_thread"`` and ``SourceBatch.has_unverified_origin``.
- Ordering: ``turn_items.payload.messageId -> messages.message_id`` by ``turn_items.ordinal``; unmatched
  messages are stably inserted by ``(created_at, message_id)``; ``streaming=1`` is skipped; turns by ``run_id``,
  a user message without run forms its own turn.
- 6-class classification: ``user_message`` / ``assistant_progress`` / ``assistant_final`` (``inferred`` flag when
  no phase) / ``tool_summary`` (whitelisted action + status + file refs only) / ``attachment`` /
  ``system_notification`` (``unclassified`` fallback; never silently dropped).
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

from team_git.config import default_t3_data_dir
from team_git.files.tracker import AttachmentTracker, file_change_refs_from_paths
from team_git.models import (
    AdapterCursor,
    DiscoveryScope,
    ProbeResult,
    ProjectBinding,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    RawTask,
    ResolvedFile,
    SourceBatch,
    SourceRef,
)
from team_git.text.t3strip import is_agent_authored, strip_wrappers

ADAPTER_VERSION = "1.1.0"
SCHEMA_TAG = "t3-statev2-projection-v2"

T_THREADS = "orchestration_v2_projection_threads"
T_MESSAGES = "orchestration_v2_projection_messages"
T_TURN_ITEMS = "orchestration_v2_projection_turn_items"
T_SUBAGENTS = "orchestration_v2_projection_subagents"
T_PROVIDER_THREADS = "orchestration_v2_projection_provider_threads"
T_RUNS = "orchestration_v2_projection_runs"
T_PROJECTS = "projection_projects"
T_CONTEXT_TRANSFERS = "orchestration_v2_projection_context_transfers"
FORBIDDEN_TABLE = "orchestration_v2_message_search"  # never read (excludes side chats / subagents)

REQUIRED_SCHEMA: dict[str, frozenset[str]] = {
    T_THREADS: frozenset(
        {"thread_id", "project_id", "title", "created_at", "updated_at", "archived_at", "deleted_at", "payload_json"}
    ),
    T_MESSAGES: frozenset(
        {"message_id", "thread_id", "run_id", "role", "streaming", "created_at", "updated_at", "payload_json"}
    ),
    T_TURN_ITEMS: frozenset(
        {
            "turn_item_id",
            "thread_id",
            "run_id",
            "provider_turn_id",
            "ordinal",
            "type",
            "status",
            "updated_at",
            "payload_json",
        }
    ),
    T_SUBAGENTS: frozenset(
        {
            "subagent_id",
            "thread_id",
            "run_id",
            "parent_node_id",
            "child_thread_id",
            "origin",
            "status",
            "started_at",
            "updated_at",
            "payload_json",
        }
    ),
    T_PROVIDER_THREADS: frozenset(
        {
            "provider_thread_id",
            "thread_id",
            "provider",
            "status",
            "first_run_ordinal",
            "last_run_ordinal",
            "updated_at",
            "payload_json",
        }
    ),
    T_RUNS: frozenset({"run_id", "thread_id", "ordinal", "status", "requested_at", "completed_at", "payload_json"}),
    T_PROJECTS: frozenset({"project_id", "title", "workspace_root", "deleted_at"}),
}
OPTIONAL_SCHEMA: dict[str, frozenset[str]] = {
    T_CONTEXT_TRANSFERS: frozenset({"source_thread_id", "target_thread_id", "type", "status"}),
}

# Turn-item classification tables.
TOOL_SUMMARY_TYPES = frozenset(
    {
        "command_execution",
        "dynamic_tool",
        "file_change",
        "file_search",
        "web_search",
        "todo_list",
        "subagent",
        "checkpoint",
    }
)
NOTIFICATION_TYPES = frozenset(
    {"notification", "system_notice", "error", "handoff", "compaction", "run_interrupt_request", "run_interrupt_result"}
)
OMITTED_TYPES = frozenset({"secret_request", "user_input_request"})  # never transmit content
SILENT_TYPES = frozenset({"reasoning"})  # internal reasoning: never transmitted, not a visible chat item
HIDDEN_RUN_STATUSES = frozenset({"rolled_back", "queued"})
KNOWN_HISTORY_ORIGINS = frozenset({"v1_import"})
_ATTACHED_ONLY_PLACEHOLDER = (
    "[User attached one or more files without additional text. Respond using the conversation context and the "
    "attached files.]"
)
_SAFE_TOOL_NAME = re.compile(r"[^A-Za-z0-9_.:\-]")


def _native_adapter_for(driver: str) -> str | None:
    """Native adapter that owns a provider session, from its (lower-case) driver name."""
    if "claude" in driver:
        return "claude_code"
    if "codex" in driver:
        return "codex"
    if "antigravity" in driver:
        return "antigravity"
    return None


def _loads(raw: Any) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        val = json.loads(raw)
    except (TypeError, ValueError):
        return {"__invalid_json__": True}
    return val if isinstance(val, dict) else {}


def _truthy(v: Any) -> bool:
    return v is True or v == 1 or (isinstance(v, str) and v.lower() == "true")


@dataclass
class _ThreadRow:
    thread_id: str
    project_id: str
    title: str
    created_at: str
    updated_at: str
    archived_at: str | None
    deleted_at: str | None
    payload: dict[str, Any]

    @property
    def lineage(self) -> dict[str, Any]:
        lin = self.payload.get("lineage")
        return lin if isinstance(lin, dict) else {}

    @property
    def is_side_chat(self) -> bool:
        return _truthy(self.lineage.get("sideChat"))

    @property
    def relationship(self) -> str:
        return str(self.lineage.get("relationshipToParent") or "")

    @property
    def parent_thread_id(self) -> str | None:
        p = self.lineage.get("parentThreadId")
        return str(p) if p else None

    @property
    def is_workflow_step(self) -> bool:
        return _truthy(self.lineage.get("workflowStep"))

    @property
    def worktree_path(self) -> str | None:
        w = self.payload.get("worktreePath")
        return str(w) if w else None


@dataclass
class _Ctx:
    """Mutable per-read accumulator."""

    root: _ThreadRow
    projects: dict[str, dict[str, Any]]
    visited: set[str] = field(default_factory=set)
    tree_ids: set[str] = field(default_factory=set)
    streams: list[RawStream] = field(default_factory=list)
    tasks: list[RawTask] = field(default_factory=list)
    events: list[RawEvent] = field(default_factory=list)
    attachments: dict[str, RawAttachmentRef] = field(default_factory=dict)
    cited: dict[str, dict[str, Any]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    unverified: bool = False
    partial: bool = False
    watermark: tuple[str, str] = ("", "")
    counters: dict[str, int] = field(default_factory=dict)

    def bump(self, key: str, n: int = 1) -> None:
        self.counters[key] = self.counters.get(key, 0) + n

    def mark(self, ts: str | None, ident: str) -> None:
        if ts and (ts, ident) > self.watermark:
            self.watermark = (ts, ident)


class T3ProjectionAdapter:
    """Read-only :class:`~team_git.models.SourceAdapter` over T3's projection tables."""

    kind = "t3"
    version = ADAPTER_VERSION

    def __init__(
        self,
        t3_data_dir: Path | str | None = None,
        *,
        db_path: Path | str | None = None,
        environment_id: str | None = None,
        project_groups: Iterable[Iterable[str]] | None = None,
        projects: Iterable[ProjectBinding] | None = None,
        is_thread_private: Callable[[str], bool] | None = None,
        private_thread_ids: Iterable[str] | None = None,
        timeout: float = 5.0,
        native_roots: dict[str, Path | str | None] | None = None,
    ) -> None:
        self.t3_data_dir = Path(t3_data_dir) if t3_data_dir else default_t3_data_dir()
        self.db_path = Path(db_path) if db_path else self.t3_data_dir / "statev2.sqlite"
        self.timeout = float(timeout)
        self._environment_id = environment_id
        groups: list[frozenset[str]] = [frozenset(str(x) for x in g) for g in (project_groups or [])]
        for p in projects or []:
            if p.t3_project_ids:
                groups.append(frozenset(p.t3_project_ids))
        self.project_groups = [g for g in groups if g]
        self._private_ids = frozenset(str(x) for x in (private_thread_ids or []))
        # kind -> configured native root ("claude_code" / "codex" / "antigravity"); only used to compute an opaque
        # store_id (path hash) so reconcile can keep different configuration roots apart. Native roots are never read
        # here. An Antigravity session is only a strong binding when its ACP root is configured explicitly.
        self.native_roots = {k: Path(v) for k, v in (native_roots or {}).items() if v}
        self._is_private_cb = is_thread_private

    # ------------------------------------------------------------------ infra

    @property
    def environment_id(self) -> str:
        if self._environment_id is None:
            try:
                self._environment_id = (self.t3_data_dir / "environment-id").read_text("utf-8").strip() or "local"
            except OSError:
                self._environment_id = "local"
        return self._environment_id

    @property
    def store_id(self) -> str:
        """Opaque, stable id of this T3 store (hash of the db path; never published)."""
        return "t3s_" + hashlib.sha256(self.db_path.as_posix().encode("utf-8")).hexdigest()[:16]

    def source_key_for(self, thread_id: str) -> str:
        return SourceRef(
            adapter=self.kind, environment=self.environment_id, store_id=self.store_id, native_id=thread_id
        ).source_key

    def _uri(self) -> str:
        return f"file:{quote(self.db_path.as_posix(), safe='/:')}?mode=ro"

    @contextmanager
    def _read_txn(self) -> Iterator[sqlite3.Connection]:
        """One short, consistent read snapshot (``BEGIN`` deferred -> first SELECT pins the WAL snapshot)."""
        conn = sqlite3.connect(self._uri(), uri=True, timeout=self.timeout, isolation_level=None)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=1")
            conn.execute("BEGIN")
            try:
                yield conn
            finally:
                try:
                    conn.execute("COMMIT")
                except sqlite3.Error:
                    pass
        finally:
            conn.close()

    def _is_private(self, thread_id: str) -> bool:
        if thread_id in self._private_ids:
            return True
        if self._is_private_cb is not None:
            try:
                return bool(self._is_private_cb(thread_id))
            except Exception:
                return True  # fail closed
        return False

    def _same_scope(self, root_project: str, other_project: str) -> bool:
        if root_project == other_project:
            return True
        return any(root_project in g and other_project in g for g in self.project_groups)

    # ------------------------------------------------------------------ probe

    def probe(self) -> ProbeResult:
        roots = [self.t3_data_dir.as_posix()]
        if not self.db_path.is_file():
            return ProbeResult(
                adapter=self.kind, version=self.version, health="unsupported", roots=roots, error="statev2_missing"
            )
        missing: list[str] = []
        warnings: list[str] = []
        try:
            with self._read_txn() as conn:
                conn.execute("SELECT json_extract('{\"a\":1}', '$.a')").fetchone()
                for table, cols in REQUIRED_SCHEMA.items():
                    have = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})")}
                    if not have:
                        missing.append(table)
                        continue
                    lack = sorted(cols - have)
                    if lack:
                        missing.append(f"{table}({','.join(lack)})")
                for table, cols in OPTIONAL_SCHEMA.items():
                    have = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})")}
                    if not have or not cols <= have:
                        warnings.append(f"optional_table_unavailable:{table}")
        except sqlite3.Error as exc:
            return ProbeResult(
                adapter=self.kind,
                version=self.version,
                health="unsupported",
                roots=roots,
                error=f"sqlite:{type(exc).__name__}",
            )
        if missing:
            return ProbeResult(
                adapter=self.kind,
                version=self.version,
                health="unsupported",
                roots=roots,
                schema_version=SCHEMA_TAG,
                warnings=warnings,
                error="incompatible_schema:" + ";".join(missing),
            )
        return ProbeResult(
            adapter=self.kind,
            version=self.version,
            health="degraded" if warnings else "healthy",
            roots=roots,
            schema_version=SCHEMA_TAG,
            warnings=warnings,
        )

    def _require_supported(self) -> None:
        pr = self.probe()
        if pr.health == "unsupported":
            raise RuntimeError(f"T3 projection unsupported: {pr.error}")

    # --------------------------------------------------------------- queries

    @staticmethod
    def _thread_from_row(r: sqlite3.Row) -> _ThreadRow:
        return _ThreadRow(
            thread_id=str(r["thread_id"]),
            project_id=str(r["project_id"] or ""),
            title=str(r["title"] or ""),
            created_at=str(r["created_at"] or ""),
            updated_at=str(r["updated_at"] or ""),
            archived_at=r["archived_at"],
            deleted_at=r["deleted_at"],
            payload=_loads(r["payload_json"]),
        )

    _THREAD_COLS = "thread_id, project_id, title, created_at, updated_at, archived_at, deleted_at, payload_json"

    def _get_thread(self, conn: sqlite3.Connection, thread_id: str) -> _ThreadRow | None:
        r = conn.execute(f"SELECT {self._THREAD_COLS} FROM {T_THREADS} WHERE thread_id=?", (thread_id,)).fetchone()
        return self._thread_from_row(r) if r else None

    def _child_threads(self, conn: sqlite3.Connection, parent_id: str) -> list[_ThreadRow]:
        rows = conn.execute(
            f"SELECT {self._THREAD_COLS} FROM {T_THREADS} WHERE json_valid(payload_json)"
            " AND json_extract(payload_json, '$.lineage.parentThreadId') = ? ORDER BY created_at, thread_id",
            (parent_id,),
        ).fetchall()
        return [self._thread_from_row(r) for r in rows]

    def _corrupt_children(self, conn: sqlite3.Connection, parent_id: str) -> int:
        """Threads whose payload is unparseable but mention ``parent_id``: lineage unknown => a gap, never ignored."""
        row = conn.execute(
            f"SELECT count(*) FROM {T_THREADS} WHERE NOT json_valid(payload_json) AND instr(payload_json, ?) > 0"
            " AND thread_id <> ?",
            (parent_id, parent_id),
        ).fetchone()
        return int(row[0] or 0)

    def _projects(self, conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
        return {
            str(r["project_id"]): {
                "workspace_root": r["workspace_root"],
                "deleted_at": r["deleted_at"],
                "title": r["title"],
            }
            for r in conn.execute(f"SELECT project_id, title, workspace_root, deleted_at FROM {T_PROJECTS}")
        }

    def list_projects(self) -> list[dict[str, Any]]:
        """Read-only list of active local T3 projects (metadata only; never reads messages)."""
        if not self.db_path.is_file():
            return []
        try:
            with self._read_txn() as conn:
                if not self._has_table(conn, T_PROJECTS):
                    return []
                rows = conn.execute(
                    f"SELECT project_id, title, workspace_root FROM {T_PROJECTS} "
                    "WHERE deleted_at IS NULL ORDER BY title COLLATE NOCASE, project_id"
                ).fetchall()
        except sqlite3.Error:
            return []
        return [
            {
                "project_id": str(r["project_id"]),
                "title": str(r["title"] or ""),
                "workspace_root": str(r["workspace_root"] or ""),
            }
            for r in rows
            if r["project_id"]
        ]

    def _has_table(self, conn: sqlite3.Connection, table: str) -> bool:
        return (
            conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone() is not None
        )

    # --------------------------------------------------------------- discover

    @staticmethod
    def _is_root_candidate(t: _ThreadRow) -> bool:
        if t.deleted_at:
            return False
        if t.is_side_chat or t.relationship == "subagent" or t.is_workflow_step:
            return False
        if isinstance(t.payload.get("delegatedFrom"), dict):
            return False
        return True

    def discover(self, scope: DiscoveryScope) -> Iterable[SourceRef]:
        """Metadata-only discovery of main threads (no message bodies are read)."""
        self._require_supported()
        wanted = set(scope.t3_project_ids)
        if not wanted and not scope.include_unattributed:
            return []
        out: list[SourceRef] = []
        with self._read_txn() as conn:
            projects = self._projects(conn)
            sql = f"SELECT {self._THREAD_COLS} FROM {T_THREADS} WHERE deleted_at IS NULL"
            params: list[Any] = []
            if wanted:
                sql += f" AND project_id IN ({','.join('?' for _ in wanted)})"
                params.extend(sorted(wanted))
            if scope.since_iso:
                sql += " AND updated_at >= ?"
                params.append(scope.since_iso)
            sql += " ORDER BY updated_at, thread_id"
            for r in conn.execute(sql, params):
                t = self._thread_from_row(r)
                if not self._is_root_candidate(t) or self._is_private(t.thread_id):
                    continue
                proj = projects.get(t.project_id) or {}
                if proj.get("deleted_at"):
                    continue
                out.append(
                    SourceRef(
                        adapter=self.kind,
                        environment=self.environment_id,
                        store_id=self.store_id,
                        native_id=t.thread_id,
                        title=t.title,
                        cwd=t.worktree_path or proj.get("workspace_root"),
                        project_id=t.project_id,
                        surface="t3",
                        updated_at=t.updated_at,
                        metadata={
                            "archived": bool(t.archived_at),
                            "relationship": t.relationship or None,
                            "created_at": t.created_at,
                        },
                    )
                )
        return out

    def ref_for_thread(self, thread_id: str) -> SourceRef | None:
        """Build a :class:`SourceRef` for a known T3 thread id (``--thread`` sugar)."""
        with self._read_txn() as conn:
            t = self._get_thread(conn, thread_id)
            if t is None:
                return None
            proj = self._projects(conn).get(t.project_id) or {}
        if t.deleted_at or self._is_private(t.thread_id):
            # Restricted root: identity only — no title, cwd or project leaks out.
            return SourceRef(
                adapter=self.kind,
                environment=self.environment_id,
                store_id=self.store_id,
                native_id=t.thread_id,
                surface="t3",
                metadata={"restricted": "deleted" if t.deleted_at else "private"},
            )
        return SourceRef(
            adapter=self.kind,
            environment=self.environment_id,
            store_id=self.store_id,
            native_id=t.thread_id,
            title=t.title,
            cwd=t.worktree_path or proj.get("workspace_root"),
            project_id=t.project_id,
            surface="t3",
            updated_at=t.updated_at,
            metadata={"archived": bool(t.archived_at), "deleted": bool(t.deleted_at), "created_at": t.created_at},
        )

    def describe_thread(self, conn: sqlite3.Connection, thread_id: str) -> dict[str, Any] | None:
        """Metadata of one thread over a caller-supplied connection; no message is read. Local-only."""
        t = self._get_thread(conn, thread_id)
        if t is None:
            return None
        proj = self._projects(conn).get(t.project_id) or {}
        forked = t.payload.get("forkedFrom")
        return {
            "thread_id": t.thread_id,
            "project_id": t.project_id or None,
            "project_title": str(proj.get("title") or ""),
            "workspace_root": str(proj.get("workspace_root") or ""),
            "title": t.title,
            "cwd": t.worktree_path or proj.get("workspace_root"),
            "created_at": t.created_at or None,
            "deleted": bool(t.deleted_at),
            "parent_thread_id": t.parent_thread_id,
            "is_child": t.is_side_chat or t.relationship == "subagent",
            "inherits_history": bool(
                (isinstance(forked, dict) and forked.get("threadId"))
                or (t.relationship == "fork" and t.parent_thread_id)
            ),
            "native": [
                (r["native_adapter"], str(r["native_id"]))
                for r in self._provider_refs(conn, t.thread_id)
                if r["native_adapter"] and r["native_id"]
            ],
        }

    def thread_lineage(self, thread_id: str) -> dict[str, Any] | None:
        with self._read_txn() as conn:
            return self.describe_thread(conn, thread_id)

    def native_bindings(self, thread_id: str) -> list[dict[str, Any]]:
        """Provider-level native identities of a thread (``driver``, ``native_id``) — local-only, never published."""
        with self._read_txn() as conn:
            return [
                {
                    "driver": r.get("driver") or r.get("provider"),
                    "native_id": r.get("native_id"),
                    "strength": r.get("strength"),
                }
                for r in self._provider_refs(conn, thread_id)
                if r.get("native_id")
            ]

    # ------------------------------------------------------------- read_delta

    def read_delta(self, ref: SourceRef, cursor: AdapterCursor | None) -> SourceBatch:
        """Return a consistent snapshot of the approved thread tree.

        T3 projections are mutable (streaming, late finals), so each read re-reads the whole tree in one short
        transaction (overlap re-read, idempotent through ``event_alias``). ``next_cursor`` carries the
        ``(updated_at, id)`` watermark and ``extra["changed"]`` tells callers whether anything moved.
        """
        self._require_supported()
        with self._read_txn() as conn:
            root = self._get_thread(conn, ref.native_id)
            restricted = None
            if root is None:
                restricted = "root_thread_missing"
            elif root.deleted_at:
                restricted = "root_thread_deleted"
            elif self._is_private(root.thread_id):
                restricted = "root_thread_private"
            if restricted:
                # Restricted empty batch: no body, title, cwd or structure; blocks auto publish.
                return SourceBatch(
                    ref=ref,
                    completeness="unknown",
                    adapter_version=self.version,
                    surface="t3",
                    source_unavailable=restricted != "root_thread_private",
                    has_unverified_origin=True,
                    parse_warnings=[restricted, "privacy_blocked"]
                    if restricted == "root_thread_private"
                    else [restricted],
                    next_cursor=cursor,
                )
            ctx = _Ctx(root=root, projects=self._projects(conn))
            if root.payload.get("__invalid_json__"):
                ctx.partial = True
                ctx.unverified = True
                ctx.warnings.append("corrupt_thread_payload")
            self._check_root_origin(conn, ctx)
            self._walk(conn, ctx)
            self._check_context_transfers(conn, ctx)
            provider_refs = self._provider_refs(conn, root.thread_id)

        wm_ts, wm_id = ctx.watermark
        prev = (cursor.updated_at, cursor.last_id) if cursor else ("", "")
        next_cursor = AdapterCursor(
            source_key=ref.source_key,
            updated_at=wm_ts,
            last_id=wm_id,
            extra={"changed": (wm_ts, wm_id) != prev, "tree_threads": len(ctx.tree_ids)},
        )
        warnings = list(ctx.warnings) + [f"{k}:{v}" for k, v in sorted(ctx.counters.items())]
        cwds = list(dict.fromkeys(s.cwd for s in ctx.streams if s.cwd))
        bindings = [dict(p, kind="provider_thread") for p in provider_refs]
        bindings += [ctx.cited[k] for k in sorted(ctx.cited)]
        forked_from = None
        ff = root.payload.get("forkedFrom")
        if isinstance(ff, dict) and ff.get("threadId") and not root.is_side_chat:
            forked_from = {
                "harness": "t3",
                "thread_id": str(ff.get("threadId")),
                "run_id": ff.get("runId"),
                "type": ff.get("type"),
                "restricted": bool(ctx.cited.get(str(ff.get("threadId")), {}).get("restricted")),
            }
        return SourceBatch(
            ref=ref,
            streams=ctx.streams,
            tasks=ctx.tasks,
            events=ctx.events,
            attachments=[ctx.attachments[k] for k in sorted(ctx.attachments)],
            next_cursor=next_cursor,
            completeness="partial" if ctx.partial else "complete",
            adapter_version=self.version,
            surface="t3",
            cwds_observed=cwds,
            provider_bindings=bindings,
            forked_from_native=forked_from,
            source_unavailable=False,
            has_unverified_origin=ctx.unverified,
            parse_warnings=warnings,
        )

    # ------------------------------------------------------------- contagion

    def _thread_restriction(self, conn: sqlite3.Connection, ctx: _Ctx, thread_id: str) -> str | None:
        if thread_id in ctx.tree_ids:
            return None
        if self._is_private(thread_id):
            return "private"
        t = self._get_thread(conn, thread_id)
        if t is None:
            return "missing"
        if t.deleted_at:
            return "deleted"
        if not self._same_scope(ctx.root.project_id, t.project_id):
            return "cross_project"
        return None

    def _cite(self, conn: sqlite3.Connection, ctx: _Ctx, thread_id: str, via: str) -> bool:
        """Record a cross-thread reference; returns True if it is restricted (=> unverified origin)."""
        if not thread_id or thread_id in ctx.tree_ids:
            return False
        restriction = self._thread_restriction(conn, ctx, thread_id)
        if restriction == "deleted" and via == "context_record":
            # A context record carries only a pointer and a title, no body of the cited thread. Deleting a thread is
            # cleanup, not a privacy mark (team-git's own private mark survives deletion and is checked above), so a
            # deleted thread of the same project cited this way does not block. Forks, inherited history, delegation
            # and transfers, which carry the cited thread's body, still do.
            t = self._get_thread(conn, thread_id)
            if t is not None and self._same_scope(ctx.root.project_id, t.project_id):
                restriction = None
                ctx.bump("cited_deleted_same_project")
        entry = ctx.cited.get(thread_id)
        if entry is None:
            entry = {"kind": "cited_thread", "thread_id": thread_id, "via": [], "restricted": False}
            ctx.cited[thread_id] = entry
        if via not in entry["via"]:
            entry["via"].append(via)
        if restriction:
            entry["restricted"] = True
            entry["restriction"] = restriction
            ctx.unverified = True
            return True
        return False

    def _check_root_origin(self, conn: sqlite3.Connection, ctx: _Ctx) -> None:
        ctx.tree_ids.add(ctx.root.thread_id)
        self._check_origin(conn, ctx, ctx.root)

    def _check_origin(self, conn: sqlite3.Connection, ctx: _Ctx, root: _ThreadRow) -> None:
        """Contagion sources of ANY node in the tree: forkedFrom / historyOrigin / delegatedFrom."""
        if root.payload.get("__invalid_json__"):
            ctx.partial = True
            ctx.unverified = True
            if "corrupt_thread_payload" not in ctx.warnings:
                ctx.warnings.append("corrupt_thread_payload")
            return
        ff = root.payload.get("forkedFrom")
        if isinstance(ff, dict) and ff.get("threadId"):
            self._cite(conn, ctx, str(ff["threadId"]), "forked_from")
        ho = root.payload.get("historyOrigin")
        if isinstance(ho, dict):
            tid = ho.get("threadId") or ho.get("sourceThreadId")
            if tid:
                self._cite(conn, ctx, str(tid), "history_origin")
            else:
                ctx.unverified = True
                if "history_origin_unverifiable" not in ctx.warnings:
                    ctx.warnings.append("history_origin_unverifiable")
        elif isinstance(ho, str) and ho:
            if ho not in KNOWN_HISTORY_ORIGINS:
                ctx.unverified = True
                if "history_origin_unknown" not in ctx.warnings:
                    ctx.warnings.append("history_origin_unknown")
            elif f"history_origin:{ho}" not in ctx.warnings:
                ctx.warnings.append(f"history_origin:{ho}")
        if isinstance(root.payload.get("delegatedFrom"), dict):
            src = root.payload["delegatedFrom"].get("threadId")
            if src:
                self._cite(conn, ctx, str(src), "delegated_from")
            else:
                ctx.unverified = True

    def _check_context_transfers(self, conn: sqlite3.Connection, ctx: _Ctx) -> None:
        if not self._has_table(conn, T_CONTEXT_TRANSFERS):
            return
        have = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({T_CONTEXT_TRANSFERS})")}
        if not OPTIONAL_SCHEMA[T_CONTEXT_TRANSFERS] <= have:
            ctx.partial = True
            ctx.warnings.append("context_transfers_incompatible")
            return
        ids = sorted(ctx.tree_ids)
        for i in range(0, len(ids), 500):
            chunk = ids[i : i + 500]
            rows = conn.execute(
                f"SELECT source_thread_id, target_thread_id, type, status FROM {T_CONTEXT_TRANSFERS}"
                f" WHERE target_thread_id IN ({','.join('?' for _ in chunk)})",
                chunk,
            ).fetchall()
            for r in rows:
                src = str(r["source_thread_id"] or "")
                if src and src not in ctx.tree_ids:
                    self._cite(conn, ctx, src, f"context_transfer:{r['type']}")

    def _provider_refs(self, conn: sqlite3.Connection, thread_id: str) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT provider_thread_id, provider, status, first_run_ordinal, last_run_ordinal, payload_json"
            f" FROM {T_PROVIDER_THREADS} WHERE thread_id=? ORDER BY first_run_ordinal, provider_thread_id",
            (thread_id,),
        ):
            p = _loads(r["payload_json"])
            native = p.get("nativeThreadRef") if isinstance(p.get("nativeThreadRef"), dict) else {}
            driver = str(native.get("driver") or p.get("driver") or r["provider"] or "").lower()
            kind = _native_adapter_for(driver)
            store = None
            if kind and kind in self.native_roots:
                from team_git.adapters.base import store_id_for

                store = store_id_for(self.native_roots[kind])
            strength = native.get("strength")
            if kind == "antigravity" and store is None:
                # Which ACP store holds this session cannot be verified from the projection alone: never a strong
                # binding. Reconcile then demands content evidence before it merges the two transcripts.
                strength = "weak"
            out.append(
                {
                    "native_adapter": kind,
                    "native_store_id": store,
                    "store_id": store,  # same key reconcile uses for native bindings
                    "provider": r["provider"],
                    "provider_thread_id": r["provider_thread_id"],
                    "driver": native.get("driver") or p.get("driver"),
                    "native_id": native.get("nativeId"),
                    "strength": strength,
                    "store_verified": store is not None,
                    "native_environment": "local" if store is not None else None,
                    "provider_instance_id": p.get("providerInstanceId"),
                    "first_run_ordinal": r["first_run_ordinal"],
                    "last_run_ordinal": r["last_run_ordinal"],
                    "status": r["status"],
                }
            )
        return out

    # ------------------------------------------------------------------ walk

    def _node_restriction(self, ctx: _Ctx, t: _ThreadRow) -> str | None:
        if t.deleted_at:
            return "deleted"
        if self._is_private(t.thread_id):
            return "private"
        if not self._same_scope(ctx.root.project_id, t.project_id):
            return "cross_project"
        return None

    def _stream_cwd(self, ctx: _Ctx, t: _ThreadRow) -> str | None:
        return t.worktree_path or (ctx.projects.get(t.project_id) or {}).get("workspace_root")

    def _walk(self, conn: sqlite3.Connection, ctx: _Ctx) -> None:
        root = ctx.root
        ctx.visited.add(root.thread_id)
        queue: deque[tuple[_ThreadRow, str, str | None, str | None, str | None]] = deque(
            [(root, "main", None, None, None)]
        )
        child_stream_tasks: dict[str, list[RawTask]] = {}
        stream_child_count: dict[str, int] = {}
        while queue:
            node, kind, parent_key, anchor, anchor_run = queue.popleft()
            ctx.mark(node.updated_at, "thread:" + node.thread_id)
            if node is not root:
                self._check_origin(conn, ctx, node)
            if self._corrupt_children(conn, node.thread_id):
                ctx.partial = True
                ctx.unverified = True
                if "corrupt_thread_payload" not in ctx.warnings:
                    ctx.warnings.append("corrupt_thread_payload")

            # 1) Children & exclusions (decided BEFORE reading this node's messages so that returned summaries
            #    from private / cross-project children can be stripped).
            excluded_children: dict[str, str] = {}
            excluded_task_ids: dict[str, str] = {}
            pending_children: list[tuple[_ThreadRow, str, str | None, str | None]] = []  # thread, kind, task_key, run
            node_tasks: list[tuple[RawTask, str | None]] = []  # task, subagent_id

            task_rows = conn.execute(
                f"SELECT subagent_id, run_id, child_thread_id, origin, status, started_at, updated_at, payload_json"
                f" FROM {T_SUBAGENTS} WHERE thread_id=? ORDER BY started_at, subagent_id",
                (node.thread_id,),
            ).fetchall()
            tasked_children: set[str] = set()
            for tr in task_rows:
                ctx.mark(tr["updated_at"], "subagent:" + str(tr["subagent_id"]))
                tp = _loads(tr["payload_json"])
                child_id = str(tr["child_thread_id"] or tp.get("childThreadId") or "") or None
                child = self._get_thread(conn, child_id) if child_id else None
                restriction = self._node_restriction(ctx, child) if child else None
                if child_id and self._is_private(child_id):
                    restriction = "private"
                if restriction in ("private", "cross_project"):
                    if child_id:
                        excluded_children[child_id] = restriction
                    excluded_task_ids[str(tr["subagent_id"])] = restriction
                    continue  # truncated subtree: no task edge, title, count, ref, body or returned summary
                title = str(tp.get("title") or "") or None
                child_key: str | None = None
                if child_id:
                    tasked_children.add(child_id)
                if child is not None and restriction is None:
                    child_key = child.thread_id
                    if child.is_side_chat:
                        pass  # sideChat is checked first: the child-thread pass emits it once, as a side chat
                    elif child.thread_id not in ctx.visited:
                        ctx.visited.add(child.thread_id)
                        pending_children.append((child, "subagent", str(tr["subagent_id"]), tr["run_id"]))
                elif restriction:
                    if child_id:
                        excluded_children[child_id] = restriction
                    excluded_task_ids[str(tr["subagent_id"])] = restriction
                task = RawTask(
                    local_task_key="task:" + str(tr["subagent_id"]),
                    parent_local_stream_key=node.thread_id,
                    turn_key=tr["run_id"],
                    child_local_stream_key=child_key,
                    origin="subagent",
                    status=str(tr["status"] or "unknown"),
                    title=title,
                )
                node_tasks.append((task, str(tr["subagent_id"])))
                if child_key:
                    child_stream_tasks.setdefault(child_key, []).append(task)

            for ch in self._child_threads(conn, node.thread_id):
                if ch.thread_id in ctx.visited:
                    # Each thread yields at most one RawStream (cycle-safe, no duplicate bodies).
                    continue
                if ch.is_side_chat:  # checked BEFORE subagent / regular fork
                    restriction = self._node_restriction(ctx, ch)
                    if restriction:
                        excluded_children[ch.thread_id] = restriction
                        if restriction == "deleted":
                            ctx.bump("truncated_deleted")
                        continue
                    ctx.visited.add(ch.thread_id)
                    ff = ch.payload.get("forkedFrom") if isinstance(ch.payload.get("forkedFrom"), dict) else {}
                    pending_children.append((ch, "sidechat", None, ff.get("runId")))
                elif ch.relationship == "subagent":
                    if ch.thread_id in tasked_children:
                        continue
                    restriction = self._node_restriction(ctx, ch)
                    if restriction in ("private", "cross_project"):
                        excluded_children[ch.thread_id] = restriction
                        continue
                    child_key = None
                    if restriction is None:
                        child_key = ch.thread_id
                        if ch.thread_id not in ctx.visited:
                            ctx.visited.add(ch.thread_id)
                            ff = ch.payload.get("forkedFrom") if isinstance(ch.payload.get("forkedFrom"), dict) else {}
                            pending_children.append((ch, "subagent", None, ff.get("runId")))
                    else:
                        excluded_children[ch.thread_id] = restriction
                        ctx.bump("truncated_deleted")
                    task = RawTask(
                        local_task_key="lineage:" + ch.thread_id,
                        parent_local_stream_key=node.thread_id,
                        turn_key=None,
                        child_local_stream_key=child_key,
                        origin="lineage_only",
                        status="unknown",
                        title=(ch.title or None) if restriction is None else None,
                    )
                    node_tasks.append((task, None))
                    if child_key:
                        child_stream_tasks.setdefault(child_key, []).append(task)
                else:
                    # Regular fork / workflow step / other relation: never auto-merged.
                    ctx.bump("regular_fork_skipped" if ch.relationship == "fork" else "other_child_skipped")

            # 2) This node's stream + events.
            stream = RawStream(
                local_stream_key=node.thread_id,
                kind=kind,  # type: ignore[arg-type]
                parent_local_key=parent_key,
                anchor_source_event_key=anchor,
                status="completed",
                title=node.title,
                project_id=node.project_id,
                cwd=self._stream_cwd(ctx, node),
                deleted=False,
                flags=(["archived"] if node.archived_at else []),
                provider_refs=self._provider_refs(conn, node.thread_id) if kind != "main" else [],
            )
            ctx.tree_ids.add(node.thread_id)
            for ch, _k, _t, _r in pending_children:
                ctx.tree_ids.add(ch.thread_id)
            info = self._read_stream(conn, ctx, node, stream, excluded_children, excluded_task_ids)
            ctx.streams.append(stream)
            stream_child_count[node.thread_id] = info["visible"]

            for task, _sid in node_tasks:
                ctx.tasks.append(task)

            # 3) Enqueue children with anchors resolved against this node's events.
            for ch, ch_kind, task_key, run_id in pending_children:
                ch_anchor = None
                if task_key and task_key in info["subagent_items"]:
                    ch_anchor = info["subagent_items"][task_key]
                elif run_id and run_id in info["run_last_event"]:
                    ch_anchor = info["run_last_event"][run_id]
                ctx.tree_ids.add(ch.thread_id)
                queue.append((ch, ch_kind, node.thread_id, ch_anchor, run_id))

        # Subagent streams without visible messages (and without children) keep only their RawTask.
        has_children = {s.parent_local_key for s in ctx.streams if s.parent_local_key}
        drop = {
            s.local_stream_key
            for s in ctx.streams
            if s.kind == "subagent"
            and stream_child_count.get(s.local_stream_key, 0) == 0
            and s.local_stream_key not in has_children
        }
        if drop:
            ctx.streams = [s for s in ctx.streams if s.local_stream_key not in drop]
            ctx.events = [e for e in ctx.events if e.local_stream_key not in drop]
            for key in drop:
                for task in child_stream_tasks.get(key, []):
                    task.child_local_stream_key = None
            ctx.bump("subagent_without_visible_messages", len(drop))

    # ------------------------------------------------------------ stream body

    def _read_stream(
        self,
        conn: sqlite3.Connection,
        ctx: _Ctx,
        node: _ThreadRow,
        stream: RawStream,
        excluded_children: dict[str, str],
        excluded_task_ids: dict[str, str],
    ) -> dict[str, Any]:
        tid = node.thread_id
        runs = {
            str(r["run_id"]): {
                "status": str(r["status"]),
                "payload": _loads(r["payload_json"]),
                "completed_at": r["completed_at"],
            }
            for r in conn.execute(
                f"SELECT run_id, status, completed_at, payload_json FROM {T_RUNS} WHERE thread_id=?", (tid,)
            )
        }

        def run_hidden(run_id: str | None) -> bool:
            if not run_id or run_id not in runs:
                return False
            st = runs[run_id]["status"]
            if st in HIDDEN_RUN_STATUSES:
                return True
            return st == "cancelled" and not runs[run_id]["payload"].get("startedAt")

        msgs: dict[str, dict[str, Any]] = {}
        streaming_pending = 0
        for r in conn.execute(
            f"SELECT message_id, run_id, role, streaming, created_at, updated_at, payload_json FROM {T_MESSAGES}"
            f" WHERE thread_id=? ORDER BY created_at, message_id",
            (tid,),
        ):
            ctx.mark(r["updated_at"], "msg:" + str(r["message_id"]))
            if int(r["streaming"] or 0) == 1:
                streaming_pending += 1
                continue
            if run_hidden(r["run_id"]):
                ctx.bump("hidden_run_message_skipped")
                continue
            payload = _loads(r["payload_json"])
            if payload.get("__invalid_json__"):
                ctx.partial = True
                ctx.bump("invalid_message_json")
                continue
            msgs[str(r["message_id"])] = {
                "id": str(r["message_id"]),
                "run_id": r["run_id"],
                "role": str(r["role"]),
                "created_at": str(r["created_at"] or ""),
                "payload": payload,
            }
        if streaming_pending:
            ctx.partial = True
            ctx.bump("streaming_pending", streaming_pending)

        items: list[dict[str, Any]] = []
        for r in conn.execute(
            f"SELECT turn_item_id, run_id, provider_turn_id, ordinal, type, status, updated_at, payload_json"
            f" FROM {T_TURN_ITEMS} WHERE thread_id=? ORDER BY ordinal, turn_item_id",
            (tid,),
        ):
            ctx.mark(r["updated_at"], "item:" + str(r["turn_item_id"]))
            if run_hidden(r["run_id"]):
                continue
            payload = _loads(r["payload_json"])
            if payload.get("__invalid_json__"):
                ctx.partial = True
                ctx.bump("invalid_item_json")
                continue
            items.append(
                {
                    "id": str(r["turn_item_id"]),
                    "run_id": r["run_id"],
                    "provider_turn_id": r["provider_turn_id"],
                    "type": str(r["type"]),
                    "status": str(r["status"]),
                    "updated_at": str(r["updated_at"] or ""),
                    "payload": payload,
                }
            )

        # --- ordering: anchored by turn_items.ordinal; unmatched messages stably inserted by (created_at, id)
        seq: list[dict[str, Any]] = []
        anchored: set[str] = set()
        for it in items:
            if it["type"] in ("user_message", "assistant_message"):
                mid = str(it["payload"].get("messageId") or "")
                m = msgs.get(mid)
                if m is None or mid in anchored:
                    continue
                anchored.add(mid)
                seq.append({"k": "msg", "m": m, "item": it, "ts": m["created_at"]})
            else:
                ts = str(it["payload"].get("startedAt") or it["updated_at"] or "")
                seq.append({"k": "item", "item": it, "ts": ts})
        loose = sorted((m for mid, m in msgs.items() if mid not in anchored), key=lambda m: (m["created_at"], m["id"]))
        merged: list[dict[str, Any]] = []
        i = 0
        for entry in seq:
            while i < len(loose) and entry["ts"] and loose[i]["created_at"] < entry["ts"]:
                merged.append({"k": "msg", "m": loose[i], "item": None, "ts": loose[i]["created_at"]})
                i += 1
            merged.append(entry)
        for m in loose[i:]:
            merged.append({"k": "msg", "m": m, "item": None, "ts": m["created_at"]})

        # --- turns
        current: str | None = None
        for entry in merged:
            if entry["k"] == "msg":
                m = entry["m"]
                if m["run_id"]:
                    current = str(m["run_id"])
                elif m["role"] == "user":
                    current = "msg:" + m["id"]
                elif current is None:
                    current = "msg:" + m["id"]
            else:
                it = entry["item"]
                if it["run_id"]:
                    current = str(it["run_id"])
                elif current is None:
                    current = "item:" + it["id"]
            entry["turn"] = current

        # --- final-answer selection per turn
        finals: dict[str, set[str]] = {}
        inferred: set[str] = set()
        turn_asst: dict[str, list[tuple[str, str | None]]] = {}
        for entry in merged:
            if entry["k"] == "msg" and entry["m"]["role"] == "assistant":
                phase = (entry["item"] or {}).get("payload", {}).get("phase") if entry["item"] else None
                phase = phase or entry["m"]["payload"].get("phase")
                turn_asst.setdefault(entry["turn"], []).append((entry["m"]["id"], phase))
        for turn, lst in turn_asst.items():
            explicit = {mid for mid, ph in lst if ph == "final_answer"}
            if explicit:
                finals[turn] = explicit
                continue
            run = runs.get(turn)
            completed = run is None or run["status"] == "completed"
            if not completed:
                continue
            candidates = [mid for mid, ph in lst if ph != "commentary"]
            if candidates:
                finals[turn] = {candidates[-1]}
                inferred.add(candidates[-1])

        # --- emit
        ordinal = 0
        visible = 0
        subagent_items: dict[str, str] = {}
        run_last_event: dict[str, str] = {}
        cwd = stream.cwd
        base_dir = cwd

        def emit(ev: RawEvent) -> None:
            nonlocal ordinal, visible
            ev.ordinal = ordinal
            ordinal += 1
            ctx.events.append(ev)
            if ev.type in ("user_message", "assistant_progress", "assistant_final", "attachment"):
                visible += 1

        for entry in merged:
            turn = entry["turn"]
            if entry["k"] == "msg":
                m = entry["m"]
                item = entry["item"]
                key = "msg:" + m["id"]
                ev_type, text, flags, cited = self._classify_message(
                    conn, ctx, node, m, item, turn, finals, inferred, excluded_children, excluded_task_ids
                )
                if ev_type is None:
                    continue
                is_inherited = bool(
                    node.created_at
                    and m["created_at"]
                    and m["created_at"] < node.created_at
                    and isinstance(node.payload.get("forkedFrom"), dict)
                    and node.payload["forkedFrom"].get("type") == "run"
                )
                if text is not None or ev_type != "user_message":
                    emit(
                        RawEvent(
                            source_event_key=key,
                            local_stream_key=tid,
                            ordinal=0,
                            type=ev_type,  # type: ignore[arg-type]
                            turn_key=turn,
                            provider_turn_id=(item or {}).get("provider_turn_id"),
                            provider_item_id=self._native_item_id(item),
                            text=text,
                            flags=flags,
                            created_at=m["created_at"],
                            cwd=cwd,
                            source_surface="t3",
                            is_inherited=is_inherited,
                            cited_thread_ids=cited,
                        )
                    )
                for att in self._message_attachments(m):
                    att_id = att["id"]
                    ref = RawAttachmentRef(
                        ref_id=att_id,
                        display_name=att["name"],
                        mime=att.get("mime"),
                        message_key=key,
                        recorded_at=m["created_at"],
                        origin="attachment",
                    )
                    digest = self._attachment_digest(ref)
                    ctx.attachments.setdefault("att:" + att_id, ref)
                    file_ref = {
                        "ref_id": att_id,
                        "display_name": att["name"],
                        "mime": att.get("mime"),
                        "bytes": att.get("bytes"),
                        "kind": att.get("kind"),
                    }
                    if digest:
                        file_ref["sha256"] = digest  # content identity only; the local path never enters file_ref
                    emit(
                        RawEvent(
                            source_event_key=f"att:{m['id']}:{att_id}",
                            local_stream_key=tid,
                            ordinal=0,
                            type="attachment",
                            turn_key=turn,
                            file_ref=file_ref,
                            flags=["agent_authored"] if "agent_authored" in flags else [],
                            created_at=m["created_at"],
                            cwd=cwd,
                            source_surface="t3",
                            is_inherited=is_inherited,
                        )
                    )
                if m["run_id"]:
                    run_last_event[str(m["run_id"])] = key
            else:
                it = entry["item"]
                ev = self._classify_item(it, excluded_children, excluded_task_ids)
                if ev is None:
                    continue
                ev.local_stream_key = tid
                ev.turn_key = turn
                ev.cwd = cwd
                emit(ev)
                if it["type"] == "subagent":
                    sid = str(it["payload"].get("subagentId") or "")
                    if sid:
                        subagent_items[sid] = ev.source_event_key
                if it["type"] == "file_change" and it["status"] == "completed":
                    for ref in file_change_refs_from_paths(
                        ev.tool_paths, message_key=ev.source_event_key, recorded_at=ev.created_at, base_dir=base_dir
                    ):
                        ctx.attachments.setdefault("fc:" + ref.ref_id, ref)
                if it["run_id"]:
                    run_last_event.setdefault(str(it["run_id"]), ev.source_event_key)

        last_run = None
        for r in conn.execute(f"SELECT status FROM {T_RUNS} WHERE thread_id=? ORDER BY ordinal DESC LIMIT 1", (tid,)):
            last_run = str(r["status"])
        if last_run in ("running", "waiting", "starting", "preparing", "queued"):
            stream.status = "running"
        elif last_run in ("failed", "interrupted", "cancelled"):
            stream.status = last_run
        return {"visible": visible, "subagent_items": subagent_items, "run_last_event": run_last_event}

    @staticmethod
    def _native_item_id(item: dict[str, Any] | None) -> str | None:
        if not item:
            return None
        ref = item["payload"].get("nativeItemRef")
        if isinstance(ref, dict):
            nid = ref.get("nativeId")
            return str(nid) if nid else None
        return str(ref) if ref else None

    @staticmethod
    def _message_attachments(m: dict[str, Any]) -> list[dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        p = m["payload"]
        for a in p.get("attachments") or []:
            if isinstance(a, dict) and a.get("id"):
                out.setdefault(
                    str(a["id"]),
                    {
                        "id": str(a["id"]),
                        "name": str(a.get("name") or a["id"]),
                        "mime": a.get("mimeType"),
                        "bytes": a.get("sizeBytes"),
                        "kind": a.get("type"),
                    },
                )
        ctxp = p.get("context")
        if isinstance(ctxp, dict):
            for rec in ctxp.get("records") or []:
                if isinstance(rec, dict) and rec.get("kind") in ("file", "image") and rec.get("attachmentId"):
                    aid = str(rec["attachmentId"])
                    out.setdefault(
                        aid,
                        {
                            "id": aid,
                            "name": str(rec.get("name") or aid),
                            "mime": rec.get("mimeType"),
                            "bytes": rec.get("sizeBytes"),
                            "kind": rec.get("kind"),
                        },
                    )
        return [out[k] for k in sorted(out)]

    def _classify_message(
        self,
        conn: sqlite3.Connection,
        ctx: _Ctx,
        node: _ThreadRow,
        m: dict[str, Any],
        item: dict[str, Any] | None,
        turn: str,
        finals: dict[str, set[str]],
        inferred: set[str],
        excluded_children: dict[str, str],
        excluded_task_ids: dict[str, str],
    ) -> tuple[str | None, str | None, list[str], list[str]]:
        p = m["payload"]
        raw = str(p.get("text") or "")
        cited: list[str] = []

        # Cross-thread context records (quoted threads) -> contagion check.
        ctxp = p.get("context")
        if isinstance(ctxp, dict):
            for rec in ctxp.get("records") or []:
                if isinstance(rec, dict) and rec.get("kind") == "thread" and rec.get("threadId"):
                    t_ref = str(rec["threadId"])
                    cited.append(t_ref)
                    self._cite(conn, ctx, t_ref, "context_record")

        if m["role"] == "assistant":
            flags: list[str] = []
            if m["id"] in finals.get(turn, set()):
                if m["id"] in inferred:
                    flags.append("inferred")
                return "assistant_final", raw, flags, cited
            return "assistant_progress", raw, flags, cited

        # role == user (or anything else in the user slot)
        sender = str(p.get("senderThreadId") or "") or None
        delegated = p.get("delegatedCompletion") if isinstance(p.get("delegatedCompletion"), dict) else None
        notification = p.get("notification") if isinstance(p.get("notification"), dict) else None
        created_by = str(p.get("createdBy") or "user")
        agent = (
            created_by != "user"
            or sender is not None
            or delegated is not None
            or notification is not None
            or is_agent_authored(raw, "t3", p)
        )
        if not agent:
            text = strip_wrappers(raw)
            if text.lower().startswith("ultrathink:"):
                text = text[len("ultrathink:") :].lstrip()
            if text.strip() == _ATTACHED_ONLY_PLACEHOLDER:
                text = ""
            if not text and not self._message_attachments(m):
                return None, None, [], cited
            return "user_message", text, [], cited

        # Agent-authored user-slot message: returned summaries / notifications / cross-thread deliveries.
        if sender and sender in excluded_children:
            return None, None, [], []  # stripped together with its private / out-of-scope subtree
        if delegated:
            task_ids = {str(x) for x in delegated.get("taskIds") or []}
            if task_ids & (set(excluded_task_ids) | set(excluded_children)):
                return None, None, [], []
        flags = ["agent_authored"]
        if sender and sender != node.thread_id and sender not in ctx.tree_ids:
            cited.append(sender)
            if self._cite(conn, ctx, sender, "cross_thread_sender"):
                return "system_notification", None, ["agent_authored", "withheld_restricted_origin"], cited
            flags.append("cross_thread_message")
        if delegated:
            flags.append("delegated_completion")
        if notification:
            src = notification.get("source") if isinstance(notification.get("source"), dict) else {}
            kind = str(src.get("kind") or "notification")
            flags.append(f"notification:{_SAFE_TOOL_NAME.sub('_', kind)[:40]}")
            text = str(notification.get("summary") or "") or strip_wrappers(raw)
        else:
            text = strip_wrappers(raw)
        return "system_notification", text, flags, cited

    @staticmethod
    def _classify_item(
        it: dict[str, Any], excluded_children: dict[str, str], excluded_task_ids: dict[str, str]
    ) -> RawEvent | None:
        t = it["type"]
        p = it["payload"]
        status = it["status"]
        base = {
            "source_event_key": "item:" + it["id"],
            "local_stream_key": "",
            "ordinal": 0,
            "provider_turn_id": it.get("provider_turn_id"),
            "provider_item_id": T3ProjectionAdapter._native_item_id(it),
            "created_at": str(p.get("startedAt") or it["updated_at"] or ""),
            "source_surface": "t3",
        }
        if t in ("user_message", "assistant_message"):
            return None  # message body missing / streaming / hidden: the message row is authoritative
        if t in SILENT_TYPES:
            return None
        if t in OMITTED_TYPES:
            return RawEvent(type="system_notification", text=t, flags=["omitted", t], **base)
        if t in TOOL_SUMMARY_TYPES:
            tool_paths: list[str] = []
            tool_name = t
            label = t
            if t == "dynamic_tool":
                tool_name = _SAFE_TOOL_NAME.sub("_", str(p.get("toolName") or "tool"))[:80]
                label = tool_name
                vip = p.get("viewedImagePath")
                if vip:
                    tool_paths.append(str(vip))
            elif t == "file_change":
                ops: list[str] = []
                for ch in p.get("changes") or []:
                    if isinstance(ch, dict) and ch.get("path"):
                        tool_paths.append(str(ch["path"]))
                        if ch.get("operation"):
                            ops.append(str(ch["operation"]))
                if not tool_paths and p.get("fileName"):
                    tool_paths.append(str(p["fileName"]))
                label = "file_change" + (f" {','.join(sorted(set(ops)))}" if ops else "")
            elif t == "subagent":
                sid = str(p.get("subagentId") or "")
                child = str(p.get("childThreadId") or "")
                restriction = (excluded_children.get(child) if child else None) or excluded_task_ids.get(sid)
                if restriction in ("private", "cross_project"):
                    return None  # truncated subtree: no trace at all
                if restriction:
                    label = "subagent"
                else:
                    title = str(p.get("title") or "").strip()
                    label = f"subagent: {title[:120]}" if title else "subagent"
            elif t == "todo_list":
                steps = p.get("steps") if isinstance(p.get("steps"), list) else []
                label = f"todo_list ({len(steps)} steps)"
            text = f"{label} · {status}"
            return RawEvent(
                type="tool_summary",
                text=text,
                flags=[f"status:{status}"],
                tool_name=tool_name,
                tool_paths=tool_paths,
                **base,
            )
        if t in NOTIFICATION_TYPES:
            if t == "compaction":
                text = "context compacted"
            elif t in ("run_interrupt_request", "run_interrupt_result"):
                text = "run interrupted"
            elif t == "notification":
                text = str(p.get("title") or "notification")
            elif t == "system_notice":
                text = str(p.get("title") or "system notice")
            elif t == "handoff":
                text = "provider handoff: " + str(p.get("title") or "")
            else:  # error
                text = "error: " + str(p.get("title") or status)
            return RawEvent(type="system_notification", text=text[:300], flags=[t, f"status:{status}"], **base)
        title = str(p.get("title") or "")
        return RawEvent(
            type="system_notification",
            text=(f"{t}: {title}" if title else t)[:300],
            flags=["unclassified", f"status:{status}"],
            **base,
        )

    # ------------------------------------------------------------ files

    def _attachment_digest(self, ref: RawAttachmentRef) -> str | None:
        """Resolve an uploaded attachment inside T3's attachment store (no symlinks, never outside it).

        On success ``ref.local_path`` is set (local reads only) and the content sha256 is returned, so two uploads with
        identical metadata but different bytes are never aligned as the same attachment (H-03).
        """
        try:
            resolved = self.resolve_file(ref)
        except Exception:  # noqa: BLE001 - resolution failure only means "no content evidence"
            return None
        if not resolved.exists:
            return None
        if resolved.resolved_path is not None:
            ref.local_path = str(resolved.resolved_path)
        return resolved.sha256 or None

    def resolve_file(self, file_ref: RawAttachmentRef, *, project: ProjectBinding | None = None) -> ResolvedFile:
        return AttachmentTracker(t3_data_dir=self.t3_data_dir, project=project).resolve(file_ref)


def batch_cited_thread_ids(batch: SourceBatch) -> list[str]:
    """All cross-thread references surfaced by a batch (events + forkedFrom + transfers)."""
    out: set[str] = set()
    for ev in batch.events:
        out.update(ev.cited_thread_ids)
    for b in batch.provider_bindings:
        if b.get("kind") == "cited_thread" and b.get("thread_id"):
            out.add(str(b["thread_id"]))
    if batch.forked_from_native and batch.forked_from_native.get("thread_id"):
        out.add(str(batch.forked_from_native["thread_id"]))
    return sorted(out)


def batch_restricted_refs(batch: SourceBatch) -> list[dict[str, Any]]:
    """Cited threads the adapter itself determined to be restricted (private / cross-project / missing)."""
    return [b for b in batch.provider_bindings if b.get("kind") == "cited_thread" and b.get("restricted")]


__all__ = [
    "ADAPTER_VERSION",
    "FORBIDDEN_TABLE",
    "REQUIRED_SCHEMA",
    "T3ProjectionAdapter",
    "batch_cited_thread_ids",
    "batch_restricted_refs",
]
