"""Codex CLI / Desktop adapter.

Three client stores feed one source per thread and never three shares:

* ``sessions/**/rollout-*.jsonl[.zst]`` and ``archived_sessions/`` hold the conversation;
* ``state_5.sqlite`` adds ``cwd / git_sha / git_origin_url / originator``, spawn edges and attachments;
* ``thread_history_1.sqlite`` is only a degraded fallback when a rollout file is gone.

Guardian review threads are filtered everywhere. Spawned sub-agents are read as sub-streams of their parent.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from team_git.adapters.base import (
    ADAPTER_VERSION,
    JsonlStream,
    SourceFormatError,
    cited_threads_from_tool,
    display_path,
    is_within,
    logical_hint,
    normalize_timestamp,
    parse_epoch,
    read_first_record,
    read_sqlite_readonly,
    resolve_local_file,
    store_id_for,
    table_columns,
    tool_paths_from_args,
)
from team_git.models import (
    AdapterCursor,
    DiscoveryScope,
    ProbeResult,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    RawTask,
    ResolvedFile,
    SourceBatch,
    SourceRef,
)
from team_git.text import is_agent_authored, strip_wrappers

_ROLLOUT_RE = re.compile(
    r"rollout-.*?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.jsonl(?:\.zst)?", re.IGNORECASE
)
_AUTO_DIR_RE = re.compile(
    r"[/\\]Documents[/\\]Codex(?:[/\\]\d{4}-\d{2}-\d{2}(?:[/\\].*)?)?[/\\]?", re.IGNORECASE | re.DOTALL
)
_PATCH_FILE_RE = re.compile(r"^\*\*\* (?:Add|Update|Delete) File: (.+?)\s*$|^\*\*\* Move to: (.+?)\s*$", re.MULTILINE)
_AGENT_TRIGGERS = frozenset({"guardian_review", "app_tool_create_thread"})
_STATE_COLUMNS = (
    "id",
    "rollout_path",
    "cwd",
    "title",
    "source",
    "thread_source",
    "originator",
    "git_sha",
    "git_origin_url",
    "archived",
    "updated_at",
    "updated_at_ms",
)
_THREAD_REQUIRED = frozenset({"id", "rollout_path", "source"})
_EDGE_REQUIRED = frozenset({"parent_thread_id", "child_thread_id"})
_STATE_MISSING = "state_5.sqlite missing: titles, git facts and spawn edges unavailable"
_STATE_UNSUPPORTED = "threads schema is not supported"
_EDGES_MISSING = "thread_spawn_edges unavailable"
_SHELL_TOOLS = frozenset(
    {"exec_command", "shell", "shell_command", "local_shell", "exec", "container.exec", "unified_exec"}
)
SELF_OS_SENTINEL = "⟦self-os⟧"
MAX_SPAWN_DEPTH = 32


def default_codex_home() -> Path:
    value = os.environ.get("CODEX_HOME")
    return Path(value).expanduser() if value else Path.home() / ".codex"


def is_auto_created_dir(cwd: str | None) -> bool:
    """Codex Desktop invents ``Documents/Codex/<date>`` folders; they never attribute a conversation to a project.

    Only that folder itself and its dated children count; ``Documents/Codex/my-project`` is an ordinary directory.
    """
    m = _AUTO_DIR_RE.search(cwd) if cwd else None
    return bool(cwd and m and m.end() == len(cwd))


def surface_for(originator: Any, source: Any = None) -> str:
    name = str(originator or "").strip().lower()
    if name in ("codex_work_desktop", "codex desktop", "codex_desktop"):
        return "codex_desktop"
    if name in ("t3 code", "t3_code", "t3-code"):
        return "t3"
    if name in ("codex_exec", "codex_cli_rs", "codex_cli", "codex-tui", "codex_tui"):
        return "codex_cli"
    if name in ("codex_vscode",):
        return "codex_ide"
    if name:
        return "codex_" + (re.sub(r"[^a-z0-9]+", "_", name.removeprefix("codex")).strip("_") or "unknown")
    return "codex_cli" if source in ("cli", "exec") else "codex_unknown"


def _source_value(raw: Any) -> Any:
    if isinstance(raw, str) and raw.startswith("{"):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    return raw


def _is_guardian(source: Any, thread_source: Any = None) -> bool:
    return (
        "guardian" in json.dumps(_source_value(source), default=str).lower()
        or "guardian" in str(thread_source or "").lower()
    )


def _spawn_parent(source: Any) -> str | None:
    source = _source_value(source)
    sub = source.get("subagent") if isinstance(source, dict) else None
    spawn = sub.get("thread_spawn") if isinstance(sub, dict) else None
    parent = spawn.get("parent_thread_id") if isinstance(spawn, dict) else None
    return str(parent) if parent else None


def _uuid7_ms(value: str | None) -> int | None:
    """Creation time embedded in a UUIDv7 (Codex thread and turn ids)."""
    text = (value or "").replace("-", "")
    if not re.fullmatch(r"[0-9a-f]{12}7[0-9a-f]{19}", text):
        return None
    return int(text[:12], 16)


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") in ("input_text", "output_text", "text") and item.get("text"):
            parts.append(str(item["text"]))
    return "\n".join(parts)


@dataclass
class _State:
    threads: dict[str, dict[str, Any]] = field(default_factory=dict)
    edges: list[tuple[str, str, str]] = field(default_factory=list)
    attachments: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    available: bool = False
    edges_available: bool = False
    warning: str = ""


@dataclass
class _Thread:
    events: list[RawEvent] = field(default_factory=list)
    attachments: dict[str, RawAttachmentRef] = field(default_factory=dict)
    cwds: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    forked_from: str | None = None
    spawned: list[tuple[str, str, str | None]] = field(default_factory=list)  # (child id, event key, turn key)
    warnings: list[str] = field(default_factory=list)
    completeness: str = "complete"
    cursor: AdapterCursor | None = None
    open_turn: bool = False


class CodexAdapter:
    kind = "codex"
    version = ADAPTER_VERSION

    def __init__(self, codex_home: Path | str | None = None, *, environment: str = "local") -> None:
        self.codex_home = Path(codex_home).expanduser() if codex_home else default_codex_home()
        self.environment = environment
        self.store_id = store_id_for(self.codex_home)

    # ------------------------------------------------------------------ probe

    def probe(self) -> ProbeResult:
        roots = [str(self.codex_home)]
        if not any((self.codex_home / d).is_dir() for d in ("sessions", "archived_sessions")):
            return ProbeResult(self.kind, self.version, "unsupported", roots, error="no rollout directory found")
        available, warning = self._check_state_schema()
        return ProbeResult(
            self.kind,
            self.version,
            "healthy" if available else "degraded",
            roots,
            schema_version="rollout+state_5" if available else "rollout",
            warnings=[warning] if warning else [],
        )

    # -------------------------------------------------------------- state db

    def _check_state_schema(self) -> tuple[bool, str]:
        """``(usable, warning)`` from table metadata alone; never reads a row of the user's data."""
        path = self.codex_home / "state_5.sqlite"
        if not path.is_file():
            return False, _STATE_MISSING

        def reader(conn: sqlite3.Connection) -> tuple[bool, str]:
            if not _THREAD_REQUIRED <= table_columns(conn, "threads"):
                return False, f"state_5.sqlite unusable: {_STATE_UNSUPPORTED}"
            if not _EDGE_REQUIRED <= table_columns(conn, "thread_spawn_edges"):
                return True, _EDGES_MISSING
            return True, ""

        try:
            return read_sqlite_readonly(path, reader)
        except (SourceFormatError, sqlite3.Error) as exc:
            return (
                False,
                f"state_5.sqlite unusable: {exc if isinstance(exc, SourceFormatError) else type(exc).__name__}",
            )

    def _load_state(self) -> _State:
        path = self.codex_home / "state_5.sqlite"
        if not path.is_file():
            return _State(warning=_STATE_MISSING)

        def reader(conn: sqlite3.Connection) -> _State:
            # Builds a fresh result on every call: a read that raced a writer is thrown away and repeated.
            out = _State()
            have = table_columns(conn, "threads")
            if not _THREAD_REQUIRED <= have:
                raise SourceFormatError(_STATE_UNSUPPORTED)
            cols = [c for c in _STATE_COLUMNS if c in have]
            for row in conn.execute(f"SELECT {', '.join(cols)} FROM threads"):
                out.threads[str(row["id"])] = dict(row)
            if _EDGE_REQUIRED <= (edge_cols := table_columns(conn, "thread_spawn_edges")):
                out.edges_available = True
                status = "status" if "status" in edge_cols else "''"
                for row in conn.execute(f"SELECT parent_thread_id, child_thread_id, {status} FROM thread_spawn_edges"):
                    out.edges.append((str(row[0]), str(row[1]), str(row[2] or "")))
            else:
                out.warning = _EDGES_MISSING
            if {"id", "thread_id", "attachment_type", "payload"} <= (att := table_columns(conn, "thread_attachments")):
                created = "created_at" if "created_at" in att else "0 AS created_at"
                for row in conn.execute(
                    f"SELECT id, thread_id, attachment_type, payload, {created} FROM thread_attachments"
                ):
                    out.attachments.setdefault(str(row["thread_id"]), []).append(dict(row))
            out.available = True
            return out

        try:
            return read_sqlite_readonly(path, reader)
        except (SourceFormatError, sqlite3.Error) as exc:
            return _State(
                warning=f"state_5.sqlite unusable: {exc if isinstance(exc, SourceFormatError) else type(exc).__name__}"
            )

    # -------------------------------------------------------------- discover

    def _rollouts(self) -> dict[str, list[Path]]:
        found: dict[str, list[Path]] = {}
        for base, pattern in (("sessions", "**/rollout-*"), ("archived_sessions", "**/rollout-*")):
            root = self.codex_home / base
            for path in root.glob(pattern) if root.is_dir() else []:
                m = _ROLLOUT_RE.fullmatch(path.name)
                if m and path.is_file() and not path.is_symlink():
                    found.setdefault(m.group(1).lower(), []).append(path)
        for paths in found.values():
            # Prefer the newest; on a tie the uncompressed file, which is the one Codex still appends to.
            paths.sort(key=lambda p: (p.stat().st_mtime, not p.name.endswith(".zst")), reverse=True)
        return found

    @staticmethod
    def _session_meta(path: Path) -> dict[str, Any]:
        for rec in read_first_record(path, max_lines=3):
            if rec.get("type") == "session_meta" and isinstance(rec.get("payload"), dict):
                return rec["payload"]
        return {}

    def discover(self, scope: DiscoveryScope) -> Iterator[SourceRef]:
        state = self._load_state()
        children = {child for _, child, _ in state.edges}
        since = parse_epoch(scope.since_iso or "")
        rollouts = self._rollouts()
        for tid in sorted({*rollouts, *state.threads}):
            row = state.threads.get(tid, {})
            paths = rollouts.get(tid, [])
            if not paths and not row:
                continue
            mtime = (
                paths[0].stat().st_mtime
                if paths
                else parse_epoch(str(normalize_timestamp(row.get("updated_at")))) or 0.0
            )
            if since is not None and mtime < since:
                continue
            # The rollout header is always consulted: a stale or incomplete state row must not hide a guardian thread.
            try:
                meta = self._session_meta(paths[0]) if paths else {}
            except OSError:
                continue
            source = _source_value(row.get("source") if row else meta.get("source"))
            thread_source = row.get("thread_source") or meta.get("thread_source")
            if _is_guardian(source, thread_source) or _is_guardian(meta.get("source"), meta.get("thread_source")):
                continue
            if tid in children or _spawn_parent(source) or meta.get("parent_thread_id"):
                continue  # read as a sub-stream of its parent
            cwd = row.get("cwd") or meta.get("cwd") or None
            auto_dir = is_auto_created_dir(cwd)
            attributed = not auto_dir and is_within(cwd, scope.allowed_roots)
            if scope.allowed_roots and not attributed and not scope.include_unattributed:
                continue
            originator = row.get("originator") or meta.get("originator")
            origin = meta.get("forked_from_id")  # sub-agents were skipped above
            parent = origin if isinstance(origin, str) and origin and origin.lower() != tid.lower() else None
            yield SourceRef(
                adapter=self.kind,
                environment=self.environment,
                store_id=self.store_id,
                native_id=tid,
                title=str(row.get("title") or ""),
                cwd=cwd,
                surface=surface_for(originator, source),
                updated_at=normalize_timestamp(mtime),
                originator=str(originator) if originator else None,
                file_path=str(paths[0]) if paths else None,
                metadata={
                    "archived": bool(row.get("archived")) or bool(paths and "archived_sessions" in paths[0].parts),
                    "attributed": attributed,
                    "unattributed_reason": "codex_auto_directory" if auto_dir else None,
                    "thread_source": thread_source,
                    "is_delegated": thread_source == "subagent",
                    "rollout_missing": not paths,
                    "git_sha": row.get("git_sha"),
                    "git_origin_url": row.get("git_origin_url"),
                    "forked_from": parent,
                    "forked_from_id": parent,  # the key service._native_fork_parent checks before triage
                },
            )

    # ------------------------------------------------------------ read_delta

    def read_delta(self, ref: SourceRef, cursor: AdapterCursor | None) -> SourceBatch:
        """Read new events. Pass ``cursor=None`` for the complete thread including spawned sub-agents."""
        batch = SourceBatch(ref=ref, adapter_version=self.version, surface=ref.surface)
        state = self._load_state()
        rollouts = self._rollouts()
        start = cursor if cursor is not None else AdapterCursor(source_key=ref.source_key)
        sub_cursors: dict[str, Any] = dict(start.extra.get("children") or {})
        if state.warning:
            batch.parse_warnings.append(state.warning)
        if not state.available or not state.edges_available:
            batch.completeness = "partial"  # sub-agents could not be enumerated reliably

        main = self._read_thread(ref.native_id, start, rollouts, state, batch, is_child=False)
        if main is not None and self._guardian(ref.native_id, main, state):
            batch.source_unavailable = True
            batch.completeness = "unknown"
            batch.next_cursor = cursor
            batch.parse_warnings.append("guardian_thread_excluded")
            return batch
        if main is None:
            batch.source_unavailable = True
            batch.completeness = "partial"
            batch.next_cursor = cursor
            batch.parse_warnings.append("source_unavailable: rollout file is missing")
            return batch
        row = state.threads.get(ref.native_id, {})
        git = main.meta.get("git") if isinstance(main.meta.get("git"), dict) else {}
        batch.git_sha = row.get("git_sha") or git.get("commit_hash")
        batch.git_origin_url = row.get("git_origin_url") or git.get("repository_url")
        originator = row.get("originator") or main.meta.get("originator") or ref.originator
        batch.surface = ref.surface or surface_for(
            originator, _source_value(row.get("source") or main.meta.get("source"))
        )
        if main.forked_from:
            batch.forked_from_native = {
                "harness": "codex",
                "native_id": main.forked_from,
                "thread_id": main.forked_from,
            }

        next_children: dict[str, Any] = {}
        visited = {ref.native_id}
        threads: list[tuple[str, _Thread]] = [(ref.native_id, main)]
        provider = {
            "kind": "native_session",
            "driver": "codex",
            "native_id": ref.native_id,
            "store_id": self.store_id,
            "strength": "strong",
            "surfaces": [batch.surface],
        }
        batch.streams.append(
            RawStream(
                ref.native_id,
                "main",
                title=str(row.get("title") or ref.title or ""),
                cwd=ref.cwd or next(iter(main.cwds), None),
                status="running" if main.open_turn else "completed",
                provider_refs=[provider],
            )
        )
        queue: list[tuple[str, _Thread, int]] = [(ref.native_id, main, 0)]
        while queue:
            parent_id, parent, depth = queue.pop(0)
            known = {child: (key, turn) for child, key, turn in parent.spawned}
            edges = [(c, s) for p, c, s in state.edges if p == parent_id]
            edges += [(c, "") for c in known if c not in {x for x, _ in edges}]
            for child, edge_status in edges:
                child_row = state.threads.get(child, {})
                if child in visited or _is_guardian(child_row.get("source"), child_row.get("thread_source")):
                    continue
                visited.add(child)
                if depth >= MAX_SPAWN_DEPTH:
                    batch.parse_warnings.append("spawn_depth_exceeded")
                    batch.completeness = "partial"
                    continue
                raw = sub_cursors.get(child)
                sub_cursor = (
                    AdapterCursor(**raw)
                    if isinstance(raw, dict)
                    else AdapterCursor(source_key=f"{ref.source_key}{child}")
                )
                body = self._read_thread(child, sub_cursor, rollouts, state, batch, is_child=True)
                if body is not None and self._guardian(child, body, state):
                    continue
                anchor, turn_key = known.get(child, (None, None))
                status = {"open": "running", "closed": "completed"}.get(edge_status, edge_status) or "completed"
                title = str(child_row.get("title") or "")
                flags = [] if child in {c for _, c, _ in state.edges} else ["lineage_only"]
                batch.tasks.append(
                    RawTask(
                        f"spawn:{child}",
                        parent_id,
                        turn_key,
                        child if body is not None else None,
                        status=status,
                        title=title or None,
                    )
                )
                if body is None:
                    batch.completeness = "partial"
                    batch.parse_warnings.append("subagent rollout is missing")
                    continue
                next_children[child] = asdict(body.cursor) if body.cursor else raw
                batch.streams.append(
                    RawStream(
                        child,
                        "subagent",
                        parent_local_key=parent_id,
                        anchor_source_event_key=anchor,
                        status=status,
                        title=title,
                        cwd=child_row.get("cwd") or next(iter(body.cwds), None),
                        flags=flags,
                        provider_refs=[
                            {
                                "kind": "native_session",
                                "driver": "codex",
                                "native_id": child,
                                "store_id": self.store_id,
                                "strength": "strong",
                            }
                        ],
                    )
                )
                threads.append((child, body))
                queue.append((child, body, depth + 1))

        for tid, thread in threads:
            batch.events.extend(thread.events)
            batch.attachments.extend(thread.attachments.values())
            batch.cwds_observed.extend(c for c in thread.cwds if c not in batch.cwds_observed)
            prefix = "" if tid == ref.native_id else f"{tid}: "
            batch.parse_warnings.extend(prefix + w for w in thread.warnings)
            if thread.completeness != "complete":
                batch.completeness = "partial"
        for event in batch.events:
            event.source_surface = batch.surface
        batch.provider_bindings = [provider]
        nxt = main.cursor or start
        nxt.source_key = ref.source_key
        nxt.extra["children"] = {**sub_cursors, **next_children}
        nxt.extra["changed"] = bool(nxt.extra.get("changed")) or any(
            isinstance(c, dict) and c["extra"].get("changed") for c in next_children.values()
        )
        batch.next_cursor = nxt
        return batch

    @staticmethod
    def _guardian(tid: str, thread: _Thread, state: _State) -> bool:
        row = state.threads.get(tid, {})
        return _is_guardian(row.get("source"), row.get("thread_source")) or _is_guardian(
            thread.meta.get("source"), thread.meta.get("thread_source")
        )

    def _read_thread(
        self,
        tid: str,
        cursor: AdapterCursor,
        rollouts: dict[str, list[Path]],
        state: _State,
        batch: SourceBatch,
        *,
        is_child: bool,
    ) -> _Thread | None:
        paths = rollouts.get(tid.lower())
        if paths:
            try:
                out = self._parse(paths[0], cursor, tid, is_child=is_child)
            except OSError:  # moved or deleted between discovery and reading
                return None
        else:
            # The projection does not say what kind of thread it holds, so only state_5 can rule out a guardian review.
            row = state.threads.get(tid)
            if row is None or _is_guardian(row.get("source"), row.get("thread_source")):
                return None
            out = self._from_history(tid, is_child=is_child)
            if out is None:
                return None
            batch.parse_warnings.append("degraded: rollout missing, recovered from thread_history_1.sqlite")
        for row in state.attachments.get(tid, []):
            try:
                payload = json.loads(row["payload"])
            except (TypeError, ValueError):
                continue
            path = payload.get("path") if isinstance(payload, dict) else None
            if not isinstance(path, str) or not os.path.isabs(path):
                continue  # browser previews and other non-file attachments
            name = str(payload.get("name") or path.replace("\\", "/").rsplit("/", 1)[-1])
            out.attachments[f"att:{row['id']}"] = RawAttachmentRef(
                f"att:{row['id']}",
                name,
                local_path=path,
                logical_path_hint=logical_hint(path, next(iter(out.cwds), None)),
                mime=payload.get("mimeType") if isinstance(payload.get("mimeType"), str) else None,
                message_key=payload.get("itemId"),
                recorded_at=normalize_timestamp(row.get("created_at")),
                origin="attachment",
            )
        return out

    def _parse(self, path: Path, cursor: AdapterCursor, tid: str, *, is_child: bool) -> _Thread:
        out = _Thread()
        stream = JsonlStream(path, cursor)
        saved = {k: cursor.extra.get(k) for k in ("turn_key", "cwd", "eof", "forked_from")}
        stream.cursor.extra.pop("children", None)
        created_ms = _uuid7_ms(tid)
        turn: str | None = None
        cwd: str | None = None
        turn_start: Any = None
        turn_open = False
        agent_turn = False
        agent_next = False
        last_text: RawEvent | None = None
        tool_after_text = False
        ordinal = 0
        seen: set[str] = set()
        counters: dict[str, int] = {}
        tool_events: dict[str, RawEvent] = {}
        first = cursor.byte_offset == 0
        if not first:
            turn, cwd = saved["turn_key"], saved["cwd"]
            out.forked_from = saved["forked_from"]

        def finish(completed: bool) -> None:
            nonlocal last_text, tool_after_text
            if last_text is not None and last_text.type == "assistant_progress" and "phase_absent" in last_text.flags:
                if not tool_after_text and completed:
                    last_text.type = "assistant_final"
                    last_text.flags.append("inferred")
            last_text, tool_after_text = None, False

        def emit(event: RawEvent) -> RawEvent:
            nonlocal ordinal
            ordinal += 1
            event.ordinal = ordinal
            out.events.append(event)
            return event

        def key_for(item_id: Any, role: str, line: int) -> str:
            if isinstance(item_id, str) and item_id:
                return f"{tid}:{item_id}" if is_child else item_id
            # No id in older rollouts: position within the turn survives archiving and compression.
            slot = f"{turn or 'line'}:{role}"
            counters[slot] = counters.get(slot, 0) + 1
            return f"{tid}:{slot}:{counters[slot]}" if turn else f"{tid}:line:{stream.cursor.generation}:{line}"

        for line_no, rec in stream:
            if stream.was_reset and not first:
                turn, cwd, out.forked_from, first = None, None, None, True
            rtype = rec.get("type")
            payload = rec.get("payload") if isinstance(rec.get("payload"), dict) else {}
            ts = normalize_timestamp(rec.get("timestamp"))
            after_agent, agent_next = agent_next, False

            if rtype == "session_meta":
                mid = str(payload.get("id") or payload.get("session_id") or "")
                if not out.meta and (mid.lower() == tid.lower() or not mid):
                    out.meta = payload
                    origin = payload.get("forked_from_id")
                    if isinstance(origin, str) and origin and origin != tid and not payload.get("parent_thread_id"):
                        out.forked_from = origin
                if isinstance(payload.get("cwd"), str) and mid.lower() == tid.lower():
                    cwd = payload["cwd"]
                continue
            if rtype == "turn_context":
                if isinstance(payload.get("cwd"), str):
                    cwd = payload["cwd"]
                    if cwd not in out.cwds:
                        out.cwds.append(cwd)
                if payload.get("turn_id") and str(payload["turn_id"]) != turn:
                    finish(True)
                    turn, turn_start, turn_open = str(payload["turn_id"]), stream.record_start, True
                continue
            if rtype == "inter_agent_communication_metadata":
                agent_next = True
                continue
            if rtype == "compacted":
                # ``replacement_history`` repeats earlier turns and must never be counted again.
                emit(
                    RawEvent(
                        key_for(None, "compacted", line_no),
                        tid,
                        0,
                        "system_notification",
                        turn_key=turn,
                        text="[context compacted]",
                        flags=["context_compacted"],
                        created_at=ts,
                        cwd=cwd,
                    )
                )
                continue
            if rtype == "event_msg":
                kind = payload.get("type")
                if kind == "task_started":
                    finish(True)
                    turn = str(payload.get("turn_id") or f"line-{stream.cursor.generation}-{line_no}")
                    turn_start, turn_open = stream.record_start, True
                    attr = (
                        payload.get("turn_attribution")
                        if isinstance(payload.get("turn_attribution"), dict)
                        else payload
                    )
                    agent_turn = attr.get("turn_trigger") in _AGENT_TRIGGERS or bool(attr.get("initiating_agent_path"))
                elif kind in ("task_complete", "turn_aborted"):
                    finish(kind == "task_complete")
                    turn_open = agent_turn = False
                elif kind == "item_completed":
                    self._completed_item(payload.get("item"), turn, ts, cwd, out, tid)
                continue
            if rtype != "response_item":
                continue

            ptype = payload.get("type")
            passthrough = payload.get("internal_chat_message_metadata_passthrough")
            item_turn = passthrough.get("turn_id") if isinstance(passthrough, dict) else None
            turn_key = str(item_turn) if item_turn else turn
            meta = rec.get("metadata") if isinstance(rec.get("metadata"), dict) else {}
            turn_ms = _uuid7_ms(turn_key)
            inherited = bool(meta.get("inherited_user_message")) or (
                (out.forked_from is not None or is_child)
                and turn_ms is not None
                and created_ms is not None
                and turn_ms < created_ms
            )
            if is_child and inherited:
                continue  # the parent's own history replayed into the child's context
            item_id = payload.get("item_id") or payload.get("id")
            base: dict[str, Any] = {
                "local_stream_key": tid,
                "ordinal": 0,
                "turn_key": turn_key,
                "provider_turn_id": turn_key,
                "created_at": ts,
                "cwd": cwd,
                "is_inherited": inherited,
            }
            if cwd and cwd not in out.cwds:
                out.cwds.append(cwd)

            if ptype == "message":
                role = payload.get("role")
                if role not in ("user", "assistant"):
                    continue
                key = key_for(item_id, str(role), line_no)
                if key in seen:
                    continue
                seen.add(key)
                raw_text = _content_text(payload.get("content"))
                if SELF_OS_SENTINEL in raw_text:
                    continue
                if role == "user":
                    text = strip_wrappers(raw_text)
                    flagged = (
                        {**rec, "_inter_agent_triggered": True} if (agent_turn or after_agent or is_child) else rec
                    )
                    agent = is_agent_authored(raw_text, "codex", flagged)
                    if text:
                        emit(
                            RawEvent(
                                key,
                                type="system_notification" if agent else "user_message",
                                text=text,
                                provider_item_id=item_id,
                                flags=["agent_authored"] if agent else [],
                                **base,
                            )
                        )
                    images = [
                        b
                        for b in payload.get("content") or []
                        if isinstance(b, dict) and b.get("type") == "input_image"
                    ]
                    for i, _ in enumerate(
                        images if (text and not agent) or (not text and not raw_text.strip()) else [], 1
                    ):
                        name = f"embedded-{i}.png"
                        rid = f"{key}:embedded:{i}"
                        out.attachments[rid] = RawAttachmentRef(
                            rid, name, mime="image/png", message_key=key, recorded_at=ts
                        )
                        emit(
                            RawEvent(
                                rid,
                                type="attachment",
                                flags=["embedded_original"],
                                file_ref={
                                    "ref_id": rid,
                                    "display_name": name,
                                    "mime": "image/png",
                                    "availability": "embedded",
                                },
                                **base,
                            )
                        )
                    continue
                text = raw_text.strip()
                if not text:
                    continue
                phase = payload.get("phase")
                event = RawEvent(
                    key,
                    type="assistant_final" if phase == "final_answer" else "assistant_progress",
                    text=text,
                    provider_item_id=item_id,
                    flags=[] if phase else ["phase_absent"],
                    **base,
                )
                last_text, tool_after_text = emit(event), False
            elif ptype == "agent_message":
                text = strip_wrappers(_content_text(payload.get("content")))
                if text and SELF_OS_SENTINEL not in text and not is_child:
                    emit(
                        RawEvent(
                            key_for(item_id, "agent", line_no),
                            type="system_notification",
                            text=text,
                            provider_item_id=item_id,
                            flags=["agent_authored"],
                            **base,
                        )
                    )
            elif ptype in ("function_call", "custom_tool_call", "local_shell_call"):
                tool_after_text = True
                self._tool(payload, key_for(item_id, "tool", line_no), base, emit, tool_events, out)
            elif ptype in ("function_call_output", "custom_tool_call_output", "local_shell_call_output"):
                # Raw output never leaves the machine; only a machine-readable failure marker is kept.
                event = tool_events.get(str(payload.get("call_id") or ""))
                output = payload.get("output")
                if event is not None and isinstance(output, dict) and output.get("success") is False:
                    event.flags = ["status:failed"]

        finish(not turn_open)
        for event in out.events:
            if "phase_absent" in event.flags:
                event.flags = [f for f in event.flags if f != "phase_absent"]
        out.open_turn = turn_open
        out.cursor = stream.cursor_at(turn_start if turn_open else None)
        eof = list(stream.position)
        out.cursor.extra.update(
            turn_key=turn, cwd=cwd, forked_from=out.forked_from, changed=eof != saved["eof"], eof=eof
        )
        if not out.cwds and cwd:
            out.cwds.append(cwd)
        out.warnings.extend(stream.warnings)
        out.completeness = stream.completeness
        return out

    @staticmethod
    def _file_change(path: str, key: str | None, ts: str, cwd: str | None, out: _Thread) -> None:
        absolute = path if os.path.isabs(path) or not cwd else os.path.normpath(os.path.join(cwd, path))
        if not os.path.isabs(absolute):
            return
        ref_id = f"fc:{absolute}"
        out.attachments[ref_id] = RawAttachmentRef(
            ref_id,
            absolute.replace("\\", "/").rsplit("/", 1)[-1],
            local_path=absolute,
            logical_path_hint=logical_hint(absolute, cwd),
            message_key=key,
            recorded_at=ts,
            origin="file_change",
        )

    def _completed_item(self, item: Any, turn: str | None, ts: str, cwd: str | None, out: _Thread, tid: str) -> None:
        """Structured client-side items: applied file changes and spawned agents."""
        if not isinstance(item, dict):
            return
        if item.get("type") == "FileChange" and item.get("status") in (None, "completed"):
            changes = item.get("changes")
            paths = (
                list(changes)
                if isinstance(changes, dict)
                else [str(c.get("path")) for c in changes or [] if isinstance(c, dict) and c.get("path")]
            )
            for path in paths:
                detail = changes.get(path) if isinstance(changes, dict) else None
                if isinstance(detail, dict) and detail.get("type") == "delete":
                    continue
                self._file_change(str(path), str(item.get("id") or ""), ts, cwd, out)
        elif item.get("type") == "SubAgentActivity" and item.get("agent_thread_id"):
            child = str(item["agent_thread_id"])
            if child != tid and child not in {c for c, _, _ in out.spawned}:
                anchor = next((e.source_event_key for e in reversed(out.events) if e.type == "tool_summary"), "")
                out.spawned.append((child, anchor, turn))

    def _tool(
        self,
        payload: dict[str, Any],
        key: str,
        base: dict[str, Any],
        emit: Any,
        tool_events: dict[str, RawEvent],
        out: _Thread,
    ) -> None:
        name = str(payload.get("name") or ("local_shell" if payload.get("type") == "local_shell_call" else ""))
        raw = payload.get("arguments") or payload.get("input") or payload.get("action") or ""
        args: Any = raw
        if isinstance(raw, str) and raw.lstrip().startswith("{"):
            try:
                args = json.loads(raw)
            except ValueError:
                args = raw
        cwd = base["cwd"]
        paths = tool_paths_from_args(args)
        program = ""
        if isinstance(args, dict):
            command = args.get("cmd") or args.get("command") or ""
            command = " ".join(map(str, command)) if isinstance(command, list) else str(command)
            m = re.match(r"\s*(?:(?:ba|z)?sh\s+-l?c\s+)?[\"']?(?:[A-Za-z_]\w*=\S*\s+)*([\w./-]+)", command)
            program = m.group(1) if m else ""
        patch_source = raw if isinstance(raw, str) else json.dumps(raw)
        patched = [a or b for a, b in _PATCH_FILE_RE.findall(patch_source.replace("\\n", "\n"))]
        paths.extend(p for p in patched if p not in paths)
        if isinstance(args, str) and not patched:
            # Code-mode tools receive a script; take path-looking string literals for the sensitivity check.
            paths.extend(dict.fromkeys(re.findall(r"[\"'`]((?:[~.\w-]*/)+[\w.@-]+|\.env[\w.]*)[\"'`]", args)[:100]))
        if patched:
            names = [display_path(p, cwd) for p in patched]
            text = f"{name or 'apply_patch'}: {', '.join(names[:5])}" + (
                f" and {len(names) - 5} more ({len(names)} files)" if len(names) > 5 else ""
            )
        elif name in _SHELL_TOOLS and program:
            text = f"{name}: {display_path(program, None)}"
        else:
            text = name or "tool"
        event = emit(
            RawEvent(
                key,
                type="tool_summary",
                text=text,
                provider_item_id=payload.get("call_id") or payload.get("id"),
                tool_name=name or None,
                tool_paths=paths,
                cited_thread_ids=cited_threads_from_tool(name, args, paths),
                **base,
            )
        )
        tool_events[str(payload.get("call_id") or "")] = event
        if name == "apply_patch" or (patched and "apply_patch" in patch_source):
            for p in patched:
                self._file_change(p, key, base["created_at"], cwd, out)

    # ------------------------------------------------------ degraded fallback

    def _from_history(self, tid: str, *, is_child: bool) -> _Thread | None:
        """Recover visible turns from Codex's own projection. Always ``partial``: coverage cannot be proven."""
        path = self.codex_home / "thread_history_1.sqlite"
        if not path.is_file():
            return None
        out = _Thread(completeness="partial")

        def reader(conn: sqlite3.Connection) -> tuple[dict[str, str], list[Any]]:
            if not {"thread_id", "turn_id", "rollout_ordinal", "status"} <= table_columns(conn, "thread_turns") or not {
                "thread_id",
                "turn_id",
                "item_id",
                "rollout_ordinal",
                "created_at_ms",
                "item_json",
                "item_type",
            } <= table_columns(conn, "thread_items"):
                raise SourceFormatError("thread_history_1.sqlite schema is not supported")
            turns = {
                str(r["turn_id"]): str(r["status"])
                for r in conn.execute("SELECT turn_id, status FROM thread_turns WHERE thread_id=?", (tid,))
            }
            rows = conn.execute(
                "SELECT turn_id, item_id, created_at_ms, item_type, item_json FROM thread_items WHERE thread_id=?"
                " AND item_type IN ('userMessage','agentMessage','fileChange') ORDER BY rollout_ordinal",
                (tid,),
            ).fetchall()
            return turns, rows

        try:
            turns, rows = read_sqlite_readonly(path, reader)
        except (SourceFormatError, sqlite3.Error):
            return None
        last: dict[str, RawEvent] = {}
        for i, row in enumerate(rows, 1):
            try:
                item = json.loads(row["item_json"])
            except ValueError:
                out.warnings.append("corrupt_history_item")
                continue
            turn, ts = str(row["turn_id"]), normalize_timestamp(row["created_at_ms"])
            # Projection item ids ("item-1") repeat per turn and differ from rollout ids, so qualify them.
            item_id = str(row["item_id"])
            strong = item_id.startswith("msg_")
            key = item_id if strong and not is_child else f"{tid}:{turn}:{item_id}"
            base: dict[str, Any] = {
                "local_stream_key": tid,
                "ordinal": i,
                "turn_key": turn,
                "provider_turn_id": turn,
                "provider_item_id": item_id if strong else None,
                "created_at": ts,
            }
            if row["item_type"] == "userMessage":
                raw_text = _content_text(item.get("content"))
                text = strip_wrappers(raw_text)
                if not text or SELF_OS_SENTINEL in raw_text:
                    continue
                agent = is_child or is_agent_authored(raw_text, "codex", None)
                out.events.append(
                    RawEvent(
                        key,
                        type="system_notification" if agent else "user_message",
                        text=text,
                        flags=["agent_authored"] if agent else [],
                        **base,
                    )
                )
            elif row["item_type"] == "agentMessage":
                text = str(item.get("text") or "").strip()
                if not text or SELF_OS_SENTINEL in text:
                    continue
                phase = item.get("phase")
                event = RawEvent(
                    key, type="assistant_final" if phase == "final_answer" else "assistant_progress", text=text, **base
                )
                out.events.append(event)
                if not phase and turns.get(turn) == "completed":
                    last[turn] = event
            else:
                for change in item.get("changes") or []:
                    if isinstance(change, dict) and change.get("path"):
                        self._file_change(str(change["path"]), key, ts, None, out)
        for event in last.values():
            event.type = "assistant_final"
            event.flags = [*event.flags, "inferred"]
        return out if out.events else None

    # ----------------------------------------------------------- resolve_file

    def resolve_file(self, file_ref: RawAttachmentRef) -> ResolvedFile:
        return resolve_local_file(file_ref)


__all__ = ["CodexAdapter", "default_codex_home", "is_auto_created_dir", "surface_for"]
