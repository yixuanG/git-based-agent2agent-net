"""Claude Code CLI / Desktop (Code) adapter over ``<CLAUDE_CONFIG_DIR>/projects/<encoded-cwd>/<sid>.jsonl``.

CLI, Desktop and T3 append to the same session file, so one session is one :class:`SourceRef` no matter which clients
touched it; the writing client is recorded per event (``source_surface``). Desktop ``local_*.json`` files only enrich
titles and flags - they never create another source.

Event ids: user records use ``uuid``; assistant text uses ``<message.id>:text:<n>`` as ``provider_item_id``, which is
exactly what T3 stores in ``nativeItemRef.nativeId``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from team_git.adapters.base import (
    ADAPTER_VERSION,
    JsonlStream,
    cited_threads_from_tool,
    display_path,
    is_within,
    logical_hint,
    normalize_timestamp,
    parse_epoch,
    resolve_local_file,
    store_id_for,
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

_PEEK_BYTES = 256 * 1024
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
_FILE_TOOLS = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})
_AGENT_TOOLS = frozenset({"Agent", "Task"})
# Tools whose *action and file name* may be summarized; everything else is reported by name only.
_PATH_TOOLS = frozenset({"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "LS", "Glob", "Grep"})
_SHELL_TOOLS = frozenset({"Bash", "PowerShell", "Shell"})
SELF_OS_SENTINEL = "⟦self-os⟧"

_SURFACES = {
    "cli": "claude_cli",
    "sdk-cli": "claude_cli",
    "claude-desktop": "claude_desktop",
    "claude-desktop-3p": "claude_desktop",
    "t3-code": "t3",
    "claude-vscode": "claude_ide",
    "claude-jetbrains": "claude_ide",
}


def surface_for(entrypoint: Any) -> str:
    """Map a record's ``entrypoint`` to a surface; unknown clients stay recognizable instead of being mislabeled."""
    if not isinstance(entrypoint, str) or not entrypoint:
        return ""
    known = _SURFACES.get(entrypoint)
    if known:
        return known
    if entrypoint.startswith("claude-desktop"):
        return "claude_desktop"
    return "claude_" + (re.sub(r"[^a-z0-9]+", "_", entrypoint.lower()).strip("_") or "unknown")


def default_config_dir() -> Path:
    value = os.environ.get("CLAUDE_CONFIG_DIR")
    return Path(value).expanduser() if value else Path.home() / ".claude"


def default_desktop_dirs() -> list[Path]:
    """Claude Desktop data roots (macOS, Windows, Windows MSIX package, Linux)."""
    if sys.platform == "darwin":
        return [Path.home() / "Library" / "Application Support" / "Claude"]
    if os.name == "nt":
        roots = [Path(os.environ["APPDATA"]) / "Claude"] if os.environ.get("APPDATA") else []
        if local := os.environ.get("LOCALAPPDATA"):
            roots += sorted((Path(local) / "Packages").glob("Claude_*/LocalCache/Roaming/Claude"))
        return roots
    return [Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "Claude"]


@dataclass
class _Turn:
    key: str
    start: Any = None  # reader mark just before the turn's first record
    last_text: RawEvent | None = None
    tool_after_text: bool = False
    explicit_end: bool = False


@dataclass
class _FileState:
    """Facts collected while parsing one transcript file."""

    events: list[RawEvent] = field(default_factory=list)
    attachments: dict[str, RawAttachmentRef] = field(default_factory=dict)
    cwds: list[str] = field(default_factory=list)
    surfaces: list[str] = field(default_factory=list)
    parents: dict[str, str | None] = field(default_factory=dict)
    agent_calls: dict[str, dict[str, Any]] = field(default_factory=dict)  # tool_use_id -> call facts
    agent_results: dict[str, str] = field(default_factory=dict)  # agentId -> tool_use_id
    forked_from: dict[str, Any] | None = None
    title: str = ""
    unverified: bool = False
    cited: list[str] = field(default_factory=list)  # citations with no event to carry them
    file_edits: dict[str, list[tuple[str, RawAttachmentRef]]] = field(
        default_factory=dict
    )  # ref_id -> [(tool_use_id, ref)]
    warnings: list[str] = field(default_factory=list)
    completeness: str = "complete"
    cursor: AdapterCursor | None = None
    open_turn: bool = False


def _blocks(content: Any) -> list[dict[str, Any]]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}]
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


class ClaudeCodeAdapter:
    kind = "claude_code"
    version = ADAPTER_VERSION

    def __init__(
        self,
        config_dir: Path | str | None = None,
        *,
        desktop_dirs: Iterable[Path | str] | None = None,
        environment: str = "local",
    ) -> None:
        self.config_dir = Path(config_dir).expanduser() if config_dir else default_config_dir()
        self.environment = environment
        self._desktop_dirs = [Path(d).expanduser() for d in desktop_dirs] if desktop_dirs is not None else None
        self.store_id = store_id_for(self.config_dir)

    @property
    def projects_dir(self) -> Path:
        return self.config_dir / "projects"

    # ------------------------------------------------------------------ probe

    def probe(self) -> ProbeResult:
        roots = [str(self.config_dir)]
        if not self.projects_dir.is_dir():
            return ProbeResult(self.kind, self.version, "unsupported", roots, error="projects directory not found")
        try:
            next(os.scandir(self.projects_dir), None)
        except OSError as exc:
            return ProbeResult(self.kind, self.version, "degraded", roots, error=type(exc).__name__)
        return ProbeResult(self.kind, self.version, "healthy", roots, schema_version="jsonl")

    # --------------------------------------------------------------- discover

    def _desktop_index(self) -> dict[str, dict[str, Any]]:
        """``cliSessionId -> metadata`` from every ``local_*.json`` pointer (newest activity wins)."""
        index: dict[str, dict[str, Any]] = {}
        for root in self._desktop_dirs if self._desktop_dirs is not None else default_desktop_dirs():
            for path in sorted(root.glob("claude-code-sessions/*/*/local_*.json")):
                try:
                    data = json.loads(path.read_bytes())
                except (OSError, ValueError):
                    continue
                sid = data.get("cliSessionId") if isinstance(data, dict) else None
                if not isinstance(sid, str) or not sid:
                    continue
                prior = data.get("priorCliSessionIds")
                item = {
                    "title": str(data.get("title") or ""),
                    "cwd": data.get("cwd") if isinstance(data.get("cwd"), str) else None,
                    "is_archived": bool(data.get("isArchived")),
                    "last_activity_at": normalize_timestamp(data.get("lastActivityAt")),
                    "prior_cli_session_ids": [str(x) for x in prior] if isinstance(prior, list) else [],
                }
                old = index.get(sid)
                if old is None or item["last_activity_at"] >= old["last_activity_at"]:
                    index[sid] = item
        return index

    def _session_files(self) -> dict[str, list[Path]]:
        sessions: dict[str, list[Path]] = {}
        if self.projects_dir.is_dir():
            for path in self.projects_dir.glob("*/*.jsonl"):
                if path.is_file() and not path.is_symlink():
                    sessions.setdefault(path.stem, []).append(path)
        for paths in sessions.values():
            paths.sort(key=lambda p: (p.stat().st_mtime, p.stat().st_size), reverse=True)
        return sessions

    @staticmethod
    def _peek(path: Path) -> dict[str, Any]:
        """Read session facts from the head and tail of a transcript without parsing conversation content."""
        size = path.stat().st_size
        with path.open("rb") as fh:
            blob = fh.read(_PEEK_BYTES)
            if size > _PEEK_BYTES:
                fh.seek(max(_PEEK_BYTES, size - _PEEK_BYTES))
                blob += b"\n" + fh.read(_PEEK_BYTES)
        facts: dict[str, Any] = {"cwds": [], "entrypoints": [], "title": "", "has_dialogue": False, "forked": None}
        for line in blob.split(b"\n"):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if not isinstance(rec, dict):
                continue
            for key, target in (("cwd", "cwds"), ("entrypoint", "entrypoints")):
                value = rec.get(key)
                if isinstance(value, str) and value and value not in facts[target]:
                    facts[target].append(value)
            if rec.get("type") in ("user", "assistant"):
                facts["has_dialogue"] = True
            if rec.get("type") == "custom-title" and isinstance(rec.get("customTitle"), str):
                facts["title"] = rec["customTitle"]
            origin = rec.get("forkedFrom")
            if facts["forked"] is None and isinstance(origin, dict) and origin.get("sessionId"):
                facts["forked"] = str(origin["sessionId"])
        return facts

    def discover(self, scope: DiscoveryScope) -> Iterator[SourceRef]:
        since = parse_epoch(scope.since_iso or "")
        desktop = self._desktop_index()
        for sid, paths in sorted(self._session_files().items()):
            path = paths[0]
            try:
                mtime = path.stat().st_mtime
                if since is not None and mtime < since:
                    continue
                facts = self._peek(path)
            except OSError:
                continue
            if not facts["has_dialogue"]:
                continue
            meta = desktop.get(sid)
            cwd = facts["cwds"][0] if facts["cwds"] else (meta or {}).get("cwd")
            attributed = any(is_within(c, scope.allowed_roots) for c in facts["cwds"] or [cwd])
            if scope.allowed_roots and not attributed and not scope.include_unattributed:
                continue
            surfaces = list(dict.fromkeys(s for s in map(surface_for, facts["entrypoints"]) if s))
            native = [s for s in surfaces if s != "t3"]
            yield SourceRef(
                adapter=self.kind,
                environment=self.environment,
                store_id=self.store_id,
                native_id=sid,
                title=facts["title"] or (meta or {}).get("title") or "",
                cwd=cwd,
                surface=native[-1] if native else (surfaces[-1] if surfaces else "claude_cli"),
                updated_at=normalize_timestamp(mtime),
                originator=facts["entrypoints"][-1] if facts["entrypoints"] else None,
                file_path=str(path),
                metadata={
                    "surfaces": surfaces,
                    "cwds": facts["cwds"],
                    "attributed": attributed,
                    "forked_from_session_id": facts["forked"],
                    "duplicate_files": [str(p) for p in paths[1:]],
                    "desktop": meta,
                },
            )

    # ------------------------------------------------------------- read_delta

    def _locate(self, ref: SourceRef) -> Path | None:
        if not re.fullmatch(r"[\w.-]+", ref.native_id):
            return None
        hits = [p for p in self.projects_dir.glob(f"*/{ref.native_id}.jsonl") if p.is_file() and not p.is_symlink()]
        if ref.file_path and Path(ref.file_path) in hits:
            return Path(ref.file_path)
        return max(hits, key=lambda p: p.stat().st_mtime) if hits else None

    def read_delta(self, ref: SourceRef, cursor: AdapterCursor | None) -> SourceBatch:
        """Read new events. Pass ``cursor=None`` for the complete session.

        A turn that is still open is re-read by the next call, so an event may be delivered again with a better
        classification (progress vs. final); ``source_event_key`` is stable.
        """
        batch = SourceBatch(ref=ref, adapter_version=self.version, surface=ref.surface)
        path = self._locate(ref)
        if path is None:
            batch.source_unavailable = True
            batch.completeness = "partial"
            batch.next_cursor = cursor
            batch.parse_warnings.append("source_unavailable: session file is missing")
            return batch

        start = cursor if cursor is not None else AdapterCursor(source_key=ref.source_key)
        sub_cursors: dict[str, Any] = dict(start.extra.get("subagents") or {})
        try:
            main = self._parse(path, start, stream_key=ref.native_id, sidechain=False)
        except OSError as exc:  # moved or deleted between discovery and reading
            batch.source_unavailable = True
            batch.completeness = "partial"
            batch.next_cursor = cursor
            batch.parse_warnings.append(f"source_unavailable: {type(exc).__name__}")
            return batch
        agents: dict[str, _FileState] = {}
        next_subs: dict[str, Any] = {}
        sub_root = path.parent / path.stem / "subagents"
        metas: dict[str, dict[str, Any]] = {}
        missing: list[str] = []
        for agent_path in sorted(sub_root.rglob("agent-*.jsonl")) if sub_root.is_dir() else []:
            agent_id = agent_path.stem.removeprefix("agent-")
            # Compaction / side-question helpers replay the main conversation; they are not delegated work.
            if agent_path.is_symlink() or agent_id.startswith(("acompact", "aside_question", "aprompt_suggestion")):
                continue
            key = f"agent-{agent_id}"
            raw = sub_cursors.get(key)
            sub_cursor = (
                AdapterCursor(**raw) if isinstance(raw, dict) else AdapterCursor(source_key=f"{ref.source_key}{key}")
            )
            try:
                agents[key] = self._parse(agent_path, sub_cursor, stream_key=key, sidechain=True)
            except OSError as exc:
                batch.completeness = "partial"
                missing.append(f"{key}: subagent transcript unavailable ({type(exc).__name__})")
                continue
            next_subs[key] = asdict(agents[key].cursor) if agents[key].cursor else raw
            try:
                meta = json.loads(agent_path.with_suffix(".meta.json").read_bytes())
                metas[key] = meta if isinstance(meta, dict) else {}
            except (OSError, ValueError):
                metas[key] = {}

        surfaces = list(dict.fromkeys(s for f in (main, *agents.values()) for s in f.surfaces))
        native = [s for s in surfaces if s != "t3"]
        batch.surface = ref.surface or (native[-1] if native else (surfaces[-1] if surfaces else "claude_cli"))
        batch.cwds_observed = list(dict.fromkeys(c for f in (main, *agents.values()) for c in f.cwds))
        batch.events = list(main.events)
        batch.attachments = list(main.attachments.values())
        batch.forked_from_native = main.forked_from
        batch.has_unverified_origin = main.unverified or any(a.unverified for a in agents.values())
        batch.parse_warnings = [*main.warnings, *missing]
        provider = {
            "kind": "native_session",
            "driver": "claudeAgent",
            "native_id": ref.native_id,
            "store_id": self.store_id,
            "strength": "strong",
            "surfaces": surfaces,
        }
        batch.streams.append(
            RawStream(
                ref.native_id,
                "main",
                title=main.title or ref.title,
                cwd=ref.cwd or next(iter(main.cwds), None),
                status="running" if main.open_turn else "completed",
                provider_refs=[provider],
            )
        )

        calls: dict[str, tuple[str, dict[str, Any]]] = {}
        results: dict[str, str] = {}
        for stream_key, state in ((ref.native_id, main), *agents.items()):
            for tool_id, call in state.agent_calls.items():
                calls[tool_id] = (stream_key, call)
            results.update(state.agent_results)
        linked: set[str] = set()
        for key, state in agents.items():
            agent_id = key.removeprefix("agent-")
            tool_id = str(metas[key].get("toolUseId") or results.get(agent_id) or "")
            parent, call = calls.get(tool_id, (ref.native_id, {}))
            title = str(call.get("title") or metas[key].get("description") or "")
            batch.streams.append(
                RawStream(
                    key,
                    "subagent",
                    parent_local_key=parent,
                    anchor_source_event_key=call.get("event_key"),
                    status=call.get("status") or ("running" if state.open_turn else "completed"),
                    title=title,
                    cwd=next(iter(state.cwds), None),
                    flags=[] if call else ["lineage_only"],
                    provider_refs=[
                        {
                            "kind": "native_agent",
                            "driver": "claudeAgent",
                            "native_id": agent_id,
                            "parent_native_id": ref.native_id,
                            "store_id": self.store_id,
                        }
                    ],
                )
            )
            batch.events.extend(state.events)
            batch.attachments.extend(state.attachments.values())
            batch.parse_warnings.extend(f"{key}: {w}" for w in state.warnings)
            batch.tasks.append(
                RawTask(
                    local_task_key=tool_id or key,
                    parent_local_stream_key=parent,
                    turn_key=call.get("turn_key"),
                    child_local_stream_key=key,
                    status=call.get("status") or "completed",
                    title=title or None,
                )
            )
            linked.add(tool_id)
        for tool_id, (stream_key, call) in calls.items():
            if tool_id not in linked:  # the child transcript is gone or not written yet: show the task, invent nothing
                batch.tasks.append(
                    RawTask(
                        tool_id,
                        stream_key,
                        call.get("turn_key"),
                        None,
                        status=call.get("status") or "completed",
                        title=call.get("title"),
                    )
                )

        batch.provider_bindings = [
            provider,
            {
                "kind": "event_parents",
                "driver": "claudeAgent",
                "parents": {k: v for f in (main, *agents.values()) for k, v in f.parents.items()},
            },
        ]
        batch.provider_bindings += [
            {"kind": "cited_thread", "thread_id": sid, "via": ["claude_transcript"], "restricted": False}
            for sid in dict.fromkeys(c for f in (main, *agents.values()) for c in f.cited)
        ]
        if any(f.completeness != "complete" for f in (main, *agents.values())):
            batch.completeness = "partial"
        nxt = main.cursor or start
        nxt.source_key = ref.source_key
        nxt.extra["subagents"] = {**sub_cursors, **next_subs}
        nxt.extra["changed"] = bool(nxt.extra.get("changed")) or any(
            isinstance(c, dict) and c["extra"].get("changed") for c in next_subs.values()
        )
        batch.next_cursor = nxt
        return batch

    def _parse(self, path: Path, cursor: AdapterCursor, *, stream_key: str, sidechain: bool) -> _FileState:
        out = _FileState()
        stream = JsonlStream(path, cursor)
        # Subagent cursors live in the main cursor and must not be mistaken for reader state.
        stream.cursor.extra.pop("subagents", None)
        seen: set[str] = set()
        text_index: dict[str, int] = {}
        pending_cites: list[str] = []
        tool_events: dict[str, RawEvent] = {}
        tool_files: dict[str, list[str]] = {}
        turn: _Turn | None = None
        ordinal = 0

        def finish(t: _Turn | None) -> None:
            """The last assistant text of a turn is the final answer unless more tool work followed it."""
            if t is None or t.last_text is None or t.tool_after_text or t.explicit_end:
                return
            t.last_text.type = "assistant_final"
            t.last_text.flags = [*t.last_text.flags, "inferred"]

        def emit(event: RawEvent) -> RawEvent:
            nonlocal ordinal, pending_cites
            ordinal += 1
            event.ordinal = ordinal
            if pending_cites:
                event.cited_thread_ids = list(dict.fromkeys([*event.cited_thread_ids, *pending_cites]))
                pending_cites = []
            out.events.append(event)
            return event

        for line_no, rec in stream:
            here = stream.record_start
            rtype = rec.get("type")
            if rtype == "custom-title" and isinstance(rec.get("customTitle"), str):
                out.title = rec["customTitle"]
                continue
            if rtype == "derived-from":
                sessions = rec.get("sessions")
                # An empty or malformed list still says "derived", just not from what: unverifiable.
                for item in sessions if isinstance(sessions, list) and sessions else [None]:
                    sid = item.get("id") if isinstance(item, dict) else None
                    if isinstance(sid, str) and sid:
                        if sid != path.stem:
                            pending_cites.append(sid)
                    else:
                        out.unverified = True
                continue
            if rtype not in ("user", "assistant", "system"):
                continue
            uid = rec.get("uuid")
            if isinstance(uid, str) and uid:
                if uid in seen:
                    continue
                seen.add(uid)
                parent_uuid = rec.get("parentUuid") or rec.get("logicalParentUuid")
                out.parents[uid] = parent_uuid if isinstance(parent_uuid, str) else None
            else:
                uid = f"line:{stream.cursor.generation}:{line_no}"
            if bool(rec.get("isSidechain")) and not sidechain:
                continue  # legacy inline sidechains carry no agent id and duplicate the subagent files

            cwd = rec.get("cwd") if isinstance(rec.get("cwd"), str) else None
            if cwd and cwd not in out.cwds:
                out.cwds.append(cwd)
            surface = surface_for(rec.get("entrypoint"))
            if surface and surface not in out.surfaces:
                out.surfaces.append(surface)
            origin = rec.get("forkedFrom")
            inherited = isinstance(origin, dict) and bool(origin.get("sessionId"))
            if inherited and str(origin["sessionId"]) != path.stem:
                out.forked_from = {
                    "harness": "claude_code",
                    "native_id": str(origin["sessionId"]),
                    "session_id": str(origin["sessionId"]),
                    "message_uuid": origin.get("messageUuid"),
                }
            base: dict[str, Any] = {
                "local_stream_key": stream_key,
                "ordinal": 0,
                "created_at": normalize_timestamp(rec.get("timestamp")),
                "cwd": cwd,
                "source_surface": surface,
                "is_inherited": inherited,
            }
            message = rec.get("message") if isinstance(rec.get("message"), dict) else {}
            blocks = _blocks(message.get("content"))

            if rtype == "system":
                if rec.get("subtype") == "compact_boundary":
                    emit(
                        RawEvent(
                            uid,
                            type="system_notification",
                            text="[context compacted]",
                            flags=["context_compacted"],
                            turn_key=turn.key if turn else None,
                            **base,
                        )
                    )
                continue

            if rtype == "user":
                results = [b for b in blocks if b.get("type") == "tool_result"]
                for b in results:
                    tool_id = str(b.get("tool_use_id") or "")
                    failed = bool(b.get("is_error"))
                    if failed and tool_id in tool_events:
                        tool_events[tool_id].flags = ["status:failed"]
                    if failed:
                        for key in tool_files.get(tool_id, []):
                            # Forget this edit only; an earlier successful edit of the same file still counts.
                            out.file_edits[key] = [x for x in out.file_edits[key] if x[0] != tool_id]
                            if out.file_edits[key]:
                                out.attachments[key] = out.file_edits[key][-1][1]
                            else:
                                out.attachments.pop(key, None)
                    if tool_id in out.agent_calls:
                        out.agent_calls[tool_id]["status"] = "failed" if failed else "completed"
                    result = rec.get("toolUseResult")
                    if isinstance(result, dict) and result.get("agentId"):
                        out.agent_results[str(result["agentId"])] = tool_id
                if results or rec.get("isMeta") or rec.get("isCompactSummary") or rec.get("isVisibleInTranscriptOnly"):
                    continue
                raw_text = "\n".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text")
                if SELF_OS_SENTINEL in raw_text:
                    continue
                media = [b for b in blocks if b.get("type") in ("image", "document")]
                text = strip_wrappers(raw_text)
                if not text and not media:
                    continue
                sender = rec.get("origin") if isinstance(rec.get("origin"), dict) else {}
                if sender.get("kind") == "peer":
                    source = str(sender.get("from") or "")
                    ids = _UUID_RE.findall(source)
                    pending_cites.extend(ids)
                    out.unverified = out.unverified or not ids
                key = str(rec.get("turnPromptId") or rec.get("promptId") or uid)
                if turn is None or turn.key != key:
                    finish(turn)
                    turn = _Turn(key, start=here)
                else:  # a queued prompt inside the same native turn: what was answered so far stays answered
                    finish(turn)
                    turn.last_text, turn.tool_after_text, turn.explicit_end = None, False, False
                agent = sidechain or is_agent_authored(raw_text, "claude", rec)
                if text:
                    emit(
                        RawEvent(
                            uid,
                            type="system_notification" if agent else "user_message",
                            text=text,
                            turn_key=turn.key,
                            provider_turn_id=rec.get("turnPromptId") or rec.get("promptId"),
                            provider_item_id=uid,
                            flags=["agent_authored"] if agent else [],
                            **base,
                        )
                    )
                for i, b in enumerate(media, 1):
                    self._embedded(b, i, uid, turn.key, base, emit, out)
                continue

            # assistant
            if turn is None:
                # Resumed in the middle of a turn, or the transcript starts with an assistant record.
                turn = _Turn(str(cursor.extra.get("turn_key") or uid), start=here)
            mid = str(message.get("id") or uid)
            if rec.get("isApiErrorMessage") or message.get("model") == "<synthetic>":
                text = "\n".join(str(b.get("text") or "") for b in blocks if b.get("type") == "text").strip()
                if text and text != "No response requested.":
                    emit(
                        RawEvent(
                            uid,
                            type="system_notification",
                            text=text,
                            flags=["unclassified", "client_notice"],
                            turn_key=turn.key,
                            **base,
                        )
                    )
                continue
            stop = message.get("stop_reason")
            n_block = 0
            for b in blocks:
                kind = b.get("type")
                if kind == "text":
                    index = text_index.get(mid, 0)
                    text_index[mid] = index + 1
                    text = str(b.get("text") or "").strip()
                    if not text or SELF_OS_SENTINEL in text:
                        continue
                    if turn.last_text is not None and turn.last_text.type == "assistant_final":
                        turn.last_text.type = "assistant_progress"  # work continued after an earlier "final" answer
                    turn.explicit_end = False
                    event = emit(
                        RawEvent(
                            f"{uid}:{n_block}" if n_block else uid,
                            type="assistant_progress",
                            text=text,
                            turn_key=turn.key,
                            provider_item_id=f"{mid}:text:{index}",
                            **base,
                        )
                    )
                    n_block += 1
                    if stop in ("end_turn", "stop_sequence"):
                        event.type = "assistant_final"
                        turn.explicit_end = True
                    turn.last_text, turn.tool_after_text = event, False
                elif kind == "tool_use":
                    turn.tool_after_text = True
                    turn.explicit_end = False
                    self._tool(b, uid, n_block, turn.key, base, emit, out, tool_events, tool_files)
                    n_block += 1
            if stop in ("tool_use", "max_tokens") and turn.last_text is not None and not turn.explicit_end:
                turn.tool_after_text = True

        finish(turn)
        if pending_cites:  # citations after the last visible message must still reach the privacy check
            if out.events:
                last = out.events[-1]
                last.cited_thread_ids = list(dict.fromkeys([*last.cited_thread_ids, *pending_cites]))
            else:
                out.cited.extend(dict.fromkeys(pending_cites))
        out.open_turn = turn is not None and not turn.explicit_end
        # An unfinished turn is read again next time so its last message can be reclassified.
        out.cursor = stream.cursor_at(turn.start if turn is not None and out.open_turn else None)
        if turn is not None:
            out.cursor.extra["turn_key"] = turn.key
        eof = list(stream.position)
        out.cursor.extra["changed"] = eof != cursor.extra.get("eof")
        out.cursor.extra["eof"] = eof
        out.warnings.extend(stream.warnings)
        out.completeness = stream.completeness
        return out

    @staticmethod
    def _embedded(
        b: dict[str, Any], i: int, uid: str, turn_key: str, base: dict[str, Any], emit: Any, out: _FileState
    ) -> None:
        """Pasted images/documents live inside the transcript: record a visible gap, do not write a copy anywhere."""
        source = b.get("source") if isinstance(b.get("source"), dict) else {}
        mime = str(source.get("media_type") or "application/octet-stream")
        ext = mime.rsplit("/", 1)[-1].split("+")[0]
        name = str(b.get("title") or f"embedded-{i}.{ext if ext.isalnum() else 'bin'}")
        ref_id = f"{uid}:embedded:{i}"
        out.attachments[ref_id] = RawAttachmentRef(
            ref_id, name, mime=mime, message_key=uid, recorded_at=base["created_at"], origin="attachment"
        )
        emit(
            RawEvent(
                ref_id,
                type="attachment",
                turn_key=turn_key,
                file_ref={"ref_id": ref_id, "display_name": name, "mime": mime, "availability": "embedded"},
                flags=["embedded_original"],
                **base,
            )
        )

    @staticmethod
    def _tool(
        b: dict[str, Any],
        uid: str,
        n_block: int,
        turn_key: str,
        base: dict[str, Any],
        emit: Any,
        out: _FileState,
        tool_events: dict[str, RawEvent],
        tool_files: dict[str, list[str]],
    ) -> None:
        name = str(b.get("name") or "")
        tool_id = str(b.get("id") or f"{uid}:{n_block}")
        args = b.get("input") if isinstance(b.get("input"), dict) else {}
        paths = tool_paths_from_args(args)
        cwd = base["cwd"]
        key = f"{uid}:{n_block}" if n_block else uid
        title = str(args.get("description") or "")[:200]
        if name in _AGENT_TOOLS:
            text = f"{name}: {title}" if title else name
            out.agent_calls[tool_id] = {"title": title, "turn_key": turn_key, "event_key": key, "status": "running"}
        elif name in _PATH_TOOLS and paths:
            text = f"{name}: {display_path(paths[0], cwd)}"
        elif name in _SHELL_TOOLS:
            program = re.match(r"\s*(?:[A-Za-z_]\w*=\S*\s+)*([\w./-]+)", str(args.get("command") or ""))
            text = f"{name}: {display_path(program.group(1), None)}" if program else name
        else:
            text = name or "tool"
        event = emit(
            RawEvent(
                key,
                type="tool_summary",
                text=text,
                turn_key=turn_key,
                provider_item_id=tool_id,
                tool_name=name or None,
                tool_paths=paths,
                cited_thread_ids=cited_threads_from_tool(name, args, paths),
                **base,
            )
        )
        tool_events[tool_id] = event
        if name in _FILE_TOOLS:
            for p in paths[:1]:
                if not os.path.isabs(p):
                    continue
                ref_id = f"fc:{p}"
                out.attachments[ref_id] = RawAttachmentRef(
                    ref_id,
                    p.replace("\\", "/").rsplit("/", 1)[-1],
                    local_path=p,
                    logical_path_hint=logical_hint(p, cwd),
                    message_key=key,
                    recorded_at=base["created_at"],
                    origin="file_change",
                )
                out.file_edits.setdefault(ref_id, []).append((tool_id, out.attachments[ref_id]))
                tool_files.setdefault(tool_id, []).append(ref_id)

    # ----------------------------------------------------------- resolve_file

    def resolve_file(self, file_ref: RawAttachmentRef) -> ResolvedFile:
        return resolve_local_file(file_ref)


__all__ = ["ClaudeCodeAdapter", "default_config_dir", "default_desktop_dirs", "surface_for"]
