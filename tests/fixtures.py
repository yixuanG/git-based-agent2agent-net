"""Synthetic inputs only. All stores are rooted at a caller-supplied temporary path.

The SQLite DDL is frozen from sqlite_schema (tables and unique keys, no data,
search triggers or performance indexes). No imports from the code under test.
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import uuid
import zlib
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import zstandard
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from docx import Document
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

T3_SCHEMA = """
CREATE TABLE orchestration_v2_projection_threads (
    thread_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    title TEXT NOT NULL,
    default_provider TEXT NOT NULL,
    runtime_mode TEXT NOT NULL,
    interaction_mode TEXT NOT NULL,
    active_provider_thread_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    archived_at TEXT,
    deleted_at TEXT,
    payload_json TEXT NOT NULL,
    provider_instance_id TEXT,
    fork_run_ids_json TEXT);
CREATE TABLE orchestration_v2_projection_messages (
    message_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    run_id TEXT,
    node_id TEXT,
    role TEXT NOT NULL,
    streaming INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    search_text TEXT);
CREATE TABLE orchestration_v2_projection_turn_items (
    turn_item_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    run_id TEXT,
    node_id TEXT,
    provider_thread_id TEXT,
    provider_turn_id TEXT,
    parent_item_id TEXT,
    ordinal INTEGER NOT NULL,
    type TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    inline_work_output INTEGER NOT NULL DEFAULT 0);
CREATE TABLE orchestration_v2_projection_subagents (
    subagent_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    run_id TEXT,
    parent_node_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    provider_thread_id TEXT,
    child_thread_id TEXT,
    origin TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    driver TEXT,
    provider_instance_id TEXT,
    completion_delivery_state TEXT);
CREATE TABLE orchestration_v2_projection_provider_threads (
    provider_thread_id TEXT PRIMARY KEY,
    thread_id TEXT,
    owner_node_id TEXT,
    provider TEXT NOT NULL,
    provider_session_id TEXT,
    status TEXT NOT NULL,
    first_run_ordinal INTEGER,
    last_run_ordinal INTEGER,
    updated_at TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    driver TEXT,
    provider_instance_id TEXT);
CREATE TABLE orchestration_v2_projection_runs (
    run_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    provider TEXT NOT NULL,
    provider_thread_id TEXT,
    status TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    completed_at TEXT,
    payload_json TEXT NOT NULL,
    provider_instance_id TEXT);
CREATE UNIQUE INDEX orchestration_v2_projection_runs_thread_ordinal_idx ON orchestration_v2_projection_runs(thread_id, ordinal);
CREATE TABLE projection_projects (
    project_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    workspace_root TEXT NOT NULL,
    scripts_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT,
    default_model_selection_json TEXT,
    default_thread_env_mode TEXT,
    favicon_path TEXT,
    auto_pull INTEGER NOT NULL DEFAULT 0,
    project_icon_json TEXT,
    pinned_at TEXT,
    archived_at TEXT,
    has_custom_title INTEGER NOT NULL DEFAULT 0,
    tracked_folders_json TEXT NOT NULL DEFAULT '[]');
"""

CODEX_SCHEMA = """
CREATE TABLE threads (
    id TEXT PRIMARY KEY,
    rollout_path TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    source TEXT NOT NULL,
    model_provider TEXT NOT NULL,
    cwd TEXT NOT NULL,
    title TEXT NOT NULL,
    sandbox_policy TEXT NOT NULL,
    approval_mode TEXT NOT NULL,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    has_user_event INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    archived_at INTEGER,
    git_sha TEXT,
    git_branch TEXT,
    git_origin_url TEXT,
    cli_version TEXT NOT NULL DEFAULT '',
    first_user_message TEXT NOT NULL DEFAULT '',
    agent_nickname TEXT,
    agent_role TEXT,
    memory_mode TEXT NOT NULL DEFAULT 'enabled',
    model TEXT,
    reasoning_effort TEXT,
    agent_path TEXT,
    created_at_ms INTEGER,
    updated_at_ms INTEGER,
    thread_source TEXT,
    preview TEXT NOT NULL DEFAULT '',
    recency_at INTEGER NOT NULL DEFAULT 0,
    recency_at_ms INTEGER NOT NULL DEFAULT 0,
    history_mode TEXT NOT NULL DEFAULT 'legacy',
    name TEXT,
    is_pinned INTEGER NOT NULL DEFAULT 0,
    thread_section_id TEXT
    REFERENCES thread_sections(id) ON DELETE SET NULL,
    section_position INTEGER,
    section_entered_at_ms INTEGER,
    project_id TEXT
    REFERENCES projects(id) ON DELETE SET NULL,
    originator TEXT,
    daybreak_enabled BOOLEAN,
    creator_user_id TEXT,
    creator_account_id TEXT,
    attached_thread_parent_id TEXT);
CREATE TABLE thread_spawn_edges (
    parent_thread_id TEXT NOT NULL,
    child_thread_id TEXT NOT NULL PRIMARY KEY,
    status TEXT NOT NULL
);
CREATE TABLE "thread_attachments" (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
    attachment_type TEXT NOT NULL,
    identity_key TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE (thread_id, attachment_type, identity_key)
);
"""

EPOCH = datetime(2026, 12, 16, 10, tzinfo=UTC)
PRIVATE_MARKERS = tuple(f"QA_PRIVATE_{i:02d}_END" for i in range(1, 11))
PUBLIC_MARKER = "QA_PUBLIC_11_END"
TEST_SECRET = "QA_SYNTHETIC_ONLY_7c4e82dc"


@contextmanager
def from_t3(service: Any) -> Iterator[Any]:
    """The service as the T3 extension drives it: each of its CLI calls carries ``--include-t3`` (PRD §1.3 #5)."""
    before = service.include_t3
    service.include_t3 = True
    try:
        yield service
    finally:
        service.include_t3 = before


def stamp(seconds: int = 0) -> str:
    return (EPOCH + timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _id(name: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "team-git.test/" + name))


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


@contextmanager
def database(path: Path) -> Iterator[sqlite3.Connection]:
    """Keep open around adapter calls to exercise readers with a live WAL."""
    conn = sqlite3.connect(path)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def _init_db(path: Path, schema: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch(exist_ok=False)
    with database(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.executescript(schema)


class T3Store:
    """Composable T3 graph. IDs are explicit so fixtures can express gaps and cycles."""

    def __init__(self, userdata: Path):
        self.root = userdata
        self.db = userdata / "statev2.sqlite"
        _init_db(self.db, T3_SCHEMA)
        self.attachments = userdata / "attachments"
        self.attachments.mkdir(exist_ok=True)

    def project(self, workspace: Path, project: str = "proj") -> None:
        workspace.mkdir(parents=True, exist_ok=True)
        with database(self.db) as db:
            db.execute(
                "INSERT INTO projection_projects (project_id,title,workspace_root,scripts_json,created_at,updated_at) "
                "VALUES (?,?,?,'[]',?,?)",
                (project, project, str(workspace), stamp(), stamp()),
            )

    def thread(
        self,
        tid: str,
        *,
        project: str = "proj",
        title: str = "",
        parent: str | None = None,
        relation: str = "fork",
        sidechat: bool = False,
        root: str | None = None,
        deleted: bool = False,
        driver: str = "codex",
        **extra: Any,
    ) -> None:
        payload = {"threadId": tid, "projectId": project, "title": title or tid, **extra}
        if parent is not None:
            payload["lineage"] = {
                "rootThreadId": root or parent,
                "parentThreadId": parent,
                "relationshipToParent": relation,
                "sideChat": sidechat,
            }
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_threads
                (thread_id,project_id,title,default_provider,runtime_mode,interaction_mode,
                 created_at,updated_at,deleted_at,payload_json,provider_instance_id)
                VALUES (?,?,?,?,'approval-required','default',?,?,?,?,?)""",
                (
                    tid,
                    project,
                    title or tid,
                    driver,
                    stamp(),
                    stamp(),
                    stamp() if deleted else None,
                    _json(payload),
                    driver,
                ),
            )

    def provider(
        self,
        tid: str,
        native_id: str,
        *,
        driver: str = "codex",
        first: int = 1,
        last: int = 1,
        strength: str = "strong",
        instance: str | None = None,
    ) -> str:
        pid = f"provider-{tid}-{first}"
        ref = {"nativeId": native_id, "driver": driver, "strength": strength, "providerInstanceId": instance or driver}
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_provider_threads
                (provider_thread_id,thread_id,provider,provider_session_id,status,first_run_ordinal,last_run_ordinal,
                 updated_at,payload_json,driver,provider_instance_id) VALUES (?,?,?,?,'active',?,?,?,?,?,?)""",
                (
                    pid,
                    tid,
                    driver,
                    native_id,
                    first,
                    last,
                    stamp(),
                    _json({"nativeThreadRef": ref}),
                    driver,
                    instance or driver,
                ),
            )
            db.execute(
                "UPDATE orchestration_v2_projection_threads SET active_provider_thread_id=? WHERE thread_id=?",
                (pid, tid),
            )
        return pid

    def run(self, tid: str, ordinal: int, *, status: str = "completed", provider_id: str | None = None) -> str:
        rid = f"run-{tid}-{ordinal}"
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_runs
                (run_id,thread_id,ordinal,provider,provider_thread_id,status,requested_at,completed_at,payload_json,provider_instance_id)
                SELECT ?,thread_id,?,default_provider,?,?,?,?,'{}',provider_instance_id
                FROM orchestration_v2_projection_threads WHERE thread_id=?""",
                (
                    rid,
                    ordinal,
                    provider_id,
                    status,
                    stamp(ordinal * 10),
                    stamp(ordinal * 10 + 9) if status == "completed" else None,
                    tid,
                ),
            )
            if not db.total_changes:
                raise ValueError(f"unknown fixture thread: {tid}")
        return rid

    def item(
        self,
        tid: str,
        ordinal: int,
        kind: str,
        payload: dict[str, Any],
        *,
        run: str | None = None,
        turn: str | None = None,
        status: str = "completed",
        at: str | None = None,
    ) -> None:
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_turn_items
                (turn_item_id,thread_id,run_id,provider_thread_id,provider_turn_id,ordinal,type,status,updated_at,payload_json)
                VALUES (?,?,?,(SELECT provider_thread_id FROM orchestration_v2_projection_runs WHERE run_id=?),?,?,?,?,?,?)""",
                (
                    f"item-{tid}-{ordinal}",
                    tid,
                    run,
                    run,
                    turn,
                    ordinal,
                    kind,
                    status,
                    at or stamp(ordinal),
                    _json(payload),
                ),
            )

    def message(
        self,
        tid: str,
        ordinal: int,
        role: str,
        text: str,
        *,
        run: str | None = None,
        turn: str | None = None,
        item_id: str | None = None,
        phase: str | None = None,
        streaming: bool = False,
        linked: bool = True,
        at: str | None = None,
        **extra: Any,
    ) -> str:
        mid = f"message-{tid}-{ordinal}"
        at = at or stamp(ordinal)
        payload = {"messageId": mid, "role": role, "text": text, **extra}
        item: dict[str, Any] = {"messageId": mid}
        if phase:
            payload["phase"] = item["phase"] = phase
        if item_id:
            item["nativeItemRef"] = {"nativeId": item_id}
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_messages
                (message_id,thread_id,run_id,role,streaming,created_at,updated_at,payload_json)
                VALUES (?,?,?,?,?,?,?,?)""",
                (mid, tid, run, role, streaming, at, at, _json(payload)),
            )
            db.execute(
                "UPDATE orchestration_v2_projection_threads SET updated_at=max(updated_at,?) WHERE thread_id=?",
                (at, tid),
            )
        if linked:
            self.item(
                tid,
                ordinal,
                role + "_message",
                item,
                run=run,
                turn=turn,
                at=at,
                status="running" if streaming else "completed",
            )
        return mid

    def qa(
        self,
        tid: str,
        number: int,
        question: str,
        answer: str,
        *,
        provider_id: str | None = None,
        turn: str | None = None,
        item_id: str | None = None,
        attachments: Iterable[dict] = (),
    ) -> str:
        run = self.run(tid, number, provider_id=provider_id)
        self.message(tid, 10 * number + 1, "user", question, run=run, turn=turn, attachments=list(attachments))
        self.message(
            tid, 10 * number + 2, "assistant", answer, run=run, turn=turn, item_id=item_id, phase="final_answer"
        )
        return run

    def task(
        self,
        parent: str,
        child: str | None,
        task: str,
        *,
        run: str | None = None,
        status: str = "completed",
        **extra: Any,
    ) -> None:
        with database(self.db) as db:
            db.execute(
                """INSERT INTO orchestration_v2_projection_subagents
                (subagent_id,thread_id,run_id,parent_node_id,provider,child_thread_id,origin,status,started_at,
                 completed_at,updated_at,payload_json,driver,provider_instance_id)
                SELECT ?,thread_id,?,?,default_provider,?,'provider_native',?,?,?,?,?,default_provider,provider_instance_id
                FROM orchestration_v2_projection_threads WHERE thread_id=?""",
                (
                    task,
                    run,
                    f"node-{parent}",
                    child,
                    status,
                    stamp(11),
                    stamp(12) if status == "completed" else None,
                    stamp(12),
                    _json({"title": task, **extra}),
                    parent,
                ),
            )
            if not db.total_changes:
                raise ValueError(f"unknown fixture thread: {parent}")

    def attach(self, name: str, data: bytes, mime: str = "text/plain") -> dict[str, Any]:
        aid = str(uuid.uuid4())
        (self.attachments / (aid + Path(name).suffix)).write_bytes(data)
        return {"id": aid, "name": name, "mimeType": mime, "sizeBytes": len(data), "type": "file"}

    def relay_graph(self) -> None:
        """A: one root, two nested chats, two child bodies, three edges, one excluded fork."""
        self.thread("main")
        run = self.qa("main", 1, "交接项目", "见说明", attachments=[self.attach("说明.txt", b"QA_HANDOFF")])
        self.thread("side", parent="main", sidechat=True)
        self.thread("nested", parent="side", root="main", sidechat=True)
        self.thread("child", parent="main", relation="subagent")
        self.thread("without-task", parent="main", relation="subagent")
        self.thread("ordinary", parent="main", relation="fork")
        for tid in ("side", "nested", "child", "without-task", "ordinary"):
            self.qa(tid, 1, f"question:{tid}", f"answer:{tid}")
        for task_id in ("first", "repeat"):
            self.task("main", "child", task_id, run=run)


def write_jsonl(path: Path, rows: Iterable[dict], *, append: bool = False) -> Path:
    """One real zstd frame per write; appending preserves existing frames."""
    path.parent.mkdir(parents=True, exist_ok=True)
    data = "".join(_json(row) + "\n" for row in rows).encode()
    if path.suffix == ".zst":
        data = zstandard.ZstdCompressor().compress(data)
    with path.open("ab" if append else "wb") as f:
        f.write(data)
    return path


@dataclass(frozen=True)
class Turn:
    number: int
    question: str
    answer: str
    cwd: Path | None = None
    entrypoint: str = "cli"
    progress: str = ""

    def uid(self, sid: str, role: str = "user") -> str:
        return _id(f"{sid}/{self.number}/{role}")

    def messages(self) -> Iterator[tuple[str, str, str]]:
        yield "user", self.question, ""
        if self.progress:
            yield "assistant", self.progress, "commentary"
        yield "assistant", self.answer, "final_answer"


class ClaudeStore:
    def __init__(self, config: Path, app_support: Path):
        self.root = config
        self.desktop = app_support / "Claude" / "claude-code-sessions"

    def session(
        self,
        sid: str,
        cwd: Path,
        turns: Iterable[Turn],
        *,
        agent: str | None = None,
        forked_from: dict[str, str] | None = None,
        append: bool = False,
        parent_uuid: str | None = None,
    ) -> Path:
        folder = self.root / "projects" / re.sub(r"[^a-zA-Z0-9]", "-", str(cwd))
        path = folder / f"{sid}.jsonl"
        if agent:
            path = folder / sid / "subagents" / f"agent-{agent}.jsonl"
        if append and parent_uuid is None and path.exists():
            parent_uuid = json.loads(path.read_bytes().splitlines()[-1])["uuid"]
        rows = []
        for turn in turns:
            for offset, (role, text, phase) in enumerate(turn.messages(), 1):
                uid = turn.uid(f"{sid}/{agent}" if agent else sid, phase or role)
                message: dict[str, Any] = {"role": role, "content": text}
                if role == "assistant":
                    message.update(
                        id="msg_" + uid,
                        content=[{"type": "text", "text": text}],
                        stop_reason="end_turn" if phase == "final_answer" else "tool_use",
                    )
                row = {
                    "type": role,
                    "uuid": uid,
                    "parentUuid": parent_uuid,
                    "sessionId": sid,
                    "cwd": str(turn.cwd or cwd),
                    "entrypoint": turn.entrypoint,
                    "isSidechain": bool(agent),
                    "timestamp": stamp(10 * turn.number + offset),
                    "message": message,
                }
                if agent:
                    row["agentId"] = agent
                if forked_from:
                    row["forkedFrom"] = forked_from
                rows.append(row)
                parent_uuid = uid
        return write_jsonl(path, rows, append=append)

    def pointer(self, sid: str, cwd: Path, *, title: str = "Desktop QA", archived: bool = False) -> Path:
        path = self.desktop / "org" / "user" / f"local_{_id(sid)}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            _json({"cliSessionId": sid, "cwd": str(cwd), "title": title, "isArchived": archived}), encoding="utf-8"
        )
        return path


class CodexStore:
    def __init__(self, root: Path):
        self.root = root
        self.db = root / "state_5.sqlite"
        _init_db(self.db, CODEX_SCHEMA)

    @staticmethod
    def records(sid: str, cwd: Path, turns: Iterable[Turn]) -> Iterator[dict]:
        for turn in turns:
            start = 10 * turn.number
            tid = turn.uid(sid, "turn")
            yield {"timestamp": stamp(start), "type": "event_msg", "payload": {"type": "task_started", "turn_id": tid}}
            yield {
                "timestamp": stamp(start),
                "type": "turn_context",
                "payload": {"turn_id": tid, "cwd": str(turn.cwd or cwd)},
            }
            for offset, (role, text, phase) in enumerate(turn.messages(), 1):
                item_id = turn.uid(sid, phase or role)
                payload = {
                    "type": "message",
                    "id": item_id,
                    "item_id": item_id,
                    "role": role,
                    "content": [{"type": "input_text" if role == "user" else "output_text", "text": text}],
                }
                if phase:
                    payload["phase"] = phase
                yield {"timestamp": stamp(start + offset), "type": "response_item", "payload": payload}
            yield {
                "timestamp": stamp(start + 9),
                "type": "event_msg",
                "payload": {"type": "task_complete", "turn_id": tid},
            }

    def session(
        self,
        sid: str,
        cwd: Path,
        turns: Iterable[Turn],
        *,
        compressed: bool = False,
        archived: bool = False,
        originator: str = "codex_exec",
        parent: str | None = None,
        guardian: bool = False,
        git_sha: str | None = None,
        git_origin_url: str | None = None,
    ) -> Path:
        folder = self.root / ("archived_sessions" if archived else "sessions/2026/12/16")
        path = folder / (f"rollout-2026-12-16T10-00-00-{sid}.jsonl" + (".zst" if compressed else ""))
        source: str | dict = "cli"
        if guardian:
            source = {"subagent": "guardian"}
        elif parent:
            source = {"subagent": {"thread_spawn": {"parent_thread_id": parent, "depth": 1}}}
        meta = {"id": sid, "timestamp": stamp(), "cwd": str(cwd), "originator": originator, "source": source}
        rows = [{"timestamp": stamp(), "type": "session_meta", "payload": meta}, *self.records(sid, cwd, turns)]
        write_jsonl(path, rows)
        created = int(EPOCH.timestamp())
        updated = int(datetime.fromisoformat(rows[-1]["timestamp"]).timestamp())
        with database(self.db) as db:
            db.execute(
                """INSERT INTO threads
                (id,rollout_path,created_at,updated_at,source,model_provider,cwd,title,sandbox_policy,approval_mode,
                 archived,archived_at,git_sha,git_origin_url,originator,has_user_event,created_at_ms,updated_at_ms,preview)
                VALUES (?,?,?,?,?,'openai',?,?,'read-only','on-request',?,?,?,?,?,1,?,?,'QA')""",
                (
                    sid,
                    str(path),
                    created,
                    updated,
                    source if isinstance(source, str) else _json(source),
                    str(cwd),
                    f"QA {sid}",
                    archived,
                    updated if archived else None,
                    git_sha,
                    git_origin_url,
                    originator,
                    created * 1000,
                    updated * 1000,
                ),
            )
            if parent:
                db.execute("INSERT INTO thread_spawn_edges VALUES (?,?,'completed')", (parent, sid))
        return path

    def attach(self, sid: str, path: Path, *, kind: str = "file", payload: dict | None = None) -> str:
        aid = _id(f"{sid}/{path}")
        if payload is None:
            payload = {"path": str(path), "name": path.name}
        with database(self.db) as db:
            db.execute(
                "INSERT INTO thread_attachments VALUES (?,?,?,?,?,?)",
                (aid, sid, kind, str(path), _json(payload), int(EPOCH.timestamp())),
            )
        return aid

    def sample(self, cwd: Path) -> dict[str, Path]:
        ids = {key: _id(key) for key in ("main", "compressed", "archived", "child", "guardian")}
        doc = cwd / "codex-note.txt"
        cwd.mkdir(parents=True, exist_ok=True)
        doc.write_bytes(b"QA_NOTE")
        paths = {
            name: self.session(
                sid,
                cwd,
                [Turn(1, name, "reply:" + name)],
                compressed=name == "compressed",
                archived=name == "archived",
                parent=ids["main"] if name in ("child", "guardian") else None,
                guardian=name == "guardian",
                git_sha="1" * 40,
            )
            for name, sid in ids.items()
        }
        self.attach(ids["main"], doc)
        return paths


def pdf(path: Path, text: str | None = "QA document", *, password: str | None = None) -> Path:
    """One-page PDF with WinAnsi text, or a blank page (scan with no text layer)."""
    writer = PdfWriter()
    page = writer.add_blank_page(width=612, height=792)
    if text is not None:
        font = DictionaryObject(
            {
                NameObject("/Type"): NameObject("/Font"),
                NameObject("/Subtype"): NameObject("/Type1"),
                NameObject("/BaseFont"): NameObject("/Helvetica"),
                NameObject("/Encoding"): NameObject("/WinAnsiEncoding"),
            }
        )
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"): DictionaryObject({NameObject("/F1"): font})}
        )
        stream = DecodedStreamObject()
        stream.set_data(b"BT /F1 12 Tf 72 720 Td <" + text.encode("cp1252").hex().encode() + b"> Tj ET")
        page.replace_contents(stream)
    if password is not None:
        writer.encrypt(password)
    with path.open("wb") as output:
        writer.write(output)
    return path


def docx(path: Path, text: str = "正文草案", *, cell: str = "预算表") -> Path:
    doc = Document()
    doc.add_paragraph(text)
    doc.add_table(rows=1, cols=1).cell(0, 0).text = cell
    doc.save(str(path))
    return path


def png(path: Path) -> Path:
    """One RGB pixel, with PNG filters, deflate and CRCs; no Pillow dependency."""

    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data))

    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">2I5B", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\x15\x8e\xa1"))
        + chunk(b"IEND", b"")
    )
    return path


def documents(root: Path) -> dict[str, Path]:
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "pdf": pdf(root / "text.pdf"),
        "scan": pdf(root / "blank.pdf", None),
        "encrypted": pdf(root / "encrypted.pdf", password="fixture-only"),
        "docx": docx(root / "方案.docx"),
        "secret": docx(root / "table.docx", cell="test_api_key=" + TEST_SECRET),
        "png": png(root / "pixel.png"),
    }
    for ext in ("pdf", "docx"):
        path = root / f"broken.{ext}"
        path.write_bytes(files[ext].read_bytes()[:32])
        files["broken_" + ext] = path
    return files


ScannerMode = Literal["pass", "leak", "crash", "timeout"]


def make_gitleaks(folder: Path, mode: ScannerMode = "pass", *, delay: float = 35) -> Path:
    """Sleep past the default 30s gate timeout. Use a 1s gate timeout in tests.

    The invocation counter contains no argv or input contents.
    """
    code = {"pass": 0, "leak": 1, "crash": 2, "timeout": 0}[mode]
    folder.mkdir(parents=True, exist_ok=True)
    script = folder / "scanner.py"
    # ``pass`` behaves like a real, compatible scanner for the doctor probe: it reports a version and finds a planted
    # private key header in ``dir`` scans (assembled at runtime so no key header literal is stored here).
    capable = (
        "import sys\n"
        "args = sys.argv[1:]\n"
        "if args[:1] == ['version']:\n"
        "    print('8.30.1')\n"
        "    raise SystemExit(0)\n"
        "if args[:1] == ['dir'] and args[1:]:\n"
        "    needle = ('-----BEGIN ' + 'RSA PRIVATE KEY-----').encode()\n"
        "    for f in Path(args[-1]).rglob('*'):\n"
        "        if f.is_file() and not f.is_symlink() and needle in f.read_bytes():\n"
        "            raise SystemExit(1)\n"
        if mode == "pass"
        else ""
    )
    script.write_text(
        "from pathlib import Path\nimport time\n"
        "with Path(__file__).with_name('calls').open('ab') as f: f.write(b'1')\n"
        + capable
        + (f"time.sleep({float(delay)!r})\n" if mode == "timeout" else "")
        + f"raise SystemExit({code})\n",
        encoding="utf-8",
    )
    if os.name == "nt":
        path = folder / "gitleaks.cmd"
        path.write_text(
            f'@echo off\n"{sys.executable}" -I "%~dp0scanner.py" %*\nexit /b %errorlevel%\n', encoding="mbcs"
        )
    else:
        import shlex

        path = folder / "gitleaks"
        path.write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I {shlex.quote(str(script))} "$@"\n',
            encoding="utf-8",
            newline="\n",
        )
        path.chmod(0o755)
    return path


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        encoding="utf-8",
        env={
            **os.environ,
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
        },
    ).stdout.strip()


@dataclass(frozen=True)
class Member:
    uid: str
    did: str
    home: Path
    key: Path
    public_key: str

    @property
    def repo(self) -> Path:
        return self.home / "repo.git"

    @property
    def branch(self) -> str:
        return f"members/{self.uid}/{self.did}"


@dataclass(frozen=True)
class GitTeam:
    remote: Path
    members: tuple[Member, ...]


def make_team(root: Path, count: int = 2) -> GitTeam:
    """Blank shared bare origin plus independent device repos and OpenSSH test keys.

    Let the real init workflow write main:TEAM.toml; don't duplicate its schema here.
    """
    if count not in (2, 3):
        raise ValueError("expected two or three test devices")
    root.mkdir(parents=True, exist_ok=True)
    remote = root / "origin.git"
    remote.mkdir()
    git(remote, "init", "--bare", "--initial-branch=main")
    members = []
    for uid, did in (("alice", "mac"), ("bob", "win"), ("carol", "desk"))[:count]:
        home = root / uid / ".team-git"
        home.mkdir(parents=True)
        key = home / "fixture_ed25519"
        private = Ed25519PrivateKey.generate()
        key.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
            )
        )
        key.chmod(0o600)
        public = (
            private.public_key()
            .public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
            .decode()
        )
        member = Member(uid, did, home, key, public)
        member.repo.mkdir()
        git(member.repo, "init", "--bare", "--initial-branch=main")
        git(member.repo, "remote", "add", "origin", str(remote))
        git(member.repo, "config", "user.name", uid)
        git(member.repo, "config", "user.email", uid + "@example.invalid")
        members.append(member)
    return GitTeam(remote, tuple(members))
