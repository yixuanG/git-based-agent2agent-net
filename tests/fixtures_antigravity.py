"""Synthetic Antigravity stores. Everything lives under a caller-supplied temporary path.

The DDL mirrors the column layout of ``conversation_summaries.db`` (no data, no full-text triggers). The columns and
files an adapter must never read carry canary strings, so a leak shows up as a plain substring match.
No imports from the code under test.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

THINKING_CANARY = "CANARY-reasoning-7f3a"
OUTPUT_CANARY = "CANARY-tool-output-91bc"
SCRATCH_CANARY = "CANARY-scratch-55d0"
PROTO_CANARY = "CANARY-proto-2e77"
PREVIEW_CANARY = "CANARY-preview-c410"
SUMMARY_CANARY = "CANARY-raw-summary-08aa"
FTS_CANARY = "CANARY-fulltext-6b12"
SYSTEM_CANARY = "CANARY-system-prompt-d9e4"
ARGS_CANARY = "CANARY-tool-args-3c58"
CANARIES = (
    THINKING_CANARY,
    OUTPUT_CANARY,
    SCRATCH_CANARY,
    PROTO_CANARY,
    PREVIEW_CANARY,
    SUMMARY_CANARY,
    FTS_CANARY,
    SYSTEM_CANARY,
    ARGS_CANARY,
)

MODIFIED = "2026-12-18 14:15:45.061328+00:00"
MODIFIED_RFC3339 = "2026-12-18T14:15:45.061Z"

SUMMARIES_DDL = """
CREATE TABLE conversation_summaries (
    conversation_id TEXT PRIMARY KEY,
    title TEXT,
    preview TEXT,
    step_count INTEGER,
    last_modified_time datetime,
    workspace_uris TEXT,
    status TEXT,
    source TEXT,
    project_id TEXT,
    agent_name TEXT,
    parent_conversation_id TEXT,
    nesting_depth INTEGER,
    last_user_input_time datetime,
    app_data_dir TEXT,
    raw_summary BLOB,
    group_id TEXT);
CREATE TABLE conversations_fts (conversation_id TEXT, title TEXT, user_body TEXT, agent_body TEXT);
"""
PARENTS_DDL = "CREATE TABLE conversation_parents (conversation_id TEXT, parent_id TEXT);"


def cid(n: int) -> str:
    """Deterministic conversation id in the UUID shape the client uses."""
    return f"{n:08x}-0000-4000-8000-{n:012x}"


def uris(*paths: Path | str) -> str:
    return json.dumps([Path(p).as_uri() if isinstance(p, Path) else p for p in paths])


def created(step: int) -> str:
    return f"2026-12-18T10:{step // 60:02d}:{step % 60:02d}Z"


def user(step: int, text: str, *, source: str = "USER_EXPLICIT", **extra: Any) -> dict[str, Any]:
    return {
        "step_index": step,
        "source": source,
        "type": "USER_INPUT",
        "status": "DONE",
        "created_at": created(step),
        "content": text,
        **extra,
    }


def planner(
    step: int,
    text: str | None = None,
    *,
    tools: Iterable[tuple[str, dict[str, Any]]] = (),
    status: str = "DONE",
    thinking: bool = True,
    **extra: Any,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "step_index": step,
        "source": "MODEL",
        "type": "PLANNER_RESPONSE",
        "status": status,
        "created_at": created(step),
        "model": "synthetic-model",
        "input_tokens": 10,
        "output_tokens": 5,
        **extra,
    }
    if text is not None:
        rec["content"] = text
    if thinking:
        rec["thinking"] = f"{THINKING_CANARY} step {step}"
    calls = [{"name": name, "args": args} for name, args in tools]
    if calls:
        rec["tool_calls"] = calls
    return rec


def generic(step: int, *, status: str = "DONE", truncated: bool = False, **extra: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "step_index": step,
        "source": "MODEL",
        "type": "GENERIC",
        "status": status,
        "created_at": created(step),
        "content": f"{OUTPUT_CANARY} step {step}",
        **extra,
    }
    if truncated:
        rec["truncated_fields"] = ["content"]
    return rec


def system(step: int, code: str) -> dict[str, Any]:
    return {
        "step_index": step,
        "source": "SYSTEM",
        "type": "SYSTEM_MESSAGE",
        "status": "DONE",
        "created_at": created(step),
        "code": code,
        "content": f"{SYSTEM_CANARY} step {step}",
    }


def qa(first_step: int, question: str, answer: str) -> list[dict[str, Any]]:
    """One complete turn without tools."""
    return [user(first_step, question), planner(first_step + 1, answer)]


def tool_turn(first_step: int, question: str, answer: str, workspace: Path | str) -> list[dict[str, Any]]:
    """Question, a progress note with two tool calls, their raw results and the final answer."""
    return [
        user(first_step, question),
        planner(
            first_step + 1,
            "Looking at the code first.",
            tools=[
                ("read_file", {"Path": f"{workspace}/src/app.py", "StartLine": 1, "EndLine": 40}),
                ("run_command", {"CommandLine": f"pytest -q --note {ARGS_CANARY}", "toolSummary": ARGS_CANARY}),
            ],
        ),
        generic(first_step + 2),
        generic(first_step + 3, status="ERROR", exit_code=1),
        planner(first_step + 4, answer),
    ]


class AntigravityStore:
    """One Antigravity root: the summary index plus ``brain/<id>/`` conversation directories."""

    def __init__(self, root: Path, *, parents: bool = True, journal: str = "DELETE", brain: bool = True):
        self.root = root
        self.db = root / "conversation_summaries.db"
        root.mkdir(parents=True, exist_ok=True)
        if brain:
            (root / "brain").mkdir(exist_ok=True)
        with self.session() as db:
            assert db.execute(f"PRAGMA journal_mode={journal}").fetchone()[0].upper() == journal.upper()
            db.executescript(SUMMARIES_DDL + (PARENTS_DDL if parents else ""))
            db.execute("INSERT INTO conversations_fts VALUES (?,?,?,?)", (cid(0), FTS_CANARY, FTS_CANARY, FTS_CANARY))
        if journal.upper() == "WAL":
            assert not self.sidecars()  # a cleanly closed WAL database leaves no side files

    def connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db)

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        """Commit and really close, so that no side file outlives the block."""
        conn = self.connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def sidecars(self) -> list[str]:
        return sorted(p.name for p in self.root.iterdir() if p.name.startswith(self.db.name + "-"))

    def conversation(
        self,
        conversation_id: str,
        workspaces: str | None = "",
        *,
        title: str = "",
        modified: str = MODIFIED,
        parent: str = "",
        parent_edge: str | None = None,
        db: sqlite3.Connection | None = None,
    ) -> str:
        conn = db or self.connect()
        try:
            conn.execute(
                "INSERT INTO conversation_summaries (conversation_id,title,preview,step_count,last_modified_time,"
                "workspace_uris,status,source,project_id,agent_name,parent_conversation_id,nesting_depth,"
                "last_user_input_time,app_data_dir,raw_summary,group_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    conversation_id,
                    title,
                    PREVIEW_CANARY,
                    4,
                    modified,
                    workspaces,
                    "CASCADE_RUN_STATUS_IDLE",
                    "",
                    "project-demo",
                    "",
                    parent,
                    1 if parent or parent_edge else 0,
                    modified,
                    "",
                    SUMMARY_CANARY.encode(),
                    "",
                ),
            )
            if parent_edge is not None:
                conn.execute("INSERT INTO conversation_parents VALUES (?,?)", (conversation_id, parent_edge))
            if db is None:
                conn.commit()
        finally:
            if db is None:
                conn.close()
        return conversation_id

    def brain_dir(self, conversation_id: str) -> Path:
        path = self.root / "brain" / conversation_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def logs(self, conversation_id: str) -> Path:
        path = self.brain_dir(conversation_id) / ".system_generated" / "logs"
        path.mkdir(parents=True, exist_ok=True)
        return path

    def transcript(
        self, conversation_id: str, records: Iterable[dict[str, Any]], *, variant: str = "full", append: bool = False
    ) -> Path:
        name = "transcript_full.jsonl" if variant == "full" else "transcript.jsonl"
        path = self.logs(conversation_id) / name
        with path.open("a" if append else "w", encoding="utf-8") as fh:
            for rec in records:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return path

    def artifact(self, conversation_id: str, name: str, data: bytes = b"# plan\n") -> Path:
        path = self.brain_dir(conversation_id) / name
        path.write_bytes(data)
        return path

    def forbidden_files(self, conversation_id: str) -> list[Path]:
        """Files that exist next to a conversation and must never be opened or listed."""
        base = self.brain_dir(conversation_id)
        out = []
        for rel, data in {
            "scratch/notes.md": SCRATCH_CANARY,
            ".system_generated/steps/3/output.txt": OUTPUT_CANARY,
            "state.pb": PROTO_CANARY,
        }.items():
            target = base / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(data, encoding="utf-8")
            out.append(target)
        conversations = self.root / "conversations"
        conversations.mkdir(exist_ok=True)
        for name in (f"{conversation_id}.pb", f"{conversation_id}.db"):
            (conversations / name).write_text(PROTO_CANARY, encoding="utf-8")
            out.append(conversations / name)
        (self.root / "scratch").mkdir(exist_ok=True)
        (self.root / "scratch" / "draft.txt").write_text(SCRATCH_CANARY, encoding="utf-8")
        out.append(self.root / "scratch" / "draft.txt")
        return out


def leaked(value: Any) -> list[str]:
    """Canaries found anywhere in ``repr(value)``."""
    text = repr(value)
    return [c for c in CANARIES if c in text]
