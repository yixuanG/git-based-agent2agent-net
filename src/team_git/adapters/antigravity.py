"""Antigravity adapter (App, CLI, IDE and - only on explicit opt-in - the T3 ACP store).

Every root is an independent store with its own ``store_id``; equal conversation ids under two roots stay two sources
and are never merged here.

* ``conversation_summaries.db`` is an *index*: it yields ids, workspaces, timestamps and parent edges. Its ``preview``,
  ``raw_summary`` and full-text tables are never read.
* The conversation itself comes from ``brain/<id>/.system_generated/logs/transcript_full.jsonl`` and, only when that
  file does not exist, from the truncated ``transcript.jsonl``. ``scratch/``, ``conversations/*.db`` and ``*.pb`` are
  never opened.
* Model reasoning (``thinking`` and every nested reasoning field) and raw tool output (``GENERIC.content``) are removed
  before a single :class:`RawEvent` is built.
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import sqlite3
import stat
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from team_git.adapters.base import (
    ADAPTER_VERSION,
    JsonlStream,
    SourceFormatError,
    cited_threads_from_tool,
    coarse_count,
    command_paths,
    display_path,
    hash_validated_file,
    logical_hint,
    normalize_timestamp,
    parse_epoch,
    read_sqlite_readonly,
    resolve_local_file,
    store_id_for,
    table_columns,
)
from team_git.config import forbidden_root_reason, home_dir, is_under, path_key, path_keys
from team_git.models import (
    AdapterCursor,
    Completeness,
    DiscoveryScope,
    ProbeHealth,
    ProbeResult,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    RawTask,
    ResolvedFile,
    SourceBatch,
    SourceRef,
)
from team_git.scope import is_absolute_location, location_inside
from team_git.security.paths import (
    PathPolicyError,
    is_blacklisted_path,
    normalize_logical_path,
    validate_local_file_safe,
)
from team_git.text import is_agent_authored, strip_wrappers

ANTIGRAVITY_ROOTS_ENV = "ANTIGRAVITY_ROOTS"
DB_NAME = "conversation_summaries.db"
TRANSCRIPT_FORMAT_VERSION = 1
MAX_LINEAGE_DEPTH = 32
MAX_LINEAGE_NODES = 1024
MAIN_STREAM_KEY = "main"
MEDIA_PLACEHOLDER = "[attachment omitted]"

_NATIVE_SURFACES = {
    "antigravity": "antigravity_app",
    "antigravity-cli": "antigravity_cli",
    "antigravity-ide": "antigravity_ide",
    "antigravity-acp": "antigravity_acp",
}
_REQUIRED_COLUMNS = frozenset({"conversation_id", "workspace_uris", "last_modified_time"})
# The only columns ever selected. ``preview`` and ``raw_summary`` are deliberately absent.
_SUMMARY_COLUMNS = (
    "conversation_id",
    "workspace_uris",
    "last_modified_time",
    "title",
    "step_count",
    "status",
    "source",
    "project_id",
    "agent_name",
    "parent_conversation_id",
    "nesting_depth",
    "last_user_input_time",
    "app_data_dir",
    "group_id",
)
_PARENT_COLUMNS = frozenset({"conversation_id", "parent_id"})
_CID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# Transcript record types ``dump_schema()`` may name; any other type is reported as ``<other>``.
SCHEMA_RECORD_TYPES = frozenset({"USER_INPUT", "PLANNER_RESPONSE", "GENERIC", "SYSTEM_MESSAGE"})
_TOOL_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
_DRIVE_RE = re.compile(r"^/?([A-Za-z]:)(?:/|$)")
_BRAIN_REF_RE = re.compile(
    r"(?:^|[/\\])(?:brain|conversations)[/\\]([0-9A-Za-z][0-9A-Za-z_-]{7,127})(?=[/\\.]|$)", re.IGNORECASE
)
_PROGRAM_RE = re.compile(r"\s*(?:(?:ba|z)?sh\s+-l?c\s+)?[\"']?(?:[A-Za-z_]\w*=\S*\s+)*([\w./-]+)")
_ABS_PATH_RE = re.compile(r"^(?:~[/\\]|/|[A-Za-z]:[/\\]|\\\\)")

# Reasoning never leaves the parser: keys are compared lower-case with every non-letter removed.
_REASONING_TOKENS = ("thinking", "reasoning", "thought", "chainofthought", "innermonologue", "scratchpad")
_REASONING_KEYS = frozenset({"cot", "analysis"})
# Keys whose value names what a part is. A part named after reasoning is dropped whole, text included.
_PART_KIND_KEYS = frozenset({"type", "kind", "role", "channel", "category", "parttype", "contenttype"})

_PATH_ARG_KEYS = frozenset(
    {
        "path",
        "paths",
        "file",
        "files",
        "filepath",
        "filepaths",
        "filename",
        "targetfile",
        "absolutepath",
        "directorypath",
        "searchpath",
        "searchdirectory",
        "dirpath",
        "cwd",
        "workdir",
        "notebookpath",
    }
)
_COMMAND_ARG_KEYS = frozenset({"commandline", "command", "cmd", "script"})
_CITED_ARG_KEYS = frozenset(
    {
        "conversationid",
        "conversationids",
        "parentconversationid",
        "parentconversationids",
        "childconversationid",
        "childconversationids",
        "threadid",
        "threadids",
        "sessionid",
        "sessionids",
        "trajectoryid",
        "trajectoryids",
    }
)
_PATH_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "list_dir",
        "find_by_name",
        "grep_search",
        "write_file",
        "write_to_file",
        "create_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)
_WRITE_TOOLS = frozenset(
    {"write_file", "write_to_file", "create_file", "edit_file", "replace_file_content", "multi_replace_file_content"}
)
_SHELL_TOOLS = frozenset({"run_command", "run_terminal_command", "shell"})
_NAME_ONLY_TOOLS = frozenset(
    {
        "search_web",
        "read_url_content",
        "codebase_search",
        "command_status",
        "send_command_input",
        "read_terminal",
        "browser_subagent",
        "generate_image",
        "task_boundary",
        "notify_user",
    }
)
_KNOWN_TOOLS = _PATH_TOOLS | _SHELL_TOOLS | _NAME_ONLY_TOOLS
_STATUS_WORDS = {
    "DONE": "done",
    "COMPLETED": "done",
    "SUCCESS": "done",
    "ERROR": "failed",
    "FAILED": "failed",
    "CANCELED": "cancelled",
    "CANCELLED": "cancelled",
    "RUNNING": "running",
    "PENDING": "running",
    "WAITING": "running",
}
# ``SYSTEM_MESSAGE`` never passes its own text on: a known code is replaced by a fixed notice, the rest is dropped.
_SYSTEM_NOTICES = {
    "CONTEXT_COMPACTED": "[context compacted]",
    "CONVERSATION_COMPACTED": "[context compacted]",
    "CHECKPOINT": "[checkpoint]",
    "USER_CANCELLED": "[cancelled by user]",
    "USER_CANCELED": "[cancelled by user]",
    "TURN_ABORTED": "[turn aborted]",
    "MODEL_SWITCHED": "[model switched]",
    "RATE_LIMITED": "[rate limited]",
    "ERROR": "[error]",
}
_ARTIFACT_EXCLUDED = frozenset({".system_generated", "scratch", ".user_uploaded"})
_SQLITE_CODES = frozenset(
    {"db_missing", "db_unreadable", "source_busy", "pending_wal_unreadable", "schema_unsupported"}
)
_UNVERIFIED_LINEAGE = frozenset(
    {"parent_unknown", "parent_conflict", "parent_cycle", "parent_cross_project", "parent_depth_exceeded"}
)


# ---------------------------------------------------------------------------
# Workspace URIs
# ---------------------------------------------------------------------------


def _has_control(text: str) -> bool:
    """Any C0 / DEL / C1 control character (Unicode category ``Cc``)."""
    return any(unicodedata.category(ch) == "Cc" for ch in text)


def file_uri_to_path(uri: Any) -> tuple[str | None, str]:
    """``(absolute path, "")`` for a local ``file://`` URI, else ``(None, reason)``.

    One UTF-8 percent-decode only. Remote hosts, credentials, queries, fragments, NUL bytes, relative paths, ``..``
    segments and UNC paths are refused; ``file:///C:/dir`` becomes ``C:/dir``.
    """
    if not isinstance(uri, str) or not uri.strip():
        return None, "empty_uri"
    # Checked before anything is trimmed: ``str.strip()`` would silently swallow a leading or trailing control
    # character. Only plain spaces around the URI are tolerated.
    if _has_control(uri):
        return None, "control_character"
    uri = uri.strip(" ")
    try:
        parsed = urlparse(uri)
    except ValueError:
        return None, "malformed_uri"
    if parsed.scheme.lower() != "file":
        return None, "unsupported_scheme"
    if "?" in uri or parsed.query:
        return None, "query_not_allowed"
    if "#" in uri or parsed.fragment:
        return None, "fragment_not_allowed"
    netloc = parsed.netloc
    if "@" in netloc:
        return None, "credentials_not_allowed"
    if netloc and netloc.lower() != "localhost":
        return None, "remote_host"
    raw_path = parsed.path + (f";{parsed.params}" if parsed.params else "")
    try:
        path = unquote(raw_path, encoding="utf-8", errors="strict")
    except UnicodeDecodeError:
        return None, "invalid_encoding"
    if _has_control(path):
        return None, "control_character"
    path = path.replace("\\", "/")
    if path.startswith("//"):
        return None, "unverified_unc"
    drive = _DRIVE_RE.match(path)
    if drive:
        path = path.lstrip("/")
        if len(path) == 2:
            path += "/"
    elif not path.startswith("/"):
        return None, "not_absolute"
    segments = path.split("/")
    if ".." in segments:
        return None, "path_traversal"
    head, rest = (segments[0] + "/", segments[1:]) if drive else ("/", segments[1:])
    normalized = head + "/".join(s for s in rest if s not in ("", "."))
    return normalized, ""


def parse_workspace_uris(raw: Any) -> tuple[list[str], list[str]]:
    """Decode ``workspace_uris`` into ``(paths, issues)``. Every entry is evaluated; nothing is dropped silently."""
    if raw is None:
        return [], []
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return [], ["unknown_encoding"]
    if not isinstance(raw, str):
        return [], ["unknown_encoding"]
    text = raw.strip()
    if not text:
        return [], []
    if text.startswith("["):
        try:
            items = json.loads(text)
        except ValueError:
            return [], ["unknown_encoding"]
        if not isinstance(items, list):
            return [], ["unknown_encoding"]
    elif text.lower().startswith("file:"):
        items = [text]
    else:
        return [], ["unknown_encoding"]
    paths: list[str] = []
    issues: list[str] = []
    seen: set[str] = set()
    for item in items:
        path, reason = file_uri_to_path(item)
        if path is None:
            issues.append(reason)
            continue
        key = path_key(path)
        if key not in seen:
            seen.add(key)
            paths.append(path)
    return paths, issues


# ---------------------------------------------------------------------------
# Roots
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AntigravityRoot:
    """One independent Antigravity store."""

    surface: str
    path: Path  # canonical (realpath)
    store_id: str
    explicit: bool = False

    @property
    def db_path(self) -> Path:
        return self.path / DB_NAME

    @property
    def brain(self) -> Path:
        return self.path / "brain"


@dataclass
class _Index:
    rows: dict[str, dict[str, Any]] = field(default_factory=dict)
    parent_of: dict[str, str] = field(default_factory=dict)
    conflicts: set[str] = field(default_factory=set)
    has_parent_table: bool = False
    skipped_ids: int = 0


@dataclass
class _Parsed:
    events: list[RawEvent] = field(default_factory=list)
    attachments: dict[str, RawAttachmentRef] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    completeness: Completeness = "complete"
    cursor: AdapterCursor | None = None
    open_turn: bool = False
    variant: str = "full"


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z]", "", str(key).lower())


def _is_reasoning_word(value: Any) -> bool:
    k = _norm_key(value)
    return k in _REASONING_KEYS or any(token in k for token in _REASONING_TOKENS)


def _is_reasoning_key(key: Any) -> bool:
    return _is_reasoning_word(key)


def _is_reasoning_part(value: dict[Any, Any]) -> bool:
    """A part that *is* reasoning: marked by a flag (``{"thought": true, "text": ...}``) or by what it calls itself."""
    for key, item in value.items():
        if _is_reasoning_key(key):
            # ``true`` marks the sibling ``text`` as reasoning; removing the flag alone would leak that text.
            if item is True or (isinstance(item, str) and item.strip().lower() == "true"):
                return True
        elif (kind := _norm_key(key)) in _PART_KIND_KEYS and isinstance(item, str):
            word = _norm_key(item)
            # ``analysis`` / ``cot`` name reasoning only as a channel; as a type or category they are ordinary words,
            # and dropping such a part would also hide the paths in it from the sensitivity checks.
            if any(token in word for token in _REASONING_TOKENS) or (kind == "channel" and word in _REASONING_KEYS):
                return True
    return False


def strip_reasoning(value: Any, *, _depth: int = 0) -> Any:
    """Copy of a decoded record without any reasoning field, at any nesting level.

    ``None`` is returned for a value that is reasoning as a whole (callers must expect it for the record itself).
    """
    if _depth > 24:
        return None
    if isinstance(value, dict):
        if _is_reasoning_part(value):
            return None
        return {k: strip_reasoning(v, _depth=_depth + 1) for k, v in value.items() if not _is_reasoning_key(k)}
    if isinstance(value, list):
        out = []
        for item in value:
            kept = strip_reasoning(item, _depth=_depth + 1)
            if kept is not None or item is None:  # a reasoning part disappears instead of leaving a hole
                out.append(kept)
        return out
    return value


def _visible_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    parts = []
    for item in content if isinstance(content, list) else []:
        if isinstance(item, dict) and item.get("type") in (None, "text", "output_text", "input_text"):
            if isinstance(item.get("text"), str):
                parts.append(item["text"])
    return "\n".join(parts)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            return bytes(value).decode("utf-8")
        except UnicodeDecodeError:
            return ""
    return "" if value is None else str(value)


def _is_plain_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


class AntigravityAdapter:
    kind = "antigravity"
    version = ADAPTER_VERSION

    def __init__(
        self,
        roots: Iterable[Path | str] | None = None,
        *,
        environment: str = "local",
        include_t3_acp: bool = False,
        t3_data_dir: Path | str | None = None,
        home: Path | str | None = None,
        environ: Mapping[str, str] | None = None,
        project_roots: Iterable[Path | str] | None = None,
        is_conversation_private: Callable[[str], bool] | None = None,
    ) -> None:
        """``roots=None`` uses the native defaults; an empty list disables them. ``ANTIGRAVITY_ROOTS`` wins over both.

        The T3 ACP store is only looked at with ``include_t3_acp=True`` *and* a ``t3_data_dir``; otherwise not a
        single filesystem call goes to the T3 data directory.

        ``project_roots`` are the roots of every project that enables this source. They let ``read_delta`` tell a
        sub-agent of the same project from one that ran in a project nested inside it. ``is_conversation_private``
        receives the ``source_key`` of a sub-agent conversation; a private one is never read into its parent.
        """
        self._project_roots = [str(r) for r in project_roots or [] if str(r).strip()]
        self._is_private_cb = is_conversation_private
        self.environment = environment
        self.include_t3_acp = bool(include_t3_acp)
        self.t3_data_dir = Path(t3_data_dir).expanduser() if t3_data_dir else None
        self.home = Path(home) if home else home_dir()
        self._explicit = None if roots is None else [str(r) for r in roots]
        self._environ = environ

    # ------------------------------------------------------------------ roots

    def _candidates(self) -> list[tuple[str, str, bool]]:
        env = (os.environ if self._environ is None else self._environ).get(ANTIGRAVITY_ROOTS_ENV)
        out: list[tuple[str, str, bool]] = []
        if env is not None and env.strip():
            out = [("", p.strip(), True) for p in env.split(os.pathsep) if p.strip()]
        elif self._explicit is not None:
            out = [("", p, True) for p in self._explicit if p.strip()]
        else:
            base = self.home / ".gemini"
            out = [
                (surface, str(base / name), False) for name, surface in _NATIVE_SURFACES.items() if "acp" not in name
            ]
        if self.include_t3_acp and self.t3_data_dir is not None:
            providers = self.t3_data_dir / "providers" / "antigravity"
            try:
                found = sorted(p for p in providers.glob("*/antigravity-acp") if p.is_dir())
            except OSError:
                found = []
            out += [("antigravity_acp", str(p), False) for p in found]
        return out

    def resolve_roots(self) -> tuple[list[AntigravityRoot], list[dict[str, Any]]]:
        """``(usable roots, rejected entries)``. Roots are canonicalized, de-duplicated and checked for collisions."""
        roots: list[AntigravityRoot] = []
        rejected: list[dict[str, Any]] = []
        seen: dict[str, AntigravityRoot] = {}
        for surface, raw, explicit in self._candidates():
            expanded = str(self.home) + raw[1:] if raw == "~" or raw.startswith(("~/", "~\\")) else raw
            if not os.path.isabs(expanded):
                rejected.append({"id": "", "surface": surface or "antigravity_custom", "code": "root_not_absolute"})
                continue
            canonical = Path(os.path.realpath(expanded))
            key = path_key(canonical)
            if key in seen or any(self._same_dir(canonical, r.path) for r in roots):
                continue
            root = AntigravityRoot(
                surface or _NATIVE_SURFACES.get(canonical.name.lower(), "antigravity_custom"),
                canonical,
                store_id_for(canonical),
                explicit,
            )
            seen[key] = root
            roots.append(root)
        by_store = Counter(r.store_id for r in roots)
        usable = []
        for root in roots:
            if by_store[root.store_id] > 1:
                rejected.append({"id": root.store_id, "surface": root.surface, "code": "store_id_collision"})
            else:
                usable.append(root)
        return usable, rejected

    @staticmethod
    def _same_dir(a: Path, b: Path) -> bool:
        try:
            return os.path.samefile(a, b)
        except OSError:
            return False

    def _is_private(self, source_key: str) -> bool:
        if self._is_private_cb is None:
            return False
        try:
            return bool(self._is_private_cb(source_key))
        except Exception:
            return True  # fail closed

    def _root_for(self, store_id: str) -> AntigravityRoot | None:
        return next((r for r in self.resolve_roots()[0] if r.store_id == store_id), None)

    # ------------------------------------------------------------------ index

    @staticmethod
    def _read_index(root: AntigravityRoot) -> _Index:
        def reader(conn: sqlite3.Connection) -> _Index:
            index = _Index()
            have = table_columns(conn, "conversation_summaries")
            if not _REQUIRED_COLUMNS <= have:
                raise SourceFormatError("schema_unsupported")
            cols = [c for c in _SUMMARY_COLUMNS if c in have]
            for row in conn.execute(f"SELECT {', '.join(cols)} FROM conversation_summaries"):
                cid = _text(row["conversation_id"])
                if not _CID_RE.fullmatch(cid):
                    index.skipped_ids += 1
                    continue
                index.rows[cid] = {c: row[c] for c in cols}
            edges: dict[str, set[str]] = {}
            if _PARENT_COLUMNS <= table_columns(conn, "conversation_parents"):
                index.has_parent_table = True
                for row in conn.execute("SELECT conversation_id, parent_id FROM conversation_parents"):
                    child, parent = _text(row[0]), _text(row[1])
                    if child and parent:
                        edges.setdefault(child, set()).add(parent)
            for cid, row in index.rows.items():
                declared = _text(row.get("parent_conversation_id")).strip()
                listed = edges.get(cid, set())
                if len(listed) > 1 or (declared and listed and listed != {declared}):
                    index.conflicts.add(cid)
                parent = declared or next(iter(sorted(listed)), "")
                if parent:
                    index.parent_of[cid] = parent
            return index

        try:
            return read_sqlite_readonly(root.db_path, reader)
        except sqlite3.Error as exc:
            raise SourceFormatError("db_unreadable") from exc

    # ------------------------------------------------------------------ probe

    def probe_roots(self) -> list[dict[str, Any]]:
        """Per-root status for ``doctor``: ``[{id, surface, status, code}]`` (``id`` is the opaque ``store_id``)."""
        usable, rejected = self.resolve_roots()
        out = [{"id": r["id"], "surface": r["surface"], "status": "unsupported", "code": r["code"]} for r in rejected]
        for root in usable:
            status, code = self._probe_root(root)
            out.append({"id": root.store_id, "surface": root.surface, "status": status, "code": code})
        return out

    def _probe_root(self, root: AntigravityRoot) -> tuple[str, str]:
        if not root.path.is_dir():
            return "unsupported", "root_missing" if root.explicit else "not_installed"
        try:
            self._schema_check(root)
        except SourceFormatError as exc:
            return "unsupported", str(exc) if str(exc) in _SQLITE_CODES else "db_unreadable"
        if not _is_plain_dir(root.brain):
            return "degraded", "brain_missing"
        return "healthy", "ok"

    @staticmethod
    def _schema_check(root: AntigravityRoot) -> None:
        """Table metadata only; never reads a row of the user's data."""

        def reader(conn: sqlite3.Connection) -> None:
            if not _REQUIRED_COLUMNS <= table_columns(conn, "conversation_summaries"):
                raise SourceFormatError("schema_unsupported")

        try:
            read_sqlite_readonly(root.db_path, reader)
        except sqlite3.Error as exc:
            raise SourceFormatError("db_unreadable") from exc

    def probe(self) -> ProbeResult:
        details = self.probe_roots()
        usable, _ = self.resolve_roots()
        present = [d for d in details if d["code"] != "not_installed"]
        working = [d for d in present if d["status"] != "unsupported"]
        warnings = [f"root:{d['surface']}:{d['status']}:{d['code']}" for d in present if d["code"] != "ok"]
        error = None
        health: ProbeHealth
        if not working:
            health = "unsupported"
            error = "not_installed" if not present else next(d["code"] for d in present)
        elif len(working) == len(present) and all(d["status"] == "healthy" for d in working):
            health = "healthy"
        else:
            health = "degraded"
        result = ProbeResult(
            self.kind,
            self.version,
            health,
            [str(r.path) for r in usable],
            schema_version=f"conversation_summaries+transcript_v{TRANSCRIPT_FORMAT_VERSION}",
            warnings=warnings,
            error=error,
        )
        result.metadata = {"roots": details}
        return result

    def dump_schema(self) -> dict[str, Any]:
        """Structure of every root for a bug report: names of tables, columns and record keys, plus counts.

        No path, title, id or stored value is included; a name that is not a plain identifier is replaced.
        """

        def ident(name: Any) -> str:
            return str(name) if isinstance(name, str) and _IDENT_RE.fullmatch(name) else "<redacted>"

        def reader(conn: sqlite3.Connection) -> dict[str, Any]:
            tables: dict[str, Any] = {}
            names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            for name in names:
                if not isinstance(name, str) or not _IDENT_RE.fullmatch(name):
                    continue
                cols = [
                    {
                        "name": ident(r[1]),
                        "type": str(r[2]).upper() if re.fullmatch(r"[A-Za-z ]{0,24}", str(r[2])) else "<redacted>",
                        "pk": bool(r[5]),
                    }
                    for r in conn.execute(f"PRAGMA table_info({name})")
                ]
                tables[name] = {"columns": cols}
            for name in ("conversation_summaries", "conversation_parents"):
                if name in tables:
                    tables[name]["rows"] = coarse_count(int(conn.execute(f"SELECT count(*) FROM {name}").fetchone()[0]))
            return tables

        out: list[dict[str, Any]] = []
        usable, rejected = self.resolve_roots()
        for entry in rejected:
            out.append({"surface": entry["surface"], "status": "unsupported", "code": entry["code"]})
        for root in usable:
            status, code = self._probe_root(root)
            item: dict[str, Any] = {"surface": root.surface, "status": status, "code": code}
            if code in ("not_installed", "root_missing"):
                out.append(item)
                continue
            item["sidecars"] = {
                s.lstrip("-"): os.path.lexists(f"{root.db_path}{s}") for s in ("-wal", "-shm", "-journal")
            }

            try:
                item["tables"] = read_sqlite_readonly(root.db_path, reader)
            except (SourceFormatError, sqlite3.Error):
                item["tables"] = {}
            item["transcripts"] = self._transcript_shape(root)
            out.append(item)
        return {
            "adapter": self.kind,
            "version": self.version,
            "format_version": TRANSCRIPT_FORMAT_VERSION,
            "roots": out,
        }

    @staticmethod
    def _transcript_shape(root: AntigravityRoot, *, max_conversations: int = 3, max_lines: int = 200) -> dict[str, Any]:
        counts = {"conversations": 0, "full": 0, "compact": 0}
        keys: dict[str, set[str]] = {}
        if not _is_plain_dir(root.brain):
            return {**counts, "record_keys": {}}
        try:
            entries = sorted(e.name for e in os.scandir(root.brain) if e.is_dir(follow_symlinks=False))
        except OSError:
            entries = []
        sampled = 0
        for name in entries:
            if not _CID_RE.fullmatch(name):
                continue
            counts["conversations"] += 1
            logs = root.brain / name / ".system_generated" / "logs"
            full, compact = logs / "transcript_full.jsonl", logs / "transcript.jsonl"
            has_full, has_compact = os.path.lexists(full), os.path.lexists(compact)
            counts["full"] += has_full
            counts["compact"] += has_compact
            target = full if has_full else compact if has_compact else None
            if target is None or sampled >= max_conversations or target.is_symlink() or not target.is_file():
                continue
            sampled += 1
            try:
                with target.open("rb") as fh:
                    for _ in range(max_lines):
                        line = fh.readline(1 << 22)
                        if not line:
                            break
                        try:
                            rec = json.loads(line)
                        except ValueError:
                            continue
                        if isinstance(rec, dict):
                            kind = rec.get("type")
                            # Whitelisted record types only: an unknown type name is itself data (PRD §5.6).
                            kind = kind if isinstance(kind, str) and kind in SCHEMA_RECORD_TYPES else "<other>"
                            keys.setdefault(kind, set()).update(k for k in rec if _IDENT_RE.fullmatch(str(k)))
            except OSError:
                continue
        return {
            **{k: coarse_count(v) for k, v in counts.items()},
            "record_keys": {k: sorted(v) for k, v in sorted(keys.items())},
        }

    # -------------------------------------------------------------- discover

    def _touches_t3(self, path: str) -> bool:
        key = path_key(path, home=self.home)
        bases = [path_key(self.home / ".t3", home=self.home)]
        if self.t3_data_dir is not None:
            bases.append(path_key(self.t3_data_dir, home=self.home))
        return any(is_under(key, b) for b in bases)

    def _match_roots(self, paths: list[str], roots: list[str]) -> list[str | None]:
        """Longest root containing each path. Only the *resolved* path counts (``scope.location_inside``): a link
        inside a registered project that leads out of it is not part of that project."""
        root_keys = [(r, path_keys(r, home=self.home)) for r in roots if is_absolute_location(r, home=self.home)]
        out: list[str | None] = []
        for p in paths:
            hits = [r for r, rk in root_keys if location_inside(p, rk, home=self.home)]
            out.append(max(hits, key=len) if hits else None)
        return out

    def _attribute(self, raw: Any, allowed_roots: list[str], lineage_roots: list[str] | None = None) -> dict[str, Any]:
        """Evaluate every workspace URI of a conversation. The verdict itself belongs to the scope module.

        ``lineage_roots`` (default: ``allowed_roots``) are all project roots known for this source; they only decide
        whether a parent and its child belong to the same project.
        """
        paths, issues = parse_workspace_uris(raw)
        forbidden: str | None = None
        for p in paths:
            # A workspace inside the T3 data directory is refused lexically, without touching that directory.
            reason = "sensitive_dir" if self._touches_t3(p) else forbidden_root_reason(p, home=self.home)
            if reason:
                forbidden = reason
                break
        matched: list[str | None] = []
        lineage_matched: list[str | None] = []
        if forbidden is None:
            matched = self._match_roots(paths, allowed_roots)
            lineage_matched = (
                matched
                if lineage_roots is None or lineage_roots == allowed_roots
                else self._match_roots(paths, lineage_roots)
            )
        distinct = {m for m in matched if m}
        if forbidden:
            code = "forbidden_root"
        elif not paths and not issues:
            code = "unattributed"
        elif issues or (distinct and None in matched):
            code = "workspace_unverified"
        elif not distinct:
            code = "unattributed"  # no workspace lies in a registered project: nothing is ambiguous about that
        elif len(distinct) > 1:
            code = "ambiguous_workspace"
        else:
            code = "ok"
        return {
            "workspace_paths": paths,
            "workspace_issues": issues,
            "attribution_code": code,
            "forbidden_reason": forbidden,
            "matched_root": next(iter(distinct)) if len(distinct) == 1 and None not in matched else None,
            "attributed": code == "ok" and len(distinct) == 1,
            # The working directory of a single clean workspace, whether or not a project claims it.
            "cwd": paths[0] if len(paths) == 1 and not forbidden and not issues else None,
            "lineage_matched": lineage_matched,
        }

    def _lineage(self, cid: str, index: _Index, facts: dict[str, dict[str, Any]]) -> tuple[str | None, str]:
        """``(parent, code)`` where ``code`` is ``""`` (no parent), ``"verified"`` or the reason it is not."""
        parent = index.parent_of.get(cid)
        if parent is None:
            return None, ""
        if cid in index.conflicts:
            return parent, "parent_conflict"
        if parent not in index.rows:
            return parent, "parent_unknown"  # other root, deleted, or an id that cannot be a path segment
        visited = {cid}
        node: str | None = parent
        depth = 0
        while node is not None:
            if node in visited:
                return parent, "parent_cycle"
            if node in index.conflicts:
                return parent, "parent_conflict"  # an ancestor with two declared parents taints the whole chain
            ancestor = facts.get(node)
            if ancestor is not None and (
                ancestor["workspace_issues"] or ancestor["attribution_code"] == "forbidden_root"
            ):
                return parent, "parent_cross_project"
            visited.add(node)
            depth += 1
            if depth > MAX_LINEAGE_DEPTH:
                return parent, "parent_depth_exceeded"
            node = index.parent_of.get(node)
        mine, theirs = facts[cid], facts[parent]
        if "forbidden_root" in (mine["attribution_code"], theirs["attribution_code"]):
            return parent, "parent_cross_project"
        if mine["workspace_issues"]:
            return parent, "parent_cross_project"
        parents = [
            (path_keys(p, home=self.home), m)
            for p, m in zip(theirs["workspace_paths"], theirs["lineage_matched"], strict=True)
        ]
        for p, project in zip(mine["workspace_paths"], mine["lineage_matched"], strict=True):
            # Inside a parent workspace once links are resolved, and claimed by the same project as that workspace:
            # a project nested in the parent's project is another project.
            if not any(location_inside(p, keys, home=self.home) and project == m for keys, m in parents):
                return parent, "parent_cross_project"
        return parent, "verified"

    def _facts(
        self, index: _Index, allowed_roots: list[str], lineage_roots: list[str] | None = None
    ) -> dict[str, dict[str, Any]]:
        if lineage_roots is None:
            lineage_roots = list(dict.fromkeys([*allowed_roots, *self._project_roots]))
        return {
            cid: self._attribute(row.get("workspace_uris"), allowed_roots, lineage_roots)
            for cid, row in index.rows.items()
        }

    def discover(self, scope: DiscoveryScope) -> Iterator[SourceRef]:
        """Index metadata only: no transcript, tool output, artifact or ``scratch/`` file is opened here."""
        since = parse_epoch(scope.since_iso or "")
        for root in self.resolve_roots()[0]:
            if not root.path.is_dir():
                continue
            try:
                index = self._read_index(root)
            except SourceFormatError:
                continue  # reported by probe(); one broken root never hides the others
            facts = self._facts(index, list(scope.allowed_roots))
            for cid in sorted(index.rows):
                row, fact = index.rows[cid], facts[cid]
                parent, lineage = self._lineage(cid, index, facts)
                if lineage == "verified":
                    continue  # read as a sub-stream of its parent
                updated = normalize_timestamp(_text(row.get("last_modified_time")) or None)
                stamp = parse_epoch(updated)
                if since is not None and stamp is not None and stamp < since:
                    continue
                if scope.allowed_roots and not fact["attributed"] and not scope.include_unattributed:
                    continue
                step_count = row.get("step_count")
                yield SourceRef(
                    adapter=self.kind,
                    environment=self.environment,
                    store_id=root.store_id,
                    native_id=cid,
                    title=_text(row.get("title")),
                    cwd=fact["cwd"],
                    surface=root.surface,
                    updated_at=updated,
                    originator=_text(row.get("agent_name")) or None,
                    metadata={
                        "workspace_paths": list(fact["workspace_paths"]),
                        "workspace_issues": list(fact["workspace_issues"]),
                        "attribution_code": fact["attribution_code"],
                        "forbidden_reason": fact["forbidden_reason"],
                        "matched_root": fact["matched_root"],
                        "attributed": fact["attributed"],
                        "unattributed_reason": None if fact["attributed"] else fact["attribution_code"],
                        "parent_native_id": parent,
                        "lineage_code": lineage or None,
                        "has_unverified_origin": lineage in _UNVERIFIED_LINEAGE,
                        "root_path": str(root.path),
                        "native_project_id": _text(row.get("project_id")) or None,
                        "native_status": _text(row.get("status")) or None,
                        "step_count": step_count if isinstance(step_count, int) else None,
                    },
                )

    # ------------------------------------------------------------ transcripts

    @staticmethod
    def _transcript(root: AntigravityRoot, cid: str) -> tuple[Path | None, str]:
        """``(file, variant)``; ``(None, "")`` when neither transcript exists. Raises instead of falling back."""
        if not _CID_RE.fullmatch(cid):
            raise SourceFormatError("invalid_conversation_id")
        current = root.path
        for part in ("brain", cid, ".system_generated", "logs"):
            current = current / part
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                return None, ""
            except OSError as exc:
                raise SourceFormatError("transcript_path_unreadable") from exc
            if not stat.S_ISDIR(st.st_mode):  # a link or a file where a directory belongs
                raise SourceFormatError("transcript_path_unsafe")
        for name, variant in (("transcript_full.jsonl", "full"), ("transcript.jsonl", "compact")):
            path = current / name
            try:
                st = os.lstat(path)
            except FileNotFoundError:
                continue  # only a file that does not exist lets the next variant be used
            except OSError as exc:
                raise SourceFormatError(f"transcript_{variant}_unreadable") from exc
            if not stat.S_ISREG(st.st_mode):
                raise SourceFormatError(f"transcript_{variant}_unsafe")
            if not os.access(path, os.R_OK):
                raise SourceFormatError(f"transcript_{variant}_unreadable")
            return path, variant
        return None, ""

    def _gap(self, ref: SourceRef, code: str) -> SourceBatch:
        return SourceBatch(
            ref=ref,
            source_unavailable=True,
            completeness="unknown",
            next_cursor=None,
            adapter_version=self.version,
            surface=ref.surface,
            parse_warnings=[f"source_gap:{code}"],
        )

    def read_delta(self, ref: SourceRef, cursor: AdapterCursor | None) -> SourceBatch:
        """Read new events. Pass ``cursor=None`` for the complete conversation including verified sub-agents."""
        root = self._root_for(ref.store_id)
        if root is None or ref.adapter != self.kind or ref.environment != self.environment:
            return self._gap(ref, "store_unknown")
        cid = ref.native_id
        if not _CID_RE.fullmatch(cid):
            return self._gap(ref, "invalid_conversation_id")
        path, variant = self._transcript(root, cid)
        if path is None:
            return self._gap(ref, "transcript_missing")

        batch = SourceBatch(ref=ref, adapter_version=self.version, surface=root.surface)
        index: _Index | None
        try:
            index = self._read_index(root)
        except SourceFormatError as exc:
            index = None
            batch.completeness = "partial"
            batch.has_unverified_origin = True  # lineage cannot be checked
            batch.parse_warnings.append(f"index_unavailable:{exc if str(exc) in _SQLITE_CODES else 'db_unreadable'}")
        facts = self._facts(index, []) if index is not None else {}
        fact = facts.get(cid)
        if index is not None and fact is None:
            batch.has_unverified_origin = True
            batch.parse_warnings.append("index_row_missing")
        cwd = ref.cwd or (fact["cwd"] if fact else None)
        if fact:
            batch.cwds_observed = list(fact["workspace_paths"])
        elif ref.cwd:
            batch.cwds_observed = [ref.cwd]
        if index is not None and fact is not None:
            parent, lineage = self._lineage(cid, index, facts)
            if lineage in _UNVERIFIED_LINEAGE:
                batch.has_unverified_origin = True
                batch.parse_warnings.append(lineage)
            # The batch always names its parent, also for a ref that was rebuilt from stored state and carries no
            # discovery metadata: the privacy check of the caller looks the parent up in this very store.
            ref = replace(
                ref,
                metadata={
                    **(ref.metadata or {}),
                    "parent_native_id": parent,
                    "lineage_code": lineage or None,
                    "has_unverified_origin": lineage in _UNVERIFIED_LINEAGE,
                },
            )
            batch.ref = ref

        start = cursor if cursor is not None else AdapterCursor(source_key=ref.source_key)
        sub_cursors: dict[str, Any] = dict(start.extra.get("children") or {})
        main = self._parse(root, cid, path, variant, start, cwd, stream_key=MAIN_STREAM_KEY, prefix="")
        row = index.rows.get(cid, {}) if index is not None else {}
        provider = {
            "kind": "native_session",
            "driver": "antigravity",
            "native_id": cid,
            "store_id": root.store_id,
            "strength": "strong",
            "surfaces": [root.surface],
        }
        batch.streams.append(
            RawStream(
                MAIN_STREAM_KEY,
                "main",
                title=_text(row.get("title")) or ref.title or "",
                cwd=cwd,
                status="running" if main.open_turn else "completed",
                provider_refs=[provider],
            )
        )
        parsed: list[tuple[str, _Parsed]] = [("", main)]
        next_children: dict[str, Any] = {}
        if index is not None:
            self._read_children(root, cid, index, facts, batch, parsed, sub_cursors, next_children, cwd)

        for label, body in parsed:
            batch.events.extend(body.events)
            batch.attachments.extend(body.attachments.values())
            batch.parse_warnings.extend(f"{label}{w}" for w in body.warnings)
            if body.completeness != "complete":
                batch.completeness = "partial"
        for event in batch.events:
            event.source_surface = root.surface
        batch.provider_bindings = [provider]
        nxt = main.cursor or start
        nxt.source_key = ref.source_key
        nxt.extra["children"] = {**sub_cursors, **next_children}
        nxt.extra["changed"] = bool(nxt.extra.get("changed")) or any(
            isinstance(c, dict) and c["extra"].get("changed") for c in next_children.values()
        )
        batch.next_cursor = nxt
        return batch

    def _read_children(
        self,
        root: AntigravityRoot,
        cid: str,
        index: _Index,
        facts: dict[str, dict[str, Any]],
        batch: SourceBatch,
        parsed: list[tuple[str, _Parsed]],
        sub_cursors: dict[str, Any],
        next_children: dict[str, Any],
        cwd: str | None,
    ) -> None:
        children: dict[str, list[str]] = {}
        for child, parent in index.parent_of.items():
            children.setdefault(parent, []).append(child)
        visited = {cid}
        queue: list[tuple[str, int]] = [(cid, 0)]
        nodes = 0

        def truncate(code: str) -> None:
            batch.completeness = "partial"
            batch.parse_warnings.append(f"subagent_truncated:{code}")

        while queue:
            parent_id, depth = queue.pop(0)
            parent_key = MAIN_STREAM_KEY if parent_id == cid else f"subagent:{parent_id}"
            for child in sorted(children.get(parent_id, [])):
                if child in visited:
                    continue
                visited.add(child)
                if child not in index.rows:
                    continue
                child_key = SourceRef(
                    adapter=self.kind, environment=self.environment, store_id=root.store_id, native_id=child
                ).source_key
                if self._is_private(child_key):
                    # Withheld with everything below it: no title, no task, no transcript is opened.
                    batch.parse_warnings.append("subagent_withheld:private")
                    continue
                _, lineage = self._lineage(child, index, facts)
                if lineage != "verified":
                    truncate(lineage)  # conflict, cycle or another project: never merged into this conversation
                    continue
                if depth >= MAX_LINEAGE_DEPTH:
                    truncate("depth_exceeded")
                    continue
                nodes += 1
                if nodes > MAX_LINEAGE_NODES:
                    truncate("node_limit")
                    return
                key = f"subagent:{child}"
                title = _text(index.rows[child].get("title"))
                failure = ""
                try:
                    path, variant = self._transcript(root, child)
                except SourceFormatError as exc:
                    path, variant, failure = None, "", str(exc)
                batch.tasks.append(
                    RawTask(f"spawn:{child}", parent_key, None, key if path is not None else None, title=title or None)
                )
                if path is None:
                    truncate(failure or "transcript_missing")
                    continue
                raw = sub_cursors.get(child)
                sub_cursor = (
                    AdapterCursor(**raw)
                    if isinstance(raw, dict)
                    else AdapterCursor(source_key=f"{batch.ref.source_key}{child}")
                )
                child_cwd = facts[child]["cwd"] or cwd
                try:
                    body = self._parse(
                        root, child, path, variant, sub_cursor, child_cwd, stream_key=key, prefix=f"{child}:"
                    )
                except SourceFormatError as exc:
                    truncate(str(exc))
                    continue
                next_children[child] = asdict(body.cursor) if body.cursor else raw
                batch.streams.append(
                    RawStream(
                        key,
                        "subagent",
                        parent_local_key=parent_key,
                        status="running" if body.open_turn else "completed",
                        title=title,
                        cwd=child_cwd,
                        provider_refs=[
                            {
                                "kind": "native_session",
                                "driver": "antigravity",
                                "native_id": child,
                                "store_id": root.store_id,
                                "strength": "strong",
                            }
                        ],
                    )
                )
                parsed.append(("subagent: ", body))
                queue.append((child, depth + 1))

    # ----------------------------------------------------------------- parse

    def _parse(
        self,
        root: AntigravityRoot,
        cid: str,
        path: Path,
        variant: str,
        cursor: AdapterCursor,
        cwd: str | None,
        *,
        stream_key: str,
        prefix: str,
    ) -> _Parsed:
        out = _Parsed(variant=variant)
        previous = cursor.extra.get("variant")
        saved_eof = cursor.extra.get("eof")
        children = cursor.extra.get("children")
        if previous not in (None, variant) or cursor.extra.get("format_version") not in (
            None,
            TRANSCRIPT_FORMAT_VERSION,
        ):
            # Another file now backs this conversation: start over in a new generation. Event keys do not depend on
            # the variant, so nothing is duplicated downstream.
            out.warnings.append(f"variant_changed:{previous}_to_{variant}")
            cursor = AdapterCursor(source_key=cursor.source_key, generation=cursor.generation + 1)
            saved_eof = None
        stream = JsonlStream(path, cursor)
        stream.cursor.extra.pop("children", None)
        resumed = cursor.byte_offset > 0
        turn_step: int | None = cursor.extra.get("user_step") if resumed else None
        truncated = bool(cursor.extra.get("truncated_seen")) if resumed else False
        last_step = int(cursor.extra.get("last_step_index") or -1) if resumed else -1
        turn_start: Any = None
        events: dict[str, RawEvent] = {}
        pending: list[RawEvent] = []  # tool calls still waiting for their result record
        last_text: RawEvent | None = None
        last_text_done = False
        tool_after_text = False
        counters: Counter[str] = Counter()

        def close_turn() -> bool:
            """Promote the turn's last visible answer; ``True`` when the turn is complete."""
            nonlocal last_text, tool_after_text, last_text_done
            # Text before the first question answers nothing and stays a progress note.
            done = turn_step is not None and last_text is not None and last_text_done and not tool_after_text
            if done and last_text is not None:
                last_text.type = "assistant_final"
            last_text, tool_after_text, last_text_done = None, False, False
            return done

        try:
            for _line_no, raw in stream:
                if stream.was_reset and resumed:
                    resumed, turn_step, truncated, last_step = False, None, False, -1
                    events.clear()
                    pending.clear()
                    last_text, tool_after_text, last_text_done = None, False, False
                rec = strip_reasoning(raw)  # reasoning is gone before anything below looks at the record
                if not isinstance(rec, dict):
                    counters["reasoning_record_dropped"] += 1  # a record that is reasoning as a whole
                    continue
                step = rec.get("step_index")
                if isinstance(step, bool) or not isinstance(step, int) or step < 0:
                    counters["missing_step_index"] += 1
                    continue
                last_step = max(last_step, step)
                if rec.get("truncated_fields"):
                    truncated = True
                rtype = rec.get("type")
                ts = normalize_timestamp(rec.get("created_at"))
                was_cut = "content" in (rec.get("truncated_fields") or [])
                turn = None if turn_step is None else f"{prefix}user:{turn_step}"
                base: dict[str, Any] = {
                    "local_stream_key": stream_key,
                    "ordinal": 0,
                    "created_at": ts,
                    "cwd": cwd,
                }

                if rtype == "USER_INPUT":
                    if rec.get("source") != "USER_EXPLICIT":
                        counters["injected_input_ignored"] += 1
                        continue
                    close_turn()
                    pending.clear()
                    turn_step, turn_start = step, stream.record_start
                    turn = f"{prefix}user:{step}"
                    raw_text = _visible_text(rec.get("content"))
                    text = strip_wrappers(raw_text)
                    if not text and rec.get("media") and not prefix:
                        text = MEDIA_PLACEHOLDER  # an image-only question still opens a visible turn
                    if not text:
                        continue
                    agent = bool(prefix) or (
                        text != MEDIA_PLACEHOLDER and is_agent_authored(raw_text, "antigravity", None)
                    )
                    flags = ["agent_authored"] if agent else []
                    if rec.get("media"):
                        flags.append("media_omitted")
                    if was_cut:
                        flags.append("truncated")
                    key = f"{prefix}step:{step}:user:0"
                    events[key] = RawEvent(
                        key,
                        type="system_notification" if agent else "user_message",
                        turn_key=turn,
                        text=text,
                        flags=flags,
                        **base,
                    )
                elif rtype == "PLANNER_RESPONSE":
                    text = _visible_text(rec.get("content")).strip()
                    calls = rec.get("tool_calls")
                    calls = [c for c in calls if isinstance(c, dict)] if isinstance(calls, list) else []
                    if text:
                        key = f"{prefix}step:{step}:assistant:0"
                        event = RawEvent(
                            key,
                            type="assistant_progress",
                            turn_key=turn,
                            text=text,
                            flags=["truncated"] if was_cut else [],
                            **base,
                        )
                        events[key] = event
                        last_text, tool_after_text = event, False
                        last_text_done = rec.get("status") == "DONE" and not was_cut
                    if calls:
                        tool_after_text = True
                        pending.clear()
                    for n, call in enumerate(calls):
                        key = f"{prefix}step:{step}:tool:{n}"
                        event = self._tool(call, key, turn, base, root, cid, out)
                        events[key] = event
                        pending.append(event)
                elif rtype == "GENERIC":
                    # ``content`` is raw tool output and is never read. Only a result that belongs to a known call is
                    # reported, as a status.
                    tool_after_text = True
                    if not pending:
                        counters["uncorrelated_tool_output"] += 1
                        continue
                    call = pending.pop(0)
                    word = _STATUS_WORDS.get(str(rec.get("status") or "").upper(), "unknown")
                    flags = [f"status:{word}"]
                    code = rec.get("exit_code")
                    if isinstance(code, int) and not isinstance(code, bool):
                        flags.append(f"exit_code:{code}")
                    label = call.tool_name if call.tool_name in _KNOWN_TOOLS else "tool"
                    key = f"{prefix}step:{step}:tool_result:0"
                    events[key] = RawEvent(
                        key,
                        type="tool_summary",
                        turn_key=turn,
                        text=f"{label}: {word}",
                        flags=flags,
                        tool_name=call.tool_name,
                        tool_paths=list(call.tool_paths),
                        cited_thread_ids=list(call.cited_thread_ids),
                        **base,
                    )
                elif rtype == "SYSTEM_MESSAGE":
                    code = next(
                        (
                            str(rec[k]).upper()
                            for k in ("code", "subtype", "kind", "notification")
                            if isinstance(rec.get(k), str)
                        ),
                        "",
                    )
                    notice = _SYSTEM_NOTICES.get(code)
                    if notice is None:
                        counters["system_message_withheld"] += 1
                        continue
                    key = f"{prefix}step:{step}:system:0"
                    events[key] = RawEvent(
                        key,
                        type="system_notification",
                        turn_key=turn,
                        text=notice,
                        flags=[f"notice:{code.lower()}"],
                        **base,
                    )
                else:
                    counters["unknown_event_type"] += 1
        except (OSError, UnicodeDecodeError) as exc:
            if variant == "full":
                raise SourceFormatError("transcript_full_unreadable") from exc
            raise SourceFormatError("transcript_compact_unreadable") from exc

        if variant == "full" and not events and stream.gaps and not stream.pending_tail and last_step < 0:
            # The preferred file exists but holds nothing usable: say so instead of quietly using the short one.
            raise SourceFormatError("transcript_full_corrupt")
        complete_turn = close_turn()
        out.open_turn = turn_step is not None and not complete_turn
        out.events = list(events.values())
        for n, event in enumerate(out.events, 1):
            event.ordinal = n
        self._artifacts(root, cid, out)

        out.cursor = stream.cursor_at(turn_start if out.open_turn and turn_start is not None else None)
        eof = list(stream.position)
        out.cursor.extra.update(
            variant=variant,
            format_version=TRANSCRIPT_FORMAT_VERSION,
            last_step_index=last_step,
            truncated_seen=truncated,
            user_step=turn_step,
            changed=eof != saved_eof,
            eof=eof,
        )
        if children:
            out.cursor.extra["children"] = children
        out.warnings.extend(stream.warnings)
        out.warnings.extend(f"{name}:{n}" for name, n in sorted(counters.items()))
        partial = (
            variant != "full"
            or truncated
            or stream.completeness != "complete"
            or counters["unknown_event_type"]
            or counters["missing_step_index"]
        )
        if variant != "full":
            out.warnings.append("degraded:compact_transcript")
        if truncated:
            out.warnings.append("truncated_fields")
        out.completeness = "partial" if partial else "complete"
        return out

    def _tool(
        self,
        call: dict[str, Any],
        key: str,
        turn_key: str | None,
        base: dict[str, Any],
        root: AntigravityRoot,
        cid: str,
        out: _Parsed,
    ) -> RawEvent:
        """Name of a listed tool plus file names; arguments are inspected for paths but never copied."""
        raw_name = call.get("name")
        name = raw_name if isinstance(raw_name, str) and _TOOL_NAME_RE.fullmatch(raw_name) else "tool"
        args = call.get("args")
        cwd = base["cwd"]
        named: list[str] = []  # paths in arguments that are meant to hold one
        other: list[str] = []  # anything else that looks like a path; checked for sensitivity all the same
        cited: list[str] = []
        command = ""

        def walk(value: Any, key_name: str, depth: int) -> None:
            nonlocal command
            if depth > 8:
                return
            k = _norm_key(key_name)
            if isinstance(value, dict):
                for inner_key, inner in value.items():
                    walk(inner, str(inner_key), depth + 1)
            elif isinstance(value, list):
                for inner in value[:200]:
                    walk(inner, key_name, depth + 1)
            elif isinstance(value, str) and value and len(value) < 8192:
                if k in _CITED_ARG_KEYS:
                    cited.append(value)
                if k in _COMMAND_ARG_KEYS:
                    command = command or value
                    other.extend(command_paths(value))
                elif k in _PATH_ARG_KEYS:
                    named.append(value)
                elif _ABS_PATH_RE.match(value) and "\n" not in value:
                    other.append(value)

        walk(args, "", 0)
        paths = list(dict.fromkeys([*named, *other]))
        for p in paths:
            cited.extend(m for m in _BRAIN_REF_RE.findall(p))
        cited.extend(cited_threads_from_tool(name, args, paths))
        cited = [c for c in dict.fromkeys(cited) if c.lower() != cid.lower()]

        listed = name in _KNOWN_TOOLS
        if name in _PATH_TOOLS and named:
            shown = [display_path(p, cwd) for p in named]
            text = f"{name}: {', '.join(shown[:5])}" + (f" (+{len(shown) - 5} more)" if len(shown) > 5 else "")
        elif name in _SHELL_TOOLS and (m := _PROGRAM_RE.match(command)):
            text = f"{name}: {display_path(m.group(1), None)}"
        else:
            text = name if listed else "tool"
        event = RawEvent(
            key,
            type="tool_summary",
            turn_key=turn_key,
            text=text,
            flags=[] if listed else ["tool_unlisted"],
            tool_name=name,
            tool_paths=paths,
            cited_thread_ids=cited,
            **base,
        )
        if name in _WRITE_TOOLS:
            brain_keys = path_keys(root.brain, home=self.home)
            for p in named:
                absolute = p if os.path.isabs(p) or not cwd else os.path.normpath(os.path.join(cwd, p))
                if not os.path.isabs(absolute):
                    continue
                if any(is_under(path_key(absolute, home=self.home), b) for b in brain_keys):
                    continue  # managed artifacts are listed from the conversation directory itself
                ref_id = f"fc:{absolute}"
                out.attachments[ref_id] = RawAttachmentRef(
                    ref_id,
                    absolute.replace("\\", "/").rsplit("/", 1)[-1],
                    local_path=absolute,
                    logical_path_hint=logical_hint(absolute, cwd),
                    message_key=key,
                    recorded_at=base["created_at"],
                    origin="file_change",
                )
        return event

    # -------------------------------------------------------------- artifacts

    @staticmethod
    def _artifacts(root: AntigravityRoot, cid: str, out: _Parsed) -> None:
        """Plain files directly inside ``brain/<id>/``. Internal directories, links and ``*.pb`` are never listed."""
        base = root.brain / cid
        if not _is_plain_dir(base):
            return
        skipped = 0
        try:
            with os.scandir(base) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            out.warnings.append("artifacts_unreadable")
            return
        for entry in entries:
            name = entry.name
            if name.casefold() in _ARTIFACT_EXCLUDED or name.startswith("."):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                skipped += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                if stat.S_ISLNK(st.st_mode):
                    skipped += 1
                continue
            if name.lower().endswith(".pb"):
                continue
            try:
                logical = normalize_logical_path(f"artifacts/{name}")
            except PathPolicyError:
                skipped += 1
                continue
            if logical != f"artifacts/{name}" or is_blacklisted_path(name)[0]:
                skipped += 1
                continue
            ref_id = f"artifact:{cid}:{name}"
            out.attachments[ref_id] = RawAttachmentRef(
                ref_id,
                name,
                local_path=str(base / name),
                logical_path_hint=logical,
                mime=mimetypes.guess_type(name)[0],
                recorded_at=normalize_timestamp(st.st_mtime),
                origin="artifact",
            )
        if skipped:
            out.warnings.append(f"artifact_withheld:{skipped}")

    # ----------------------------------------------------------- resolve_file

    def resolve_file(self, file_ref: RawAttachmentRef) -> ResolvedFile:
        if file_ref.origin != "artifact":
            return resolve_local_file(file_ref)
        mime = file_ref.mime or mimetypes.guess_type(file_ref.display_name)[0] or "application/octet-stream"
        path = Path(file_ref.local_path or "")
        if not file_ref.local_path or not path.is_absolute():
            return ResolvedFile(file_ref, False, mime=mime, error="no_local_original")
        name, cid = path.name, path.parent.name
        if name.casefold() in _ARTIFACT_EXCLUDED or name.lower().endswith(".pb") or not _CID_RE.fullmatch(cid):
            return ResolvedFile(file_ref, False, mime=mime, error="not_an_artifact")
        for root in self.resolve_roots()[0]:
            base = root.brain / cid
            if path_key(path.parent) != path_key(base):
                continue
            if is_blacklisted_path(name)[0]:
                return ResolvedFile(file_ref, False, mime=mime, error="blacklisted")
            if name.startswith("."):
                return ResolvedFile(file_ref, False, mime=mime, error="not_an_artifact")  # hidden: never listed
            # Contained in the *root*: ``brain`` and ``<cid>`` are then components below it and may not be links.
            # The read is bound to the file that passed this check (no follow, same device and inode).
            store = root.path
            return hash_validated_file(
                file_ref, path, mime, lambda store=store: validate_local_file_safe(path, [store])
            )
        return ResolvedFile(file_ref, False, mime=mime, error="outside_antigravity_roots")


__all__ = [
    "ANTIGRAVITY_ROOTS_ENV",
    "AntigravityAdapter",
    "AntigravityRoot",
    "file_uri_to_path",
    "parse_workspace_uris",
    "strip_reasoning",
]
