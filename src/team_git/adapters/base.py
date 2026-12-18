"""Shared read-only ingestion primitives for transcript adapters.

* :class:`JsonlStream` - incremental JSONL / ``.jsonl.zst`` reader. Every record that cannot be used is reported in
  ``warnings`` and counted in ``gaps``; nothing is dropped silently.
* :func:`open_sqlite_readonly` - WAL-aware read-only SQLite access that never writes next to a client's database.
* Small helpers for timestamps, store identity, tool-path extraction and attachment resolution.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import mimetypes
import os
import re
import shlex
import sqlite3
import stat
import sys
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

import zstandard

from team_git.models import AdapterCursor, Completeness, RawAttachmentRef, ResolvedFile
from team_git.security.paths import validate_local_file_safe

ADAPTER_VERSION = "1.1.0"
MAX_LINE_BYTES = 64 * 1024 * 1024
_FINGERPRINT_BYTES = 4096
MAX_REPORTED_WARNINGS = 50


class SourceFormatError(RuntimeError):
    """The client changed its on-disk format; the adapter must stop that source instead of guessing."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


COARSE_COUNT_LABELS: tuple[str, ...] = ("0", "1-9", "10-99", "100-999", "1000+")


def coarse_count(n: Any) -> str:
    """A count without telling it (``--dump-schema``): ``0``, ``1-9``, ``10-99``, ``100-999`` or ``1000+``."""
    if isinstance(n, str) and n in COARSE_COUNT_LABELS:
        return n
    if not isinstance(n, int) or isinstance(n, bool) or n <= 0:
        return "0"
    for limit, label in ((10, "1-9"), (100, "10-99"), (1000, "100-999")):
        if n < limit:
            return label
    return "1000+"


def normalize_timestamp(value: Any) -> str:
    """Return UTC RFC 3339 with milliseconds (``2026-12-16T10:00:00.000Z``) or ``""`` when unusable."""
    if value is None or value == "" or isinstance(value, bool):
        return ""
    try:
        if isinstance(value, (int, float)):
            seconds = float(value)
            while seconds > 1e11:  # ms / us / ns epochs
                seconds /= 1000.0
            dt = datetime.fromtimestamp(seconds, tz=UTC)
        else:
            dt = datetime.fromisoformat(str(value).strip())
            dt = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        return ""
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_epoch(value: str) -> float | None:
    ts = normalize_timestamp(value)
    return datetime.fromisoformat(ts).timestamp() if ts else None


def store_id_for(root: Path) -> str:
    """Opaque identity of one configuration root, so equal native ids under different roots never merge."""
    real = os.path.realpath(Path(root).expanduser())
    if os.name == "nt":
        real = os.path.normcase(real)
    return hashlib.sha256(real.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]


def is_within(path: str | None, roots: Iterable[str]) -> bool:
    if not path:
        return False
    target = os.path.normcase(os.path.realpath(os.path.expanduser(path)))
    for root in roots:
        base = os.path.normcase(os.path.realpath(os.path.expanduser(root)))
        if target == base or target.startswith(base.rstrip(os.sep) + os.sep):
            return True
    return False


# ---------------------------------------------------------------------------
# Incremental JSONL
# ---------------------------------------------------------------------------


class _ZstdRaw(io.RawIOBase):
    """Multi-frame zstd reader that, unlike ``stream_reader``, notices a truncated last frame."""

    def __init__(self, path: Path) -> None:
        self._fh = path.open("rb")
        self._dobj: Any = None
        self._input = b""
        self._out = b""
        self.truncated = False

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        while not self._out:
            if not self._input:
                self._input = self._fh.read(1 << 18)
                if not self._input:
                    self.truncated = self._dobj is not None
                    return 0
            if self._dobj is None:
                self._dobj = zstandard.ZstdDecompressor().decompressobj()
            self._out = self._dobj.decompress(self._input)
            if self._dobj.eof:
                self._input, self._dobj = self._dobj.unused_data, None
            else:
                self._input = b""
        n = min(len(buffer), len(self._out))
        buffer[:n] = self._out[:n]
        self._out = self._out[n:]
        return n

    def close(self) -> None:
        self._fh.close()
        super().close()


def _open_stream(path: Path) -> BinaryIO:
    if path.name.endswith(".zst"):
        return io.BufferedReader(_ZstdRaw(path), buffer_size=1 << 20)  # type: ignore[return-value]
    return path.open("rb")


@dataclass(frozen=True)
class _Mark:
    offset: int = 0
    line_no: int = 0
    last_line_sha: str = ""
    tail_start: int = 0
    tail_len: int = 0
    head: bytes = b""
    gaps: int = 0


@dataclass
class JsonlStream:
    """Iterate ``(line_no, record)`` from where ``cursor`` stopped.

    Offsets are positions in the *decompressed* stream, so a session that gets compressed or moved to an archive keeps
    its cursor. When the consumed prefix no longer matches (rewrite, truncation), the stream restarts from zero with
    ``generation + 1`` and ``was_reset`` set. An unterminated, unparsable last line is left for the next read.
    """

    path: Path
    cursor: AdapterCursor
    warnings: list[str] = field(default_factory=list)
    gaps: int = 0
    was_reset: bool = False
    pending_tail: bool = False
    record_start: _Mark = field(default_factory=_Mark)  # position just before the record being yielded
    _mark: _Mark = field(default_factory=_Mark)
    _head: bytes = b""

    def __post_init__(self) -> None:
        self.cursor = copy.deepcopy(self.cursor)
        c = self.cursor
        self._mark = _Mark(
            c.byte_offset,
            c.line_no,
            c.last_line_sha,
            int(c.extra.get("tail_start") or 0),
            int(c.extra.get("tail_len") or 0),
        )
        self.gaps = int(c.extra.get("gaps") or 0)

    def _warn(self, code: str, line_no: int | None = None) -> None:
        if len(self.warnings) < MAX_REPORTED_WARNINGS:
            self.warnings.append(f"{code}" + (f" at line {line_no}" if line_no is not None else ""))

    def _gap(self, code: str, line_no: int) -> None:
        self.gaps += 1
        self._warn(code, line_no)

    def _prefix_intact(self, fh: BinaryIO) -> bool:
        """Advance ``fh`` to the stored offset and check head/tail fingerprints of the consumed prefix."""
        c, m = self.cursor, self._mark
        head_len = int(c.extra.get("head_len") or 0)
        head = fh.read(head_len)
        if len(head) != head_len or hashlib.sha256(head).hexdigest() != c.extra.get("head_sha"):
            return False
        self._head = head

        def skip_to(target: int, pos: int) -> int:
            if not self.path.name.endswith(".zst"):
                return fh.seek(target)
            while pos < target:
                chunk = fh.read(min(1 << 20, target - pos))
                if not chunk:
                    break
                pos += len(chunk)
            return pos

        if m.tail_start >= head_len:
            if skip_to(m.tail_start, head_len) != m.tail_start:
                return False
            tail = fh.read(m.tail_len)
            pos = m.tail_start + len(tail)
        else:  # the whole consumed prefix is tiny
            extra = fh.read(max(0, m.tail_start + m.tail_len - head_len))
            tail = (head + extra)[m.tail_start : m.tail_start + m.tail_len]
            pos = head_len + len(extra)
        if len(tail) != m.tail_len or hashlib.sha256(tail).hexdigest() != m.last_line_sha:
            return False
        if pos > m.offset:
            return False
        return skip_to(m.offset, pos) == m.offset

    def _restart(self) -> None:
        self.was_reset = True
        self.gaps = 0
        self._mark = _Mark()
        self._head = b""
        self.cursor.generation += 1
        self.cursor.last_id = ""
        self.cursor.extra.clear()
        self._warn("source_rewritten: re-reading from the start")

    def __iter__(self) -> Iterator[tuple[int, dict[str, Any]]]:
        st = self.path.stat()
        fh = _open_stream(self.path)
        try:
            if self._mark.offset > 0:
                shrunk = not self.path.name.endswith(".zst") and st.st_size < self._mark.offset
                try:
                    intact = not shrunk and self._prefix_intact(fh)
                except zstandard.ZstdError:
                    intact = False
                if not intact:
                    fh.close()
                    self._restart()
                    fh = _open_stream(self.path)
            self.cursor.inode = st.st_ino
            self.cursor.updated_at = normalize_timestamp(st.st_mtime)
            yield from self._read(fh)
        finally:
            fh.close()
            self._save()

    def _read(self, fh: BinaryIO) -> Iterator[tuple[int, dict[str, Any]]]:
        pos = self._mark.offset
        while True:
            try:
                line = fh.readline(MAX_LINE_BYTES + 1)
                oversized = len(line) > MAX_LINE_BYTES
                size = len(line)
                while oversized and not line.endswith(b"\n"):
                    line = fh.readline(MAX_LINE_BYTES)
                    if not line:
                        break
                    size += len(line)
            except (zstandard.ZstdError, EOFError, OSError) as exc:
                self._gap(f"compressed_stream_damaged ({type(exc).__name__})", self._mark.line_no + 1)
                return
            if size == 0:
                if isinstance(getattr(fh, "raw", None), _ZstdRaw) and fh.raw.truncated:  # type: ignore[attr-defined]
                    self.pending_tail = True
                    self._warn("compressed_stream_truncated", self._mark.line_no + 1)
                return
            complete = line.endswith(b"\n")
            start, pos = pos, pos + size
            line_no = self._mark.line_no + 1
            if oversized:
                if not complete:
                    self.pending_tail = True
                    return
                self._consume(start, b"", pos, line_no)
                self._gap("oversized_line_skipped", line_no)
                continue
            body = line.strip()
            if not body:
                if not complete:
                    return  # half of a CRLF; wait for the rest
                # A lone terminator may complete a record accepted earlier without one.
                closes_open = bool(start and self.cursor.extra.get("open_line"))
                self._mark = replace(self._mark, offset=pos, line_no=line_no - 1 if closes_open else line_no)
                self.cursor.extra["open_line"] = False
                continue
            try:
                record = json.loads(line.decode("utf-8"))
            except (ValueError, RecursionError) as exc:
                if not complete:
                    self.pending_tail = True
                    self._warn("incomplete_last_line", line_no)
                    return
                self._consume(start, line, pos, line_no)
                self._gap("undecodable_line" if isinstance(exc, UnicodeDecodeError) else "corrupt_line", line_no)
                continue
            if not complete and not isinstance(record, dict):
                self.pending_tail = True
                return
            self.record_start = replace(self._mark, head=self._head, gaps=self.gaps)
            self._consume(start, line, pos, line_no)
            self.cursor.extra["open_line"] = not complete
            if not isinstance(record, dict):
                self._gap("unexpected_record", line_no)
                continue
            yield line_no, record

    def _consume(self, start: int, line: bytes, end: int, line_no: int) -> None:
        if start == len(self._head) and len(self._head) < _FINGERPRINT_BYTES:
            self._head += line[: _FINGERPRINT_BYTES - len(self._head)]
        tail = line.rstrip(b"\r\n")[:_FINGERPRINT_BYTES]
        self._mark = _Mark(end, line_no, hashlib.sha256(tail).hexdigest(), start, len(tail))

    def cursor_at(self, mark: _Mark | None = None) -> AdapterCursor:
        """Cursor after the last consumed record, or at an earlier ``record_start`` mark of this pass."""
        self._save()
        c = copy.deepcopy(self.cursor)
        if mark is not None:
            self._store(c, mark)
            c.extra["open_line"] = False
        return c

    def _save(self) -> None:
        self._store(self.cursor, replace(self._mark, head=self._head, gaps=self.gaps))

    @staticmethod
    def _store(c: AdapterCursor, m: _Mark) -> None:
        c.byte_offset, c.line_no, c.last_line_sha = m.offset, m.line_no, m.last_line_sha
        c.extra.update(
            tail_start=m.tail_start,
            tail_len=m.tail_len,
            gaps=m.gaps,
            head_len=len(m.head),
            head_sha=hashlib.sha256(m.head).hexdigest(),
        )

    @property
    def position(self) -> tuple[int, int]:
        """``(generation, decompressed offset)`` reached so far."""
        return self.cursor.generation, self._mark.offset

    @property
    def completeness(self) -> Completeness:
        return "partial" if self.gaps or self.pending_tail else "complete"


def read_first_record(path: Path, *, max_lines: int = 1) -> list[dict[str, Any]]:
    """Best-effort peek at the first records of a transcript (discovery metadata only)."""
    out: list[dict[str, Any]] = []
    try:
        with _open_stream(path) as fh:
            for _ in range(max_lines):
                line = fh.readline(MAX_LINE_BYTES)
                if not line:
                    break
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except (OSError, zstandard.ZstdError, EOFError):
        pass
    return out


# ---------------------------------------------------------------------------
# SQLite
# ---------------------------------------------------------------------------


_SIDECARS = ("-wal", "-shm", "-journal")
_Stat = tuple[int, int, int, int]
_Snapshot = tuple[_Stat, tuple[_Stat | None, ...]]
_SHM_MIN_BYTES = 32768  # one WAL-index page; SQLite never leaves a shorter index behind
_WAL_INDEX_VERSION = 3007000


class _SourceMutated(SourceFormatError):
    """The database changed underneath a read; whatever was read must be discarded."""


def _identity(st: os.stat_result) -> _Stat:
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)


def _sqlite_snapshot(path: Path) -> _Snapshot:
    """Identity of the main file and of every sidecar (``None`` = absent). Stat only, never opens."""
    main = _identity(os.stat(path))
    sides: list[_Stat | None] = []
    for suffix in _SIDECARS:
        try:
            sides.append(_identity(os.stat(f"{path}{suffix}")))
        except FileNotFoundError:
            sides.append(None)
    return main, tuple(sides)


def _is_wal_format(path: Path) -> bool:
    """Header bytes 18/19 (file format write / read version) are 2 for a database in WAL journal mode."""
    with open(path, "rb") as fh:
        header = fh.read(20)
    return len(header) >= 20 and header[:16] == b"SQLite format 3\x00" and 2 in (header[18], header[19])


def _wal_index_state(path: Path, wal_size: int) -> str:
    """``"valid"``, ``"torn"`` (a writer is updating it right now) or ``"invalid"`` for the ``-shm`` of ``path``.

    ``mode=ro`` reuses an existing WAL index, but SQLite *rebuilds* - that is, writes - one that is empty, truncated,
    zeroed or from another WAL. Only an index that is initialised, carries the current format and (when frames are
    recorded) the salt of the WAL next to it is left alone. The file is read here, never opened by SQLite.
    """
    shm = f"{path}-shm"
    try:
        if os.stat(shm).st_size < _SHM_MIN_BYTES:
            return "invalid"
        with open(shm, "rb") as fh:
            head = fh.read(96)
        if len(head) < 96:
            return "invalid"
        first, second = head[:48], head[48:96]
        version = int.from_bytes(first[0:4], sys.byteorder)
        if version != _WAL_INDEX_VERSION or first[12] == 0:
            return "invalid"
        if first != second:
            return "torn"  # the two header copies differ only while a commit is being published
        frames = int.from_bytes(first[16:20], sys.byteorder)
        if frames and wal_size >= 32:
            with open(f"{path}-wal", "rb") as fh:
                wal_head = fh.read(32)
            if len(wal_head) < 32 or wal_head[16:24] != first[32:40]:
                return "invalid"
        elif frames:
            return "invalid"  # frames are indexed that the WAL does not hold
    except OSError:
        return "invalid"
    return "valid"


@contextmanager
def open_sqlite_readonly(path: Path) -> Iterator[sqlite3.Connection]:
    """Open another client's database strictly read-only, without ever creating or rewriting a file next to it.

    The path is resolved first, so the sidecars that are inspected are the ones of the file that is opened. The open
    mode follows from the sidecars that exist *before* the database is opened:

    * a non-empty ``-wal`` with a valid ``-shm`` index (or an empty ``-wal`` with one: a live, checkpointed client)
      is read with plain ``mode=ro``, which sees committed WAL frames and reuses the existing index;
    * a non-empty ``-wal`` whose ``-shm`` is missing, empty, truncated or does not belong to it raises
      ``pending_wal_unreadable``: ``mode=ro`` would have to (re)build the index - a write into the client's
      directory - and ``immutable=1`` would silently miss the frames;
    * a ``-shm`` without ``-wal``, or an unusable ``-shm`` next to an empty ``-wal``, raises ``source_busy``;
    * a rollback ``-journal`` is left to SQLite (``mode=ro``) unless the file is in WAL format, where reading could
      create an index (``source_busy``);
    * otherwise the main file is complete on its own and is read with ``mode=ro&immutable=1``.

    Every read runs in one explicit transaction, so all statements of a caller see the same snapshot. Identity
    ``(st_dev, st_ino, st_size, st_mtime_ns)`` of the main file and of every sidecar is compared before opening and
    before closing an ``immutable=1`` read; a difference - also when the read itself failed because of it - raises
    ``source_busy`` and the caller must discard what it read (:func:`read_sqlite_readonly` retries once).

    Every failure is a :class:`SourceFormatError` whose message is a stable code without any local path.
    """
    try:
        p = Path(os.path.realpath(path))
        if not p.is_file():
            raise SourceFormatError("db_missing")
        before = _sqlite_snapshot(p)
        wal, shm, journal = (None if side is None else side[2] for side in before[1])
        if wal is not None and (wal or shm is not None):
            index = "invalid" if shm is None else _wal_index_state(p, wal)
            if index == "torn":
                raise _SourceMutated("source_busy")
            if index != "valid":
                raise SourceFormatError("pending_wal_unreadable" if wal else "source_busy")
            immutable = False
        elif shm is not None:
            raise SourceFormatError("source_busy")  # an index without its WAL: a client is starting or stopping
        elif journal is not None:
            if _is_wal_format(p):
                raise SourceFormatError("source_busy")
            immutable = False  # rollback mode needs no sidecar; SQLite decides whether the journal is hot
        else:
            immutable = True  # no sidecar at all, or only an empty WAL that holds nothing
        uri = p.as_uri()
    except FileNotFoundError as exc:
        raise SourceFormatError("db_missing") from exc
    except OSError as exc:
        raise SourceFormatError("db_unreadable") from exc

    def mutated() -> bool:
        try:
            return _sqlite_snapshot(p) != before
        except OSError:
            return True

    try:
        conn = sqlite3.connect(
            f"{uri}?mode=ro" + ("&immutable=1" if immutable else ""), uri=True, timeout=5.0, isolation_level=None
        )
    except sqlite3.Error as exc:
        raise SourceFormatError("db_unreadable") from exc
    try:
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            # One read transaction for everything the caller does: without it every SELECT of a live WAL database
            # may see a different commit (python's sqlite3 only opens transactions for writes).
            conn.execute("BEGIN")
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlite3.Error as exc:
            if immutable and mutated():
                raise _SourceMutated("source_busy") from exc
            raise SourceFormatError("db_unreadable") from exc
        try:
            yield conn
        except sqlite3.Error as exc:
            if immutable and mutated():
                raise _SourceMutated("source_busy") from exc  # the error is a symptom of the concurrent write
            raise
        if immutable and mutated():
            raise _SourceMutated("source_busy")
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        conn.close()


def read_sqlite_readonly[T](path: Path, reader: Callable[[sqlite3.Connection], T]) -> T:
    """Run ``reader`` on a read-only connection; a result read while the file changed is discarded and read once more.

    A second change raises ``SourceFormatError("source_busy")``. ``reader`` must be free of side effects.
    """
    for attempt in (0, 1):
        try:
            with open_sqlite_readonly(path) as conn:
                result = reader(conn)
        except _SourceMutated:
            if attempt:
                raise
            continue
        return result
    raise SourceFormatError("source_busy")  # pragma: no cover - the loop always returns or raises


def table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    if not re.fullmatch(r"\w+", table):
        raise ValueError("invalid table name")
    return {str(r[1]) for r in conn.execute(f"PRAGMA table_info({table})")}


# ---------------------------------------------------------------------------
# Tool calls
# ---------------------------------------------------------------------------

_PATH_KEYS = ("file_path", "notebook_path", "path", "filename", "file", "target_file", "workdir", "cwd", "dir_path")
_THREAD_ID_KEYS = (
    "threadId",
    "thread_id",
    "conversationId",
    "conversation_id",
    "sessionId",
    "session_id",
    "source_thread_id",
    "childThreadId",
)
_SESSION_FILE_RE = re.compile(
    # Claude: <any config root>/projects/<encoded cwd>/<sid>.jsonl or .../<sid>/subagents/agent-*.jsonl; Codex rollouts.
    r"(?:(?:^|[/\\])projects[/\\][^/\\]+[/\\]|rollout-[0-9T-]+-)"
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=\.jsonl|[/\\]|$)",
    re.IGNORECASE,
)
_TRANSCRIPT_TOOL_RE = re.compile(
    r"(?i)(?:thread|session|conversation|transcript)s?_(?:read|get|search|wait|list_messages)"
    r"|read_thread|(?:^|_)list_events$"
)


def command_paths(command: str) -> list[str]:
    """Path-looking arguments of a shell command, used only for sensitivity checks."""
    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        tokens = command.split()
    out = []
    for token in tokens:
        for piece in re.split(r"[=,;|&<>()\s]+", token):
            piece = piece.strip("\"'`:")
            if (
                piece
                and len(piece) < 1024
                and not piece.startswith(("http://", "https://", "-"))
                and (
                    "/" in piece
                    or "\\" in piece
                    or re.match(r"^\.?[\w-]+(?:\.[\w-]+)+$", piece)
                    or piece.startswith((".env", "id_"))
                )
            ):
                out.append(piece)
    return list(dict.fromkeys(out))[:200]


def tool_paths_from_args(args: Any) -> list[str]:
    """Collect every path a tool call names in its arguments."""
    found: list[str] = []
    if isinstance(args, dict):
        for key, value in args.items():
            if key in _PATH_KEYS and isinstance(value, str) and value:
                found.append(value)
            elif key in ("paths", "files", "file_paths") and isinstance(value, list):
                found.extend(str(v) for v in value if isinstance(v, str))
            elif key in ("command", "cmd", "script"):
                text = " ".join(map(str, value)) if isinstance(value, list) else str(value)
                found.extend(command_paths(text))
            elif key == "edits" and isinstance(value, list):
                for item in value:
                    found.extend(tool_paths_from_args(item))
    return list(dict.fromkeys(found))


def cited_threads_from_tool(name: str, args: Any, paths: Iterable[str]) -> list[str]:
    """Other conversations whose content this call pulled in (input to the privacy-contagion check)."""
    ids: list[str] = []
    if isinstance(args, dict) and _TRANSCRIPT_TOOL_RE.search(name):
        for key in _THREAD_ID_KEYS:
            value = args.get(key)
            if isinstance(value, str) and value:
                ids.append(value)
            elif isinstance(value, list):
                ids.extend(str(v) for v in value if isinstance(v, str))
    for p in paths:
        ids.extend(_SESSION_FILE_RE.findall(p))
    return list(dict.fromkeys(ids))


def display_path(path: str, cwd: str | None) -> str:
    """Project-relative path when possible, otherwise just the file name - never a local absolute path."""
    p = path.replace("\\", "/")
    base = (cwd or "").replace("\\", "/").rstrip("/")
    if base and p.startswith(base + "/"):
        return p[len(base) + 1 :]
    if not p.startswith(("/", "~")) and not re.match(r"^[A-Za-z]:", p):
        return p
    return p.rstrip("/").rsplit("/", 1)[-1] or "file"


def logical_hint(path: str, cwd: str | None) -> str | None:
    """Relative hint for attachments, only when the file really lives below the turn's cwd."""
    p, base = path.replace("\\", "/"), (cwd or "").replace("\\", "/").rstrip("/")
    return p[len(base) + 1 :] if base and p.startswith(base + "/") else None


# ---------------------------------------------------------------------------
# Attachments
# ---------------------------------------------------------------------------


def resolve_local_file(ref: RawAttachmentRef) -> ResolvedFile:
    """Resolve an explicitly recorded path. Files are never guessed by name in other directories."""
    mime = ref.mime or mimetypes.guess_type(ref.display_name)[0] or "application/octet-stream"
    if not ref.local_path:
        return ResolvedFile(ref, False, mime=mime, error="no_local_original")
    path = Path(ref.local_path)
    if not path.is_absolute():
        return ResolvedFile(ref, False, mime=mime, error="relative_path")
    return hash_validated_file(ref, path, mime, lambda: validate_local_file_safe(path))


def hash_validated_file(
    ref: RawAttachmentRef, path: Path, mime: str, validate: Callable[[], tuple[bool, str]]
) -> ResolvedFile:
    """Hash ``path`` after ``validate()`` accepted it, bound to the very file that was validated.

    The file is identified (``lstat``) before the check and opened without following a link afterwards; the open
    descriptor must be that same regular file ``(st_dev, st_ino)``. A file swapped in between the check and the read
    is refused instead of being hashed and published under the checked path.
    """
    try:
        seen = os.lstat(path)
    except FileNotFoundError:
        return ResolvedFile(ref, False, mime=mime, error="missing")
    except OSError as exc:
        return ResolvedFile(ref, False, resolved_path=path, mime=mime, error=type(exc).__name__)
    ok, reason = validate()
    if not ok:
        return ResolvedFile(ref, False, resolved_path=None if reason == "missing" else path, mime=mime, error=reason)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except OSError as exc:
        return ResolvedFile(ref, False, resolved_path=path, mime=mime, error=type(exc).__name__)
    try:
        h = hashlib.sha256()
        size = 0
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                return ResolvedFile(ref, False, resolved_path=path, mime=mime, error="not_regular_file")
            if (st.st_dev, st.st_ino) != (seen.st_dev, seen.st_ino) or not stat.S_ISREG(seen.st_mode):
                return ResolvedFile(ref, False, resolved_path=path, mime=mime, error="file_swapped_during_check")
            while chunk := fh.read(1 << 20):
                h.update(chunk)
                size += len(chunk)
            after = os.fstat(fh.fileno())
    except OSError as exc:
        return ResolvedFile(ref, False, resolved_path=path, mime=mime, error=type(exc).__name__)
    if (st.st_size, st.st_mtime_ns) != (after.st_size, after.st_mtime_ns) or size != st.st_size:
        return ResolvedFile(ref, True, resolved_path=path, bytes_size=size, mime=mime, error="changed_while_reading")
    recorded = parse_epoch(ref.recorded_at or "")
    return ResolvedFile(
        ref,
        True,
        resolved_path=path,
        bytes_size=size,
        sha256=h.hexdigest(),
        mime=mime,
        modified_after_turn=recorded is not None and st.st_mtime > recorded + 5.0,
    )


__all__ = [
    "ADAPTER_VERSION",
    "JsonlStream",
    "SourceFormatError",
    "cited_threads_from_tool",
    "command_paths",
    "display_path",
    "hash_validated_file",
    "is_within",
    "logical_hint",
    "normalize_timestamp",
    "open_sqlite_readonly",
    "parse_epoch",
    "read_first_record",
    "read_sqlite_readonly",
    "resolve_local_file",
    "store_id_for",
    "table_columns",
    "tool_paths_from_args",
]
