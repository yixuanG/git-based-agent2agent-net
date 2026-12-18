"""Local team full-text index (``~/.team-git/index.sqlite``): dual tokenizer FTS5 + RRF fusion.

Adapted from ``self-os`` (``selfos/index``):

- ``chunk_bi``  : ``unicode61`` over ``textnorm.segment`` output (CJK bigrams + EN words)
- ``chunk_tri`` : ``trigram`` over normalized raw text (substring matches >= 3 chars)
- fused with Reciprocal Rank Fusion (k = 60), deterministic tie-break.

Indexed per revision: transcript turns (all streams), ``HANDOFF.md``, extracted text of MD/TXT/HTML/PDF/DOCX
attachments, and the file name of EVERY attachment (binary included). Filters: project / author / share /
revision. ``remove_share_or_revision`` erases a withdrawn share (or one revision) immediately.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from team_git.models import EventRecord, RevisionManifest
from team_git.state import is_busy, when_not_busy
from team_git.text.textnorm import normalize, segment

INDEX_SCHEMA_VERSION = 1
RRF_K = 60.0
CHUNK_CHARS = 1200
_TRIGRAM_SPAN_RE = re.compile(r"[一-鿿㐀-䶿぀-ヿ가-힯]{3,}|[a-z0-9_.\-]{3,}")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS docs(
  rowid INTEGER PRIMARY KEY,
  doc_key TEXT UNIQUE NOT NULL,
  project TEXT NOT NULL,
  author TEXT NOT NULL,
  device_id TEXT NOT NULL,
  share_id TEXT NOT NULL,
  revision_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT,
  logical_path TEXT,
  stream_id TEXT,
  turn_id TEXT,
  created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_docs_share ON docs(share_id, revision_id);
CREATE INDEX IF NOT EXISTS idx_docs_filters ON docs(project, author);
CREATE TABLE IF NOT EXISTS chunks(
  rowid INTEGER PRIMARY KEY,
  doc_rowid INTEGER NOT NULL,
  ord INTEGER NOT NULL,
  heading TEXT,
  text TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_rowid, ord);
CREATE VIRTUAL TABLE IF NOT EXISTS chunk_bi USING fts5(heading_seg, text_seg, tokenize='unicode61 remove_diacritics 2');
"""
_TRI_SCHEMA = "CREATE VIRTUAL TABLE IF NOT EXISTS chunk_tri USING fts5(heading, text, tokenize='trigram')"


def _fts_quote(s: str) -> str:
    return '"' + s.replace('"', '""') + '"'


def _chunk_text(text: str, size: int = CHUNK_CHARS) -> list[str]:
    text = (text or "").strip()
    if not text:
        return []
    paras = re.split(r"\n\s*\n", text)
    out: list[str] = []
    buf = ""
    for p in paras:
        p = p.strip()
        if not p:
            continue
        while len(p) > size:
            if buf:
                out.append(buf)
                buf = ""
            out.append(p[:size])
            p = p[size:]
        if len(buf) + len(p) + 2 > size and buf:
            out.append(buf)
            buf = p
        else:
            buf = f"{buf}\n\n{p}" if buf else p
    if buf:
        out.append(buf)
    return out


@dataclass
class SearchHit:
    doc_key: str
    kind: str
    project: str
    author: str
    device_id: str
    share_id: str
    revision_id: str
    title: str
    logical_path: str | None
    stream_id: str | None
    turn_id: str | None
    snippet: str
    score: float

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class TeamSearchIndex:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        if str(path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self.has_trigram = False
        try:
            when_not_busy(self._prepare, 10.0)
        except BaseException:
            self._conn.close()
            raise

    def _prepare(self) -> None:
        if str(self.path) != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        try:
            self._conn.execute(_TRI_SCHEMA)
            self.has_trigram = True
        except sqlite3.OperationalError as exc:  # SQLite < 3.34: bigram channel only
            if is_busy(exc):
                raise
        self._conn.execute(
            "INSERT INTO meta(k, v) VALUES('schema_version', ?) ON CONFLICT(k) DO NOTHING", (str(INDEX_SCHEMA_VERSION),)
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def __enter__(self) -> TeamSearchIndex:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ---------------------------------------------------------------- writes

    def _delete_docs(self, where: str, params: tuple[Any, ...]) -> int:
        c = self._conn
        doc_rows = [r[0] for r in c.execute(f"SELECT rowid FROM docs WHERE {where}", params)]
        for d in doc_rows:
            chunk_ids = [r[0] for r in c.execute("SELECT rowid FROM chunks WHERE doc_rowid=?", (d,))]
            for cid in chunk_ids:
                c.execute("DELETE FROM chunk_bi WHERE rowid=?", (cid,))
                if self.has_trigram:
                    c.execute("DELETE FROM chunk_tri WHERE rowid=?", (cid,))
            c.execute("DELETE FROM chunks WHERE doc_rowid=?", (d,))
            c.execute("DELETE FROM docs WHERE rowid=?", (d,))
        return len(doc_rows)

    def _add_doc(self, meta: dict[str, Any], chunks: list[tuple[str, str]]) -> None:
        c = self._conn
        cur = c.execute(
            "INSERT INTO docs(doc_key, project, author, device_id, share_id, revision_id, kind, title, logical_path,"
            " stream_id, turn_id, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                meta["doc_key"],
                meta["project"],
                meta["author"],
                meta["device_id"],
                meta["share_id"],
                meta["revision_id"],
                meta["kind"],
                meta.get("title"),
                meta.get("logical_path"),
                meta.get("stream_id"),
                meta.get("turn_id"),
                meta.get("created_at"),
            ),
        )
        doc_rowid = int(cur.lastrowid or 0)
        for ord_, (heading, text) in enumerate(chunks):
            ccur = c.execute(
                "INSERT INTO chunks(doc_rowid, ord, heading, text) VALUES(?,?,?,?)", (doc_rowid, ord_, heading, text)
            )
            cid = int(ccur.lastrowid or 0)
            c.execute(
                "INSERT INTO chunk_bi(rowid, heading_seg, text_seg) VALUES(?,?,?)",
                (cid, " ".join(segment(heading or "")), " ".join(segment(text))),
            )
            if self.has_trigram:
                c.execute(
                    "INSERT INTO chunk_tri(rowid, heading, text) VALUES(?,?,?)",
                    (cid, normalize(heading or ""), normalize(text)),
                )

    def index_revision(
        self,
        manifest: RevisionManifest,
        events: Iterable[EventRecord],
        *,
        handoff_md: str | None = None,
        attachment_texts: dict[str, str] | None = None,
    ) -> int:
        """(Re)index one verified revision. Returns the number of docs written."""
        base = {
            "project": manifest.project,
            "author": manifest.author,
            "device_id": manifest.device_id,
            "share_id": manifest.share_id,
            "revision_id": manifest.revision_id,
            "created_at": manifest.created_at,
        }
        # Ids are author-chosen: the author and device are part of the key, so equal ids never replace each other (F9).
        prefix = f"{manifest.author}/{manifest.device_id}/{manifest.share_id}/{manifest.revision_id}"
        docs: list[tuple[dict[str, Any], list[tuple[str, str]]]] = []
        kinds = {s.stream_id: s.kind for s in manifest.streams}
        stream_titles = {s.stream_id: s.title or "" for s in manifest.streams}
        turns: dict[tuple[str, str], list[EventRecord]] = {}
        for ev in events:
            if (
                ev.type
                in ("user_message", "assistant_final", "assistant_progress", "system_notification", "tool_summary")
                and ev.text
            ):
                turns.setdefault((ev.stream_id, ev.turn_id or ev.event_id), []).append(ev)
        for (sid, tid), evs in sorted(turns.items()):
            body = "\n\n".join(e.text or "" for e in sorted(evs, key=lambda e: e.ordinal))
            heading = f"{manifest.title} · {kinds.get(sid, 'main')} {stream_titles.get(sid, '')}".strip()
            chunks = [(heading, ch) for ch in _chunk_text(body)]
            if chunks:
                docs.append(
                    (
                        dict(
                            base,
                            doc_key=f"{prefix}/t/{sid}/{tid}",
                            kind="transcript",
                            title=manifest.title,
                            stream_id=sid,
                            turn_id=tid,
                        ),
                        chunks,
                    )
                )
        if handoff_md:
            chunks = [(manifest.title, ch) for ch in _chunk_text(handoff_md)]
            if chunks:
                docs.append((dict(base, doc_key=f"{prefix}/handoff", kind="handoff", title=manifest.title), chunks))
        texts = attachment_texts or {}
        for a in manifest.attachments:
            name_text = f"{a.display_name} {a.logical_path}"
            docs.append(
                (
                    dict(
                        base,
                        doc_key=f"{prefix}/fn/{a.logical_path}",
                        kind="filename",
                        title=a.display_name,
                        logical_path=a.logical_path,
                    ),
                    [(a.logical_path, name_text)],
                )
            )
            body = texts.get(a.logical_path)
            if body:
                chunks = [(a.logical_path, ch) for ch in _chunk_text(body)]
                if chunks:
                    docs.append(
                        (
                            dict(
                                base,
                                doc_key=f"{prefix}/f/{a.logical_path}",
                                kind="attachment",
                                title=a.display_name,
                                logical_path=a.logical_path,
                            ),
                            chunks,
                        )
                    )
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._delete_docs(
                    "share_id=? AND revision_id=? AND author=? AND device_id=?",
                    (manifest.share_id, manifest.revision_id, manifest.author, manifest.device_id),
                )
                for meta, chunks in docs:
                    self._add_doc(meta, chunks)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return len(docs)

    def remove_share_or_revision(
        self, share_id: str, revision_id: str | None = None, *, author: str | None = None, device_id: str | None = None
    ) -> int:
        """Erase a whole share (``/team unshare``) or one revision from the index immediately.

        ``author`` / ``device_id`` limit the removal to the branch that withdrew it.
        """
        where, params = "share_id=?", [share_id]
        for col, val in (("revision_id", revision_id), ("author", author), ("device_id", device_id)):
            if val:
                where += f" AND {col}=?"
                params.append(val)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                n = self._delete_docs(where, tuple(params))
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        return n

    def indexed_revisions(self) -> list[tuple[str, str]]:
        with self._lock:
            return [
                (str(r[0]), str(r[1]))
                for r in self._conn.execute("SELECT DISTINCT share_id, revision_id FROM docs ORDER BY 1, 2")
            ]

    # ----------------------------------------------------------------- reads

    def search(
        self,
        query: str,
        *,
        project: str | None = None,
        author: str | None = None,
        share_id: str | None = None,
        revision_id: str | None = None,
        kinds: list[str] | None = None,
        limit: int = 20,
    ) -> list[SearchHit]:
        q = (query or "").strip()
        if not q:
            return []
        limit = max(1, min(100, int(limit)))
        terms = list(dict.fromkeys(segment(q)))[:24]
        spans = list(dict.fromkeys(_TRIGRAM_SPAN_RE.findall(normalize(q))))[:10]
        scores: dict[int, float] = {}
        best_chunk: dict[int, int] = {}

        filt = ""
        fparams: list[Any] = []
        for col, val in (
            ("project", project),
            ("author", author),
            ("share_id", share_id),
            ("revision_id", revision_id),
        ):
            if val:
                filt += f" AND d.{col}=?"
                fparams.append(val)
        if kinds:
            filt += f" AND d.kind IN ({','.join('?' for _ in kinds)})"
            fparams.extend(kinds)

        def channel(table: str, match: str, weight: float) -> None:
            sql = (
                f"WITH m AS (SELECT rowid, bm25({table}) AS rk FROM {table} WHERE {table} MATCH ?"
                f" ORDER BY rk LIMIT 1000) "
                f"SELECT c.doc_rowid, MIN(m.rk) AS best, (SELECT c2.rowid FROM chunks c2 JOIN m m2 ON m2.rowid=c2.rowid"
                f" WHERE c2.doc_rowid=c.doc_rowid ORDER BY m2.rk, c2.rowid LIMIT 1) AS top_chunk "
                f"FROM m JOIN chunks c ON c.rowid=m.rowid JOIN docs d ON d.rowid=c.doc_rowid WHERE 1=1{filt} "
                f"GROUP BY c.doc_rowid ORDER BY best, c.doc_rowid LIMIT 200"
            )
            try:
                rows = self._conn.execute(sql, (match, *fparams)).fetchall()
            except sqlite3.OperationalError:
                return
            for rank, r in enumerate(rows, start=1):
                d = int(r[0])
                scores[d] = scores.get(d, 0.0) + weight / (RRF_K + rank)
                best_chunk.setdefault(d, int(r[2]))

        with self._lock:
            if terms:
                channel("chunk_bi", " OR ".join(_fts_quote(t) for t in terms), 1.2)
            if spans and self.has_trigram:
                channel("chunk_tri", " OR ".join(_fts_quote(s[:48]) for s in spans), 1.0)
            if not scores:
                return []
            ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
            hits: list[SearchHit] = []
            for doc_rowid, score in ranked:
                d = self._conn.execute("SELECT * FROM docs WHERE rowid=?", (doc_rowid,)).fetchone()
                ch = self._conn.execute("SELECT text FROM chunks WHERE rowid=?", (best_chunk[doc_rowid],)).fetchone()
                hits.append(
                    SearchHit(
                        doc_key=d["doc_key"],
                        kind=d["kind"],
                        project=d["project"],
                        author=d["author"],
                        device_id=d["device_id"],
                        share_id=d["share_id"],
                        revision_id=d["revision_id"],
                        title=d["title"] or "",
                        logical_path=d["logical_path"],
                        stream_id=d["stream_id"],
                        turn_id=d["turn_id"],
                        snippet=_snippet(ch["text"] if ch else "", q, terms),
                        score=round(score, 6),
                    )
                )
        return hits


def _snippet(text: str, query: str, terms: list[str], width: int = 160) -> str:
    low = text.lower()
    pos = -1
    for needle in [query.lower(), *terms]:
        if needle:
            pos = low.find(needle)
            if pos >= 0:
                break
    start = max(0, pos - width // 3) if pos >= 0 else 0
    snip = text[start : start + width].replace("\n", " ").strip()
    return ("…" if start > 0 else "") + snip + ("…" if start + width < len(text) else "")


__all__ = ["INDEX_SCHEMA_VERSION", "SearchHit", "TeamSearchIndex"]
