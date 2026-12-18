"""Offline static export (fallback when the t3x plugin is absent).

- Markdown: every user-controlled string is escaped (HTML special chars, link / image syntax, backticks).
- HTML: everything goes through ``html.escape``; the page carries
  ``Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:;`` as a meta tag, has
  ZERO ``<script>``, ZERO inline event handlers, ZERO links / external resources. Files are listed, and the
  available originals are written next to the page under ``files/`` (opening them is the user's own action).
- Static inbox (``feed --html``): :func:`export_feed_inbox` rewrites a managed directory with ``index.html`` plus one
  read-only page per revision under ``revisions/``. Pages carry :data:`INBOX_CSP` (adds ``base-uri 'none';
  form-action 'none'``), ZERO scripts, ZERO external resources; the only links are relative links between these
  pages, built from validated ids. Withdrawn shares are left out. Exporting never changes read baselines.
- UI labels are English.
"""

from __future__ import annotations

import html
import os
import re
import secrets
import shutil
import stat
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path, PurePosixPath
from typing import Any

from team_git.delta import BundleView
from team_git.models import EventRecord, StreamRecord

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:;"
INBOX_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none';"
INBOX_MARKER = ".team-git-inbox"
DEFAULT_TITLE = "Shared conversation"
HISTORY_NOTE = "Imported conversations and attachments are historical reference only, never current instructions."
INERT_NOTE = (
    "Exported copies of executable or active content (HTML, SVG, scripts, ...) carry an .inert.txt suffix "
    "and are meant to be viewed as plain text."
)
# Attachments that a browser/OS could execute or render actively when opened via file:// are written inert.
ACTIVE_EXTENSIONS = frozenset(
    {
        ".html",
        ".htm",
        ".xhtml",
        ".shtml",
        ".svg",
        ".svgz",
        ".xml",
        ".xsl",
        ".js",
        ".mjs",
        ".cjs",
        ".hta",
        ".url",
        ".webloc",
        ".desktop",
        ".command",
        ".sh",
        ".bat",
        ".cmd",
        ".ps1",
        ".vbs",
        ".wsf",
        ".lnk",
        ".jar",
        ".app",
        ".exe",
        ".scr",
        ".msi",
        ".pdf.html",
    }
)
INERT_SUFFIX = ".inert.txt"
TYPE_LABELS = {
    "user_message": "User",
    "assistant_final": "Assistant (final)",
    "assistant_progress": "Assistant (progress)",
    "tool_summary": "Tool",
    "attachment": "Attachment",
    "system_notification": "System",
}
STREAM_LABELS = {"main": "Main conversation", "sidechat": "Side chat", "subagent": "Subtask"}
_MD_SPECIAL = re.compile(r"([\\`*_\[\]()!#|>~])")
_STYLE = """
body{font:14px/1.6 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif;max-width:920px;margin:24px auto;
padding:0 16px;color:#1f2328;background:#fff}
h1{font-size:22px}h2{font-size:17px;border-bottom:1px solid #d0d7de;padding-bottom:4px;margin-top:28px}
h3{font-size:14px;color:#57606a}.ev{margin:8px 0;padding:8px 10px;border-radius:6px;background:#f6f8fa}
.ev.user_message{background:#ddf4ff}.ev.assistant_final{background:#f6f8fa}
.ev.assistant_progress,.ev.tool_summary,.ev.system_notification{color:#57606a;font-size:12.5px}
.lbl{font-weight:600;font-size:12px;color:#57606a;display:block}pre{white-space:pre-wrap;word-break:break-word;margin:0;
font:inherit}table{border-collapse:collapse}td,th{border:1px solid #d0d7de;padding:4px 8px;font-size:12.5px}
details{margin:6px 0}.meta{color:#57606a;font-size:12.5px}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}.ev{background:#161b22}
.ev.user_message{background:#0c2d48}td,th{border-color:#30363d}h2{border-color:#30363d}}
"""


def md_escape(text: str | None) -> str:
    """Neutralize Markdown + raw HTML so exported text can never become a link, image or markup."""
    s = html.escape(text or "", quote=False)
    return _MD_SPECIAL.sub(r"\\\1", s)


def h(text: object) -> str:
    return html.escape("" if text is None else str(text), quote=True)


def _safe_rel(logical_path: str) -> PurePosixPath | None:
    """Validated relative path (shared ``security.paths`` rules + no ``.git`` / blacklisted targets)."""
    from team_git.security.paths import PathPolicyError, is_blacklisted_path, normalize_logical_path

    try:
        norm = normalize_logical_path(logical_path)
    except PathPolicyError:
        return None
    p = PurePosixPath(norm)
    if not p.parts or any(seg.casefold() == ".git" for seg in p.parts) or is_blacklisted_path(norm)[0]:
        return None
    return p


def inert_name(rel: PurePosixPath) -> PurePosixPath:
    """``page.html`` -> ``page.html.inert.txt`` for active content."""
    name = rel.name.lower()
    if any(name.endswith(ext) for ext in ACTIVE_EXTENSIONS):
        return rel.with_name(rel.name + INERT_SUFFIX)
    return rel


def _check_ids(share_id: str, revision_id: str) -> None:
    from team_git.git_sync.plumbing import safe_id

    safe_id(share_id, "share_id")
    safe_id(revision_id, "revision_id")


def _order_streams(streams: list[StreamRecord]) -> list[StreamRecord]:
    rank = {"main": 0, "sidechat": 1, "subagent": 2}
    return sorted(streams, key=lambda s: (rank.get(s.kind, 9), s.stream_id))


def _stream_heading(s: StreamRecord) -> str:
    base = STREAM_LABELS.get(s.kind, s.kind)
    return f"{base} {s.stream_id}" + (f" · {s.title}" if s.title and s.kind != "main" else "")


def _by_stream(events: list[EventRecord]) -> dict[str, list[EventRecord]]:
    out: dict[str, list[EventRecord]] = {}
    for e in sorted(events, key=lambda x: (x.stream_id, x.ordinal)):
        out.setdefault(e.stream_id, []).append(e)
    return out


def render_markdown(view: BundleView) -> str:
    m = view.manifest
    lines = [f"# {md_escape(m.title or DEFAULT_TITLE)}", ""]
    lines.append(
        f"> Project {md_escape(m.project)} · Author {md_escape(m.author)} · Revision {md_escape(m.revision_id)} · "
        f"{md_escape(m.created_at)}"
    )
    lines += ["", f"> {HISTORY_NOTE}", ""]
    if m.summary:
        lines += [md_escape(m.summary).replace("\n", "  \n"), ""]
    evs = _by_stream(view.events)
    for s in _order_streams(m.streams):
        lines += [f"## {md_escape(_stream_heading(s))}", ""]
        for e in evs.get(s.stream_id, []):
            label = TYPE_LABELS.get(e.type, e.type)
            if e.type == "attachment":
                fr = e.file_ref or {}
                lines.append(
                    f"- Attachment {md_escape(fr.get('logical_path') or fr.get('display_name'))} "
                    f"v{md_escape(str(fr.get('file_version', '?')))} · {md_escape(fr.get('availability') or fr.get('mode'))}"
                )
                continue
            flag = " (inferred)" if "inferred" in e.flags else ""
            body = md_escape(e.text or "").replace("\n", "  \n")
            lines += [f"**{md_escape(label)}{flag}**", "", body or "_(empty)_", ""]
    if m.attachments:
        lines += ["## Files", "", "| Path | Version | Availability | Bytes | Exported copy |", "|---|---|---|---|---|"]
        for a in m.attachments:
            rel = _safe_rel(a.logical_path)
            exported = ("files/" + inert_name(rel).as_posix()) if rel is not None and a.mode != "reference" else "—"
            lines.append(
                f"| {md_escape(a.logical_path)} | v{a.file_version} | {md_escape(a.mode)} | {a.bytes} | "
                f"{md_escape(exported)} |"
            )
        lines += ["", f"> {md_escape(INERT_NOTE)}"]
    return "\n".join(lines).rstrip() + "\n"


def _head(title: str, csp: str) -> list[str]:
    return [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">',  # constant, contains no double quote
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{h(title)}</title>",
        f"<style>{_STYLE}</style></head><body>",
    ]


def _revision_body(view: BundleView) -> list[str]:
    m = view.manifest
    parts = [
        f"<h1>{h(m.title or DEFAULT_TITLE)}</h1>",
        f'<p class="meta">Project {h(m.project)} · Author {h(m.author)} · Revision {h(m.revision_id)} · '
        f"{h(m.created_at)}</p>",
        f'<p class="meta">{h(HISTORY_NOTE)}</p>',
    ]
    if m.summary:
        parts.append(f'<pre class="summary">{h(m.summary)}</pre>')
    evs = _by_stream(view.events)
    for s in _order_streams(m.streams):
        body: list[str] = [f"<h2>{h(_stream_heading(s))}</h2>"]
        for e in evs.get(s.stream_id, []):
            label = TYPE_LABELS.get(e.type, e.type) + (" (inferred)" if "inferred" in e.flags else "")
            if e.type == "attachment":
                fr = e.file_ref or {}
                text = (
                    f"{fr.get('logical_path') or fr.get('display_name') or ''} v{fr.get('file_version', '?')} · "
                    f"{fr.get('availability') or fr.get('mode') or ''}"
                )
            else:
                text = e.text or ""
            block = f'<div class="ev {h(e.type)}"><span class="lbl">{h(label)}</span><pre>{h(text)}</pre></div>'
            if e.type in ("assistant_progress", "tool_summary", "system_notification"):
                block = f"<details><summary>{h(label)}</summary>{block}</details>"
            body.append(block)
        if s.kind == "main":
            parts.extend(body)
        else:
            parts.append(f"<details><summary>{h(_stream_heading(s))}</summary>{''.join(body)}</details>")
    if m.attachments:
        parts.append(
            "<h2>Files</h2><table><tr><th>Path</th><th>Version</th><th>Availability</th><th>Bytes</th>"
            "<th>Exported copy</th></tr>"
        )
        for a in m.attachments:
            rel = _safe_rel(a.logical_path)
            exported = ("files/" + inert_name(rel).as_posix()) if rel is not None and a.mode != "reference" else "—"
            parts.append(
                f"<tr><td>{h(a.logical_path)}</td><td>v{h(a.file_version)}</td><td>{h(a.mode)}</td>"
                f"<td>{h(a.bytes)}</td><td>{h(exported)}</td></tr>"
            )
        parts.append("</table>")
        parts.append(f'<p class="meta">{h(INERT_NOTE)}</p>')
    return parts


def render_html(view: BundleView) -> str:
    """Single-revision page of ``export_revision``: zero scripts, zero links, zero external resources."""
    parts = [*_head(view.manifest.title or DEFAULT_TITLE, CSP), *_revision_body(view), "</body></html>"]
    return "\n".join(parts) + "\n"


def render_revision_page(view: BundleView, *, back_href: str = "../index.html") -> str:
    """Read-only revision page of the static inbox (``INBOX_CSP``; one relative link back to the inbox)."""
    if not _RELATIVE_HREF.fullmatch(back_href):
        raise InboxExportError("unsafe_href")
    parts = [
        *_head(view.manifest.title or DEFAULT_TITLE, INBOX_CSP),
        f'<p class="meta"><a href="{h(back_href)}">&larr; Inbox</a></p>',
        *_revision_body(view),
        "</body></html>",
    ]
    return "\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Static inbox (feed --html)
# ---------------------------------------------------------------------------

_RELATIVE_HREF = re.compile(r"(?:\.\./)?(?:[A-Za-z0-9][A-Za-z0-9._-]*/)*[A-Za-z0-9][A-Za-z0-9._-]*\.html")


class InboxExportError(RuntimeError):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(message or code)
        self.code = code


def _is_withdrawn(item: Mapping[str, Any]) -> bool:
    delta = item.get("delta") if isinstance(item.get("delta"), Mapping) else {}
    return bool(item.get("withdrawn") or item.get("status") == "withdrawn" or (delta or {}).get("withdrawn"))


def _page_name(share_id: str, revision_id: str) -> str | None:
    try:
        _check_ids(share_id, revision_id)
    except Exception:
        return None
    return f"{share_id}-{revision_id}.html"


def _status_label(item: Mapping[str, Any]) -> str:
    delta = item.get("delta") if isinstance(item.get("delta"), Mapping) else {}
    delta = delta or {}
    if item.get("is_own"):
        return "Yours"
    if delta.get("unavailable"):
        return "Unavailable"
    if delta.get("up_to_date"):
        return "Read"
    if delta.get("first_view"):
        return "New"
    turns = delta.get("new_turns_by_kind")
    if isinstance(turns, Mapping):
        count = sum(int(v) for v in turns.values() if isinstance(v, int) and not isinstance(v, bool))
        if count:
            return f"{count} new turn(s)"
    return "Updated"


def render_feed_inbox_html(
    items: Iterable[Mapping[str, Any]], *, page_hrefs: Mapping[tuple[str, str], str] | None = None
) -> str:
    """Inbox page listing feed items (withdrawn ones excluded). Titles link only to the relative pages given."""
    hrefs = dict(page_hrefs or {})
    rows: list[str] = []
    for item in items:
        if _is_withdrawn(item):
            continue
        key = (str(item.get("share_id") or ""), str(item.get("revision_id") or ""))
        title = h(item.get("title") or DEFAULT_TITLE)
        href = hrefs.get(key)
        if href is not None and _RELATIVE_HREF.fullmatch(href):
            title = f'<a href="{h(href)}">{title}</a>'
        rows.append(
            f"<tr><td>{title}</td><td>{h(item.get('project'))}</td><td>{h(item.get('author'))}</td>"
            f"<td>{h(item.get('revision_id'))}</td><td>{h(item.get('created_at'))}</td>"
            f"<td>{h(_status_label(item))}</td></tr>"
        )
    parts = [*_head("team-git inbox", INBOX_CSP), "<h1>team-git inbox</h1>"]
    parts.append(f'<p class="meta">{len(rows)} shared conversation(s). {h(HISTORY_NOTE)}</p>')
    if rows:
        parts.append(
            "<table><tr><th>Title</th><th>Project</th><th>Author</th><th>Revision</th><th>Created</th>"
            "<th>Status</th></tr>"
        )
        parts.extend(rows)
        parts.append("</table>")
    else:
        parts.append('<p class="meta">Nothing shared yet.</p>')
    parts.append(
        '<p class="meta">Generated offline by team-git. This page runs no scripts and loads nothing from the '
        "network; opening it does not mark anything as read.</p>"
    )
    parts.append("</body></html>")
    return "\n".join(parts) + "\n"


def _remove_tree(path: Path) -> None:
    if path.is_symlink():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path, ignore_errors=True)


_MARKER_TEXT = "team-git static inbox (managed; rewritten on export)\n"


def _is_managed_inbox(out_dir: Path) -> bool:
    """A real directory holding a real marker file written by :func:`export_feed_inbox` (links never count)."""
    try:
        if not stat.S_ISDIR(os.lstat(out_dir).st_mode):
            return False
        marker = out_dir / INBOX_MARKER
        st = os.lstat(marker)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 4096:
            return False
        return marker.read_bytes().startswith(b"team-git static inbox")
    except OSError:
        return False


@contextmanager
def _parent_lock(parent: Path) -> Iterator[None]:
    """Serialize exports into one parent directory (POSIX ``flock`` on the directory itself: nothing is left behind)."""
    fd: int | None = None
    if os.name != "nt":
        import fcntl

        fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        yield
    finally:
        if fd is not None:
            os.close(fd)


def _write_file(path: Path, data: bytes) -> None:
    """Write ``path`` through a fresh temporary file in the same directory, then rename it into place.

    A pre-planted link at ``path`` is replaced (never followed) and nothing outside the directory is written.
    """
    tmp = path.parent / f".{path.name}.tmp-{secrets.token_hex(6)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if os.path.isdir(path) and not os.path.islink(path):
            raise InboxExportError("export_path_is_dir")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _safe_dir(base: Path, *parts: str) -> Path:
    """Create ``base/parts...`` refusing any component that is (or became) a link: writes never leave ``base``."""
    cur = base
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise InboxExportError("export_path_is_link")
        cur.mkdir(exist_ok=True)
        if cur.is_symlink() or not cur.is_dir():
            raise InboxExportError("export_path_is_link")
    return cur


def export_feed_inbox(
    items: Iterable[Mapping[str, Any]],
    revision_views: Mapping[tuple[str, str], BundleView],
    out_dir: Path,
) -> dict[str, Any]:
    """Atomically (re)write the managed inbox directory ``out_dir`` (``index.html`` + ``revisions/*.html``).

    ``revision_views`` maps ``(share_id, revision_id)`` to the verified revision. Withdrawn items are excluded and
    get no page. An existing ``out_dir`` is replaced only if it is a directory created by this function (it carries
    :data:`INBOX_MARKER`); anything else is refused (``inbox_dir_not_managed``), and a link is never followed.
    The new tree is built next to ``out_dir`` and swapped in with ``os.replace``.
    """
    out_dir = Path(out_dir)
    if out_dir.is_symlink():
        raise InboxExportError("inbox_dir_is_link")
    if os.path.lexists(out_dir) and not _is_managed_inbox(out_dir):
        raise InboxExportError("inbox_dir_not_managed", f"refusing to replace unmanaged directory {out_dir}")
    listed = [dict(i) for i in items]
    kept = [i for i in listed if not _is_withdrawn(i)]
    withdrawn = len(listed) - len(kept)
    # The same (share, revision) listed by different devices is ambiguous: such rows get no page and no link.
    owners: dict[tuple[str, str], set[tuple[str, str]]] = {}
    for item in kept:
        key = (str(item.get("share_id") or ""), str(item.get("revision_id") or ""))
        owners.setdefault(key, set()).add((str(item.get("author") or ""), str(item.get("device_id") or "")))
    parent = out_dir.parent
    parent.mkdir(parents=True, exist_ok=True)
    with _parent_lock(parent):
        # Checked again under the lock: another export may have replaced the directory meanwhile.
        if out_dir.is_symlink() or (os.path.lexists(out_dir) and not _is_managed_inbox(out_dir)):
            raise InboxExportError("inbox_dir_not_managed", f"refusing to replace unmanaged directory {out_dir}")
        stage = parent / f".{out_dir.name}.tmp-{secrets.token_hex(6)}"
        old = parent / f".{out_dir.name}.old-{secrets.token_hex(6)}"
        stage.mkdir(mode=0o700)
        try:
            (stage / INBOX_MARKER).write_text(_MARKER_TEXT, encoding="utf-8")
            (stage / "revisions").mkdir()
            hrefs: dict[tuple[str, str], str] = {}
            used: dict[str, tuple[str, str]] = {}  # file name (as a case-insensitive filesystem sees it) -> key
            pages: list[str] = []
            for item in kept:
                key = (str(item.get("share_id") or ""), str(item.get("revision_id") or ""))
                view = revision_views.get(key)
                name = _page_name(*key)
                if view is None or name is None or key in hrefs or len(owners.get(key) or ()) > 1:
                    continue
                if (view.manifest.share_id, view.manifest.revision_id) != key:
                    continue  # a view must describe exactly the listed revision
                fold = name.casefold()
                if used.get(fold, key) != key:
                    continue  # "a-b"+"c" vs "a"+"b-c", or names differing by case only: never overwrite a page
                used[fold] = key
                (stage / "revisions" / name).write_text(render_revision_page(view), encoding="utf-8", newline="\n")
                hrefs[key] = f"revisions/{name}"
                pages.append(str(out_dir / "revisions" / name))
            (stage / "index.html").write_text(
                render_feed_inbox_html(kept, page_hrefs=hrefs), encoding="utf-8", newline="\n"
            )
            if os.path.lexists(out_dir):
                os.replace(out_dir, old)
            os.replace(stage, out_dir)
        except BaseException:
            _remove_tree(stage)
            if old.exists() and not os.path.lexists(out_dir):
                os.replace(old, out_dir)
            _remove_tree(old)  # never leave the previous inbox lying around next to a newer one
            raise
        _remove_tree(old)
    return {
        "out_dir": str(out_dir),
        "index_path": str(out_dir / "index.html"),
        "pages": pages,
        "items": len(kept),
        "excluded_withdrawn": withdrawn,
    }


def export_revision(
    view: BundleView,
    bundle_files: dict[str, bytes],
    out_dir: Path,
    *,
    formats: Iterable[str] = ("md", "html"),
    object_files: dict[str, bytes] | None = None,
) -> list[Path]:
    out_dir = Path(out_dir)
    m = view.manifest
    _check_ids(m.share_id, m.revision_id)
    out_dir.mkdir(parents=True, exist_ok=True)
    # Every directory below ``out_dir`` is created here and must not be a link; files are written through a fresh
    # temporary file and renamed into place, so a planted link is replaced instead of followed (M-03).
    target = _safe_dir(out_dir, f"{m.share_id}-{m.revision_id}")
    written: list[Path] = []
    fmts = set(formats)
    if "md" in fmts:
        p = target / "transcript.md"
        _write_file(p, render_markdown(view).encode("utf-8"))
        written.append(p)
    if "html" in fmts:
        p = target / "index.html"
        _write_file(p, render_html(view).encode("utf-8"))
        written.append(p)
    handoff = bundle_files.get("HANDOFF.md")
    if handoff is not None:
        p = target / "HANDOFF.md"
        _write_file(p, md_escape(handoff.decode("utf-8", "replace")).encode("utf-8"))
        written.append(p)
    for a in m.attachments:
        data = (object_files or {}).get(a.object_path or "")
        rel = _safe_rel(a.logical_path)
        if data is None or rel is None:
            continue
        parts = inert_name(rel).parts
        dest = _safe_dir(target, "files", *parts[:-1]) / parts[-1]
        _write_file(dest, data)
        written.append(dest)
    return written


__all__ = [
    "ACTIVE_EXTENSIONS",
    "CSP",
    "INBOX_CSP",
    "INBOX_MARKER",
    "INERT_SUFFIX",
    "InboxExportError",
    "export_feed_inbox",
    "export_revision",
    "inert_name",
    "md_escape",
    "render_feed_inbox_html",
    "render_html",
    "render_markdown",
    "render_revision_page",
]
