"""Six-layer fail-closed publish gate.

Rules that must never be relaxed:

* privacy-blocked or unverified-origin conversations stop before anything else is looked at;
* only files that passed every content check may be downgraded to ``reference`` for size - a risk hit is held and
  leaves no name, size or hash behind;
* binaries that cannot be fully scanned need explicit per-path authorization (``confirm``);
* a missing, crashing, slow or complaining scanner stops publishing.

``GateIssue`` messages are safe to log: they contain rule IDs, never matched text.
"""

from __future__ import annotations

import hashlib
import html
import io
import mimetypes
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Literal
from xml.etree import ElementTree

from team_git.models import (
    EventRecord,
    FileRecord,
    GateIssue,
    GateResult,
    ProjectBinding,
    RawEvent,
    ResolvedFile,
    RevisionManifest,
    StreamRecord,
    TaskRecord,
    TeamRegistry,
)
from team_git.security.paths import (
    PathPolicyError,
    check_case_collisions,
    is_blacklisted_path,
    normalize_logical_path,
    object_path_for,
    validate_local_file_safe,
)
from team_git.security.redact import (
    WITHHELD_PLACEHOLDER,
    collect_sensitive_env_values,
    redact_text,
    sanitize_tool_event,
    scan_residual_high_risk,
    scan_secret_tokens,
)
from team_git.security.signing import MANIFEST_SIGNATURE_LINE_BYTES, canonical_json_bytes

MAX_INSPECT_BYTES = 128 * 1024 * 1024

_TEXT_EXTS = frozenset(
    "." + ext
    for ext in """text log csv tsv json jsonl yaml yml toml ini cfg conf xml svg xhtml rst adoc tex srt vtt
    py js mjs cjs ts tsx jsx css scss less java kt go rs rb php c h cc cpp hpp cs swift sh bash zsh ps1 bat cmd sql lua r
    vue svelte dart gradle properties diff patch""".split()
)
_BINARY_MAGICS = (
    b"\x89PNG",
    b"\xff\xd8\xff",
    b"GIF8",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"Rar!",
    b"7z\xbc\xaf",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ",
    b"\x28\xb5\x2f\xfd",
    b"%PDF-",
    b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",
    b"RIFF",
    b"\x7fELF",
    b"MZ",
    b"\xcf\xfa\xed\xfe",
    b"SQLite format 3",
)
# Files whose removal leaves a coherent revision; anything the user attached to a message cannot be separated.
_DETACHABLE_ORIGINS = frozenset({"file_change", "tracked"})
_GITLEAKS_CONTROL_FILES = frozenset({".gitleaks.toml", ".gitleaksignore"})

_FILE_REF_KEYS = (
    "logical_path",
    "display_name",
    "file_version",
    "sha256",
    "bytes",
    "mime",
    "mode",
    "object_path",
    "availability",
    "omit_reason",
    "change",
    "status",
)


@dataclass
class Extraction:
    """Outcome of turning file bytes into scannable text."""

    kind: Literal["text", "unscannable", "broken"]
    text: str = ""
    reason: str = ""


# ---------------------------------------------------------------------------
# Layer 5: extraction. ``team_git.files.extract`` is the only authority on status and text; the helpers below can only
# tighten its verdict with content a reader would not see (split runs, metadata, annotations, embedded files).
# ---------------------------------------------------------------------------


def _docx_hidden_text(data: bytes) -> tuple[str, str]:
    """``(text, opaque reason)``: paragraph text re-joined across runs for *every* part, plus document properties."""
    parts: list[str] = []
    opaque = ""
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        for info in zf.infolist():
            low = info.filename.lower()
            if info.is_dir() or low == "docprops/thumbnail.jpeg":
                continue
            if not low.endswith((".xml", ".rels")):
                opaque = "embedded_objects"
                continue
            blob = zf.read(info)
            if b"<!DOCTYPE" in blob or b"<!ENTITY" in blob:
                raise ValueError("xml entities")
            root = ElementTree.fromstring(blob)
            # Word routinely splits one token over several runs, which hides it from a scan of the raw XML.
            buf: list[str] = []
            for el in root.iter():
                tag = el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""
                if tag == "p":
                    buf.append("\n")
                elif tag in ("tab", "br", "cr"):
                    buf.append(" ")
                elif el.text and el.text.strip():
                    buf.append(el.text if tag in ("t", "delText", "instrText") else f"\n{el.text}\n")
            parts.append("".join(buf))
    return "\n".join(parts), opaque


def _pdf_hidden_content(data: bytes) -> tuple[str, str]:
    """``(text, opaque reason)``: annotations, link targets and metadata; flags images and embedded files."""
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data), strict=False)
    parts = [str(v) for v in (reader.metadata or {}).values()]
    opaque = ""
    for page in reader.pages:
        resources = page.get("/Resources")
        xobjects = resources.get_object().get("/XObject") if resources is not None else None
        if xobjects is not None and any(
            x.get_object().get("/Subtype") == "/Image" for x in xobjects.get_object().values()
        ):
            opaque = opaque or "embedded_images"
        for annot in page.get("/Annots") or []:
            obj = annot.get_object()
            action = obj.get("/A")
            values = (obj.get("/Contents"), action.get_object().get("/URI") if action else None)
            parts.extend(str(v) for v in values if v)
    names = reader.trailer["/Root"].get_object().get("/Names")
    if names is not None and "/EmbeddedFiles" in names.get_object():
        opaque = "embedded_files"
    return "\n".join(parts), opaque


def extract_for_scan(name: str, data: bytes) -> Extraction:
    """Classify bytes as fully scannable text, unscannable binary, or broken (expected text but unreadable)."""
    from team_git.files.extract import extract_bytes

    res = extract_bytes(data, name, extra_text_extensions=_TEXT_EXTS)
    if res.status == "binary_unscannable" and res.kind == "binary" and not data.startswith(_BINARY_MAGICS):
        # Extensionless or unusual text files (Makefile, .srt variants) are fully scannable, so scan them.
        as_text = extract_bytes(data, "content.txt")
        res = as_text if as_text.ok else res
    if res.must_hold:
        return Extraction("broken", reason=res.error or "unreadable")
    if res.kind in ("markdown", "text", "html") and data.startswith(_BINARY_MAGICS):
        return Extraction("broken", reason="content_does_not_match_extension")
    text = getattr(res, "scan_text", "") or res.text
    if res.text and res.text not in text:
        text = f"{text}\n{res.text}"
    opaque = (res.flags[0] if res.flags else res.status) if res.requires_confirm else ""
    if res.kind in ("docx", "pdf"):
        try:
            hidden, reason = (_docx_hidden_text if res.kind == "docx" else _pdf_hidden_content)(data)
        except Exception as exc:  # noqa: BLE001 - content we cannot inspect is never "clean"
            return Extraction("broken", reason=f"uninspectable:{type(exc).__name__}")
        text, opaque = f"{text}\n{hidden}", opaque or reason
    elif any(x in text for x in ("&#", "&amp;", "&quot;")):
        text = f"{text}\n{html.unescape(text)}"
    return Extraction("unscannable", text, opaque) if opaque or not res.ok else Extraction("text", text)


def check_binary_attachment_policy(
    logical_path: str,
    project: ProjectBinding,
    confirmed_binary_paths: set[str] | None = None,
    *,
    sha256: str | None = None,
) -> Literal["allow", "confirm"]:
    """Decide whether an unscannable original may be uploaded.

    ``confirmed_binary_paths`` entries are ``logical_path`` or the stricter ``logical_path@<sha256>`` which stops
    applying as soon as the bytes change. Any policy value other than the literal ``"auto"`` means confirm.
    """
    for entry in confirmed_binary_paths or set():
        if entry == logical_path or (sha256 and entry == f"{logical_path}@{sha256}"):
            return "allow"
        try:
            if normalize_logical_path(entry) == logical_path:
                return "allow"
        except PathPolicyError:
            continue
    return "allow" if project.binary_policy == "auto" else "confirm"


# ---------------------------------------------------------------------------
# gitleaks
# ---------------------------------------------------------------------------


def _run_gitleaks(target: Path, gitleaks_bin: str, timeout_seconds: float) -> tuple[bool, str, str]:
    """Run ``gitleaks dir --no-banner --redact``; returns ``(clean, code, message)`` without scanner output."""
    # A repository-, env- or cwd-provided configuration could whitelist findings, so none of them is honoured.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GITLEAKS")}
    try:
        with tempfile.TemporaryDirectory(prefix="team-git-scan-cwd-") as cwd:
            proc = subprocess.run(
                [gitleaks_bin, "dir", "--no-banner", "--redact", "--ignore-gitleaks-allow", str(target.resolve())],
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=max(0.1, float(timeout_seconds)),
                check=False,
            )
    except subprocess.TimeoutExpired:
        return False, "GITLEAKS_TIMEOUT", f"gitleaks exceeded {timeout_seconds}s"
    except FileNotFoundError:
        return False, "GITLEAKS_MISSING", "gitleaks binary not found"
    except (OSError, ValueError) as exc:
        return False, "GITLEAKS_ERROR", f"gitleaks could not be started ({type(exc).__name__})"
    if proc.returncode == 0:
        return True, "", ""
    if proc.returncode == 1:
        return False, "GITLEAKS_HIT", "gitleaks reported potential secrets (output withheld)"
    return False, "GITLEAKS_ERROR", f"gitleaks failed with exit code {proc.returncode}"


def staging_digest(staging_dir: Path) -> str:
    """Digest of every path and byte in a staging tree; raises ``ValueError`` on links or special files."""
    root = Path(staging_dir)
    h = hashlib.sha256()
    entries: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in [*dirnames, *filenames]:
            p = Path(dirpath) / name
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                raise ValueError("link in staging directory")
            if name in filenames:
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError("special file in staging directory")
                entries.append((p.relative_to(root).as_posix(), p))
    for rel, p in sorted(entries):
        fh_digest = hashlib.sha256()
        with p.open("rb") as fh:
            while chunk := fh.read(1 << 20):
                fh_digest.update(chunk)
        h.update(rel.encode("utf-8", errors="surrogateescape") + b"\0" + fh_digest.digest())
    return h.hexdigest()


def run_pre_push_gitleaks(
    staging_dir: Path, *, gitleaks_bin: str = "gitleaks", timeout_seconds: int = 30
) -> tuple[bool, list[GateIssue]]:
    """Layer 6: scan everything about to become reachable. Anything but a clean, stable pass returns ``False``."""

    def fail(code: str, message: str, target: str | None = None) -> tuple[bool, list[GateIssue]]:
        return False, [GateIssue(6, code, "block", message, target)]

    root = Path(staging_dir)
    if not root.is_dir() or root.is_symlink():
        return fail("STAGING_INVALID", "staging directory is missing or is a link")
    try:
        before = staging_digest(root)
    except (OSError, ValueError) as exc:
        return fail("STAGING_UNSAFE", f"staging directory is not scannable: {exc}")

    issues: list[GateIssue] = []
    for p in sorted(x for x in root.rglob("*") if x.is_file()):
        rel = p.relative_to(root).as_posix()
        if p.name.lower() in _GITLEAKS_CONTROL_FILES:
            return fail("STAGING_UNSAFE", "staging directory contains scanner configuration", rel)
        if rel.startswith("objects/") and not rel.endswith((".json", ".jsonl", ".md")):
            continue  # originals were inspected in layer 5; their bytes are still covered by gitleaks below
        try:
            text = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue
        except OSError:
            return fail("STAGING_UNSAFE", "staging file became unreadable", rel)
        rules = scan_residual_high_risk(text)
        if rules:
            issues.append(GateIssue(6, "RESIDUAL_HIGH_RISK", "block", f"residual rules: {', '.join(rules)}", rel))
    if issues:
        return False, issues

    clean, code, message = _run_gitleaks(root, gitleaks_bin, timeout_seconds)
    if not clean:
        return fail(code, message)
    try:
        if staging_digest(root) != before:
            return fail("STAGING_CHANGED", "staging content changed while it was being scanned")
    except (OSError, ValueError) as exc:
        return fail("STAGING_CHANGED", f"staging content changed while it was being scanned: {exc}")
    return True, []


# ---------------------------------------------------------------------------
# Layer 2: stable snapshots
# ---------------------------------------------------------------------------


class _Unstable(RuntimeError):
    pass


@dataclass
class _Snapshot:
    sha256: str
    size: int
    data: bytes | None  # None when larger than MAX_INSPECT_BYTES


def _stat_key(st: os.stat_result) -> tuple[int, int, int, int]:
    return (st.st_ino, st.st_dev, st.st_size, st.st_mtime_ns)


def _read_stable(path: Path, expected: ResolvedFile) -> _Snapshot:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    before = os.lstat(path)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as fh:
        opened = os.fstat(fh.fileno())
        if not stat.S_ISREG(opened.st_mode) or (opened.st_size, opened.st_mtime_ns) != (
            before.st_size,
            before.st_mtime_ns,
        ):
            raise _Unstable("file changed before it was read")
        h = hashlib.sha256()
        keep = opened.st_size <= MAX_INSPECT_BYTES
        buf = bytearray()
        size = 0
        while chunk := fh.read(1 << 20):
            h.update(chunk)
            size += len(chunk)
            if keep:
                buf += chunk
        after_fd = os.fstat(fh.fileno())
    after = os.lstat(path)
    if size != opened.st_size or _stat_key(after_fd) != _stat_key(opened) or _stat_key(after) != _stat_key(before):
        raise _Unstable("file changed while it was read")
    digest = h.hexdigest()
    if expected.sha256 and expected.sha256.lower() != digest:
        raise _Unstable("file differs from the resolved version")
    return _Snapshot(digest, size, bytes(buf) if keep else None)


# ---------------------------------------------------------------------------
# Events
# ---------------------------------------------------------------------------


def _pair_raw_events(events: list[EventRecord], raw_events: list[RawEvent]) -> list[RawEvent | None]:
    """Pair events with their raw source: positionally when parallel (``reconcile_batches`` output), else by content."""
    if len(events) == len(raw_events) and all(e.type == r.type for e, r in zip(events, raw_events, strict=True)):
        return list(raw_events)
    pool: dict[tuple[str, str | None], list[RawEvent]] = {}
    for r in raw_events:
        pool.setdefault((r.type, r.text), []).append(r)
    out: list[RawEvent | None] = []
    for e in events:
        bucket = pool.get((e.type, e.text))
        out.append(bucket.pop(0) if bucket else None)
    return out


def _bundle_size(
    project: ProjectBinding,
    events: list[EventRecord],
    records: list[FileRecord],
    approved: dict[str, bytes],
    draft: tuple[RevisionManifest, list[StreamRecord], list[TaskRecord]] | None,
    overhead: int | None,
    existing: set[str],
) -> int:
    """Bytes of the finished, signed revision exactly as ``commit_revision_to_bare_repo`` will count them."""
    from team_git.bundle import BundleError, build_bundle

    objects = sum(len(d) for p, d in approved.items() if p not in existing)
    lines = sum(len(canonical_json_bytes(e.to_dict())) + 1 for e in events)
    if draft is None and overhead is not None:
        return overhead + lines + objects
    if draft is None:
        order = list(dict.fromkeys(e.stream_id for e in events)) or ["s_" + "0" * 16]
        streams = [
            StreamRecord(sid, "main" if i == 0 else "subagent", parent_stream_id=order[0] if i else None)
            for i, sid in enumerate(order)
        ]
        manifest = RevisionManifest(
            project=project.slug,
            share_id="s_" + "0" * 16,
            revision_id="r_" + "0" * 16,
            parent_revision_id="r_" + "0" * 16,
            author="a" * 16,
            device_id="d" * 16,
            signer_key_id="k" * 32,
            created_at="2026-01-01T00:00:00Z",
            title="t" * 60,
        )
        draft = (manifest, streams, [])
    try:
        built = build_bundle(
            draft[0],
            streams=draft[1],
            tasks=draft[2],
            events=events,
            file_records=records,
            approved_file_bytes=approved,
            existing_objects=existing,
        )
        return built.total_bytes + MANIFEST_SIGNATURE_LINE_BYTES
    except BundleError:
        # Ids the bundler refuses will fail there with a precise error; stay on the safe side of the limit here.
        return 2 * lines + objects + 4096 + 1024 * len(records)


@dataclass
class _Candidate:
    resolved: ResolvedFile
    logical: str
    version: int
    display: str
    snapshot: _Snapshot | None = None
    mime: str = "application/octet-stream"
    extraction: Extraction | None = None
    missing: bool = False
    label: str = ""  # position in the caller's ``files`` list; used wherever a real name could leak through a log


def run_publish_gate(
    *,
    project: ProjectBinding,
    registry: TeamRegistry,
    events: list[EventRecord],
    raw_events: list[RawEvent],
    files: list[tuple[ResolvedFile, str, int]],
    privacy_blocked: bool,
    unverified_origin: bool,
    confirmed_binary_paths: set[str] | None = None,
    gitleaks_bin: str = "gitleaks",
    gitleaks_timeout: int = 30,
    extra_ignore_patterns: list[str] | None = None,
    env_secrets: dict[str, str] | None = None,
    bundle_draft: tuple[RevisionManifest, list[StreamRecord], list[TaskRecord]] | None = None,
    bundle_overhead_bytes: int | None = None,
    existing_objects: set[str] | None = None,
) -> GateResult:
    """Run layers 1-5. Layer 6 (:func:`run_pre_push_gitleaks`) runs on the final staging directory.

    The bundle limit is judged on the real serialization: pass ``bundle_draft`` (the manifest draft, streams and tasks
    later given to ``build_bundle``) for a byte-exact decision. ``bundle_overhead_bytes`` instead states the signed
    size of everything except ``messages.jsonl`` lines and originals. With neither, placeholders of typical length are used.
    ``existing_objects`` are originals already on the branch, which cost nothing again.

    Issues never name a held or excluded file: ``target`` is ``file#<n>``, its 1-based position in ``files``.
    """
    issues: list[GateIssue] = []

    def held() -> GateResult:
        # Nothing sanitized, named or hashed leaves a held result.
        return GateResult(allowed=False, status="held", issues=issues)

    # ---- Layer 1: scope, privacy contagion -------------------------------------------------------------------
    if not isinstance(project, ProjectBinding) or not project.slug:
        issues.append(
            GateIssue(1, "PROJECT_UNREGISTERED", "block", "conversation is not bound to a registered project")
        )
        return held()
    if privacy_blocked is not False:
        issues.append(GateIssue(1, "PRIVACY_BLOCKED", "block", "conversation or one of its sources is private"))
    if unverified_origin is not False:
        issues.append(GateIssue(1, "UNVERIFIED_ORIGIN", "block", "a source of this conversation cannot be verified"))
    if issues:
        return held()

    env = collect_sensitive_env_values() if env_secrets is None else env_secrets
    terms = [*registry.forbidden_terms, *project.forbidden_terms]
    redactions = 0

    def scan(text: str) -> list[str]:
        return scan_residual_high_risk(text, env_secrets=env, forbidden_terms=terms)

    # ---- Layer 1: paths --------------------------------------------------------------------------------------
    roots = [Path(r) for r in project.allowed_roots]
    removed_refs: set[str] = set()
    candidates: list[_Candidate] = []
    for position, (resolved, raw_logical, version) in enumerate(files, 1):
        label = f"file#{position}"
        origin = resolved.ref.origin
        blocked, rule = False, ""
        logical = ""
        try:
            logical = normalize_logical_path(raw_logical)
        except PathPolicyError as exc:
            blocked, rule = True, f"path:{exc.code}"
        if not blocked:
            blocked, rule = is_blacklisted_path(logical, extra_ignore_patterns)
        source = resolved.resolved_path or (Path(resolved.ref.local_path) if resolved.ref.local_path else None)
        for other in (resolved.ref.display_name, *([source.name] if source else [])):
            if not blocked and other:
                blocked, rule = is_blacklisted_path(other, extra_ignore_patterns)
        if not blocked and source is not None and resolved.exists:
            within = roots if origin in _DETACHABLE_ORIGINS else None
            ok, reason = validate_local_file_safe(source, within)
            if not ok and reason != "missing":
                blocked, rule = True, f"file:{reason}"
            elif not ok:
                resolved = replace(resolved, exists=False)
        if blocked:
            removed_refs.update(x for x in (resolved.ref.ref_id, logical, raw_logical) if x)
            if origin in _DETACHABLE_ORIGINS:
                issues.append(GateIssue(1, "FILE_EXCLUDED", "warn", f"file and its references removed ({rule})", label))
            else:
                issues.append(GateIssue(1, "FILE_FORBIDDEN", "block", f"attachment is forbidden ({rule})", label))
            continue
        display = resolved.ref.display_name or logical.rsplit("/", 1)[-1]
        display = re.split(r"[\\/]", display)[-1] or logical.rsplit("/", 1)[-1]
        name_rules = scan(f"{logical}\n{display}")
        if name_rules:
            issues.append(GateIssue(4, "NAME_HIGH_RISK", "block", f"file name matches: {', '.join(name_rules)}", label))
            continue
        candidates.append(
            _Candidate(resolved, logical, int(version), display, missing=not resolved.exists, label=label)
        )
    paths = [c.logical for c in candidates]
    if len(set(paths)) != len(paths) or check_case_collisions(paths):
        issues.append(GateIssue(1, "PATH_COLLISION", "block", "two files collide on a case-insensitive filesystem"))

    # ---- Layer 2: stable bytes -------------------------------------------------------------------------------
    for c in candidates:
        if c.missing:
            continue
        path = c.resolved.resolved_path or Path(c.resolved.ref.local_path or "")
        try:
            c.snapshot = _read_stable(path, c.resolved)
        except _Unstable as exc:
            issues.append(GateIssue(2, "FILE_CHANGED", "block", f"{exc}; requeue", c.label))
        except FileNotFoundError:
            issues.append(GateIssue(2, "FILE_CHANGED", "block", "file disappeared; requeue", c.label))
        except OSError as exc:
            issues.append(GateIssue(2, "FILE_UNREADABLE", "block", f"cannot read file ({type(exc).__name__})", c.label))
    candidates = [c for c in candidates if c.missing or c.snapshot is not None]

    # ---- Layer 5: content inspection (before any size downgrade, so a risky file can never become a reference) --
    scannable: list[tuple[_Candidate, str]] = []
    for c in candidates:
        snap = c.snapshot
        if snap is None:
            continue
        guessed = mimetypes.guess_type(c.logical)[0]
        c.mime = c.resolved.mime if c.resolved.mime != "application/octet-stream" else (guessed or c.resolved.mime)
        if snap.data is None:
            # Nothing about a file nobody could inspect may leave the machine, not even as a reference.
            issues.append(
                GateIssue(
                    5,
                    "TOO_LARGE_TO_SCAN",
                    "block",
                    f"file exceeds the {MAX_INSPECT_BYTES} byte inspection limit",
                    c.label,
                )
            )
            continue
        c.extraction = extract_for_scan(c.logical, snap.data)
        if c.extraction.kind == "broken":
            issues.append(
                GateIssue(
                    5,
                    "ATTACHMENT_UNREADABLE",
                    "block",
                    f"expected readable text but file is {c.extraction.reason}",
                    c.label,
                )
            )
            continue
        rules = set(scan(c.extraction.text)) if c.extraction.text else set()
        if c.extraction.kind == "unscannable":
            rules |= set(scan_secret_tokens(snap.data.decode("latin-1")))
        if rules:
            issues.append(
                GateIssue(
                    5, "ATTACHMENT_HIGH_RISK", "block", f"attachment matches: {', '.join(sorted(rules))}", c.label
                )
            )
            continue
        if c.extraction.text.strip():
            scannable.append((c, c.extraction.text))

    if scannable:
        with tempfile.TemporaryDirectory(prefix="team-git-scan-") as tmp:
            base = Path(tmp)
            dirs: list[tuple[_Candidate, Path]] = []
            for i, (c, text) in enumerate(scannable):
                d = base / "all" / f"{i:05d}"
                d.mkdir(parents=True)
                # The neutral .txt name keeps gitleaks' built-in path allowlist (lock files, svg, ...) out of play.
                (d / "extracted.txt").write_text(text, encoding="utf-8", errors="replace", newline="\n")
                dirs.append((c, d))
            clean, code, message = _run_gitleaks(base / "all", gitleaks_bin, gitleaks_timeout)
            if not clean and code == "GITLEAKS_HIT" and len(dirs) > 1:
                attributed = False
                for c, d in dirs:
                    ok, sub_code, sub_message = _run_gitleaks(d, gitleaks_bin, gitleaks_timeout)
                    if not ok:
                        attributed = True
                        issues.append(GateIssue(5, sub_code, "block", sub_message, c.label))
                if not attributed:
                    issues.append(GateIssue(5, code, "block", message))
            elif not clean:
                issues.append(GateIssue(5, code, "block", message, dirs[0][0].label if len(dirs) == 1 else None))

    # ---- Layers 3 + 4: events --------------------------------------------------------------------------------
    by_ref: dict[str, _Candidate] = {}
    for c in candidates:
        by_ref.setdefault(c.logical, c)
        if c.resolved.ref.ref_id:
            by_ref[c.resolved.ref.ref_id] = c
    sanitized: list[EventRecord] = []
    ref_targets: list[tuple[EventRecord, _Candidate]] = []
    withheld = 0
    for event, raw in zip(events, _pair_raw_events(events, raw_events), strict=True):
        text = event.text
        flags = list(event.flags)
        if event.type == "tool_summary":
            if raw is None:
                withheld += 1
                issues.append(GateIssue(3, "TOOL_ORIGIN_UNKNOWN", "warn", "tool output of unknown origin dropped"))
                continue
            text, was_withheld = sanitize_tool_event(
                raw.tool_name or "", list(raw.tool_paths), text, extra_ignore_patterns=extra_ignore_patterns
            )
            if was_withheld:
                withheld += 1
                if text is None:
                    issues.append(GateIssue(3, "TOOL_ORIGIN_UNKNOWN", "warn", "tool output of unknown origin dropped"))
                    continue
                if "withheld" not in flags:
                    flags.append("withheld")

        file_ref = event.file_ref
        target: _Candidate | None = None
        if text == WITHHELD_PLACEHOLDER:
            file_ref = None
        if file_ref is not None:
            keys = [str(file_ref[k]) for k in ("logical_path", "ref_id", "id") if file_ref.get(k)]
            target = next((by_ref[k] for k in keys if k in by_ref), None)
            named = [str(file_ref[k]) for k in ("logical_path", "display_name") if file_ref.get(k)]
            forbidden = any(k in removed_refs for k in keys) or any(
                is_blacklisted_path(n, extra_ignore_patterns)[0] for n in named
            )
            if forbidden:
                if event.type == "attachment":
                    continue
                file_ref = None
                flags.append("file-withheld")
            else:
                file_ref = {k: file_ref[k] for k in _FILE_REF_KEYS if k in file_ref}
                for key, value in list(file_ref.items()):
                    if isinstance(value, str):
                        if key in ("logical_path", "display_name") and scan(value):
                            issues.append(GateIssue(4, "NAME_HIGH_RISK", "block", "file reference name is high risk"))
                        file_ref[key], found = redact_text(value, env_secrets=env, forbidden_terms=terms)
                        redactions += sum(f["count"] for f in found)
                if target is None and "logical_path" in file_ref:
                    try:
                        file_ref["logical_path"] = normalize_logical_path(file_ref["logical_path"])
                    except PathPolicyError:
                        del file_ref["logical_path"]

        if text:
            text, found = redact_text(text, env_secrets=env, forbidden_terms=terms)
            redactions += sum(f["count"] for f in found)
            rules = scan(text)
            if rules:
                issues.append(
                    GateIssue(
                        4,
                        "RESIDUAL_HIGH_RISK",
                        "block",
                        f"text still matches after redaction: {', '.join(rules)}",
                        event.event_id,
                    )
                )
                continue
        clean_event = replace(event, text=text, file_ref=file_ref, flags=flags)
        sanitized.append(clean_event)
        if target is not None and file_ref is not None:
            ref_targets.append((clean_event, target))

    if any(i.severity == "block" for i in issues):
        return held()

    # ---- Layers 2 + 5: size routing and binary authorization -------------------------------------------------
    max_file = int(registry.max_file_bytes)
    max_bundle = int(registry.max_bundle_bytes)
    records: dict[int, FileRecord] = {}
    approved: dict[str, bytes] = {}
    object_by_sha: dict[str, str] = {}
    pending: list[str] = []

    def reference(c: _Candidate, reason: str) -> FileRecord:
        snap = c.snapshot
        return FileRecord(
            logical_path=c.logical,
            display_name=c.display,
            file_version=c.version,
            sha256=snap.sha256 if snap else "",
            bytes=snap.size if snap else 0,
            mime=c.mime,
            mode="reference",
            omit_reason=reason,
        )

    for c in candidates:
        snap = c.snapshot
        if snap is None:
            records[id(c)] = reference(c, "missing")
            issues.append(GateIssue(2, "FILE_MISSING", "warn", "original is missing; listed as a gap", c.logical))
            continue
        if snap.data is None or c.extraction is None:  # unreachable unless a check above was bypassed
            issues.append(GateIssue(5, "TOO_LARGE_TO_SCAN", "block", "file was not inspected", c.label))
            return held()
        if snap.size > max_file:
            records[id(c)] = reference(c, f"file_too_large:{snap.size}>{max_file}")
            issues.append(GateIssue(2, "FILE_TOO_LARGE", "downgrade", "file exceeds the per-file limit", c.logical))
            continue
        if c.extraction.kind != "text":
            if (
                check_binary_attachment_policy(c.logical, project, confirmed_binary_paths, sha256=snap.sha256)
                == "confirm"
            ):
                pending.append(c.logical)
                issues.append(
                    GateIssue(
                        5,
                        "BINARY_CONFIRM_REQUIRED",
                        "confirm",
                        f"original cannot be fully scanned ({c.extraction.reason})",
                        c.logical,
                    )
                )
                continue
            issues.append(
                GateIssue(5, "BINARY_UNSCANNED", "warn", "authorized original was not fully scanned", c.logical)
            )
        obj = object_by_sha.setdefault(snap.sha256, object_path_for(snap.sha256, c.logical))
        approved[obj] = snap.data
        records[id(c)] = FileRecord(
            logical_path=c.logical,
            display_name=c.display,
            file_version=c.version,
            sha256=snap.sha256,
            bytes=snap.size,
            mime=c.mime,
            mode="original",
            object_path=obj,
        )

    def link_events() -> None:
        for event, target in ref_targets:
            record = records.get(id(target))
            if record is not None:
                event.file_ref = {
                    **(event.file_ref or {}),
                    "logical_path": record.logical_path,
                    "display_name": record.display_name,
                    "file_version": record.file_version,
                    "sha256": record.sha256,
                    "bytes": record.bytes,
                    "mode": record.mode,
                }

    existing = existing_objects or set()
    while True:
        link_events()
        listed = [records[id(c)] for c in candidates if id(c) in records]
        total = _bundle_size(project, sanitized, listed, approved, bundle_draft, bundle_overhead_bytes, existing)
        excess = total - max_bundle
        if excess <= 0:
            break
        # Safe originals give way to references: the smallest one that is big enough, otherwise the biggest.
        movable = {p: len(d) for p, d in approved.items() if p not in existing}
        if not movable:
            issues.append(
                GateIssue(
                    2,
                    "BUNDLE_TOO_LARGE",
                    "block",
                    f"revision needs {total} bytes without originals; the limit is {max_bundle}",
                )
            )
            return held()
        enough = [p for p, n in movable.items() if n >= excess]
        # ``approved`` keeps the caller's order; on equal sizes the file listed last gives way.
        rank = {p: n for n, p in enumerate(movable)}
        victim = (
            min(enough, key=lambda p: (movable[p], -rank[p]))
            if enough
            else max(movable, key=lambda p: (movable[p], rank[p]))
        )
        del approved[victim]
        for c in candidates:
            record = records.get(id(c))
            if record is not None and record.object_path == victim:
                records[id(c)] = reference(c, f"bundle_limit:{max_bundle}")
                issues.append(
                    GateIssue(2, "BUNDLE_LIMIT", "downgrade", "revision would exceed the bundle limit", c.logical)
                )

    return GateResult(
        allowed=not pending,
        status="confirm_required" if pending else "passed",
        issues=issues,
        sanitized_events=sanitized,
        resolved_files=[records[id(c)] for c in candidates if id(c) in records],
        approved_file_bytes=approved,
        pending_confirm_files=pending,
        withheld_count=withheld,
        redaction_count=redactions,
    )


__all__ = [
    "Extraction",
    "check_binary_attachment_policy",
    "extract_for_scan",
    "run_pre_push_gitleaks",
    "run_publish_gate",
    "staging_digest",
]
