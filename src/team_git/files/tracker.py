"""Attachment resolution & ``logical_path`` versioning.

Files may ONLY come from (PRD §1.4 / roadmap §3.2):

1. ``attachment``  — T3 message ``attachments[]``: exact ``<t3_data_dir>/attachments/<id>.<ext>`` match
2. ``file_change`` — a path recorded by a ``file_change`` item that lies inside the project's ``allowed_roots``
3. ``explicit``    — a file the user explicitly added
4. ``tracked``     — a path listed in ``project.tracked_files`` (relative entries match in EVERY root)
5. ``artifact``    — a managed Antigravity artifact: a regular file below ``<antigravity_root>/brain/<cid>/`` of a
   root passed explicitly to the tracker, never inside ``.system_generated/`` or ``scratch/`` (SEC-FILE-03). The
   ``.gemini`` blacklist entry is NOT relaxed: the blacklist is applied to the artifact's path relative to
   ``brain/<cid>/`` and to its ``logical_path`` (``artifacts/<rel>``), so only the managed store prefix is exempt.
   Every other origin is still checked against the blacklist with its full path.

Never scans the disk, never guesses from prose paths, never looks into ``Downloads``/``Desktop`` by name.
Safety checks (Fable ``security.paths``) are mandatory: if that module is unavailable resolution fails closed.
Hashing opens the file with ``O_NOFOLLOW`` and verifies ``S_ISREG`` + ``(st_dev, st_ino)`` against the checked
path (closes the check/use TOCTOU window). ``file_version`` starts at 1 and only increments when the hash
changes (``StateDB.allocate_file_version``); a rename is remove + add; two different contents claiming the same
``logical_path`` (or case-colliding paths) are refused instead of silently overwriting each other.
"""

from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import stat
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from team_git.config import expand_home, forbidden_root_reason, is_under, parse_iso, path_key, path_keys
from team_git.models import ProjectBinding, RawAttachmentRef, ResolvedFile

_ATTACHMENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
_EXT_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")
_WIN_RESERVED = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$", re.IGNORECASE)
_ILLEGAL_CHARS = re.compile(r'[<>:"|?*\x00-\x1f]')
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_CHUNK = 1024 * 1024
_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
# Antigravity internals that are never shared, wherever they appear below ``brain/<cid>/``.
ARTIFACT_EXCLUDED_DIRS = frozenset({".system_generated", "scratch", ".user_uploaded"})


def _parts_below(path: str, base: str) -> list[str] | None:
    """Components of ``path`` below ``base`` in their original spelling, or ``None`` when it is not inside.

    Compared component by component on ``path_key`` (case-folded, NFC). Cutting ``path`` at ``len(base)`` would
    be wrong as soon as the two spell the same directory in different Unicode forms or case: on macOS a path can
    arrive decomposed (NFD), and then it is longer than the configured root it lies in.
    """
    norm = path.replace("\\", "/")
    lead = "//" if norm.startswith("//") else "/" if norm.startswith("/") else ""
    parts = [x for x in norm.split("/") if x]
    base_key = path_key(base)
    for n in range(1, len(parts)):
        if path_key(lead + "/".join(parts[:n])) == base_key:
            return parts[n:]
    return None


class TrackerError(ValueError):
    pass


@dataclass
class TrackedFile:
    """A resolved file bound to its project-relative ``logical_path`` and allocated ``file_version``."""

    resolved: ResolvedFile
    logical_path: str
    file_version: int

    def as_gate_tuple(self) -> tuple[ResolvedFile, str, int]:
        return (self.resolved, self.logical_path, self.file_version)


# ---------------------------------------------------------------------------
# Fable security hooks (mandatory, fail-closed)
# ---------------------------------------------------------------------------


def _security() -> Any:
    try:
        from team_git.security import paths as sec  # Fable (CONTRACTS §2)
    except ImportError as exc:  # pragma: no cover - fail closed
        raise TrackerError("security_module_unavailable") from exc
    return sec


def normalize_logical_path(path: str) -> str:
    """Delegate to ``security.paths.normalize_logical_path`` (raises on unsafe paths)."""
    return _security().normalize_logical_path(path)


def _safe_display_name(name: str) -> str:
    base = unicodedata.normalize("NFC", str(name or "")).replace("\\", "/").rsplit("/", 1)[-1].strip()
    base = _ILLEGAL_CHARS.sub("_", base).rstrip(" .")
    if not base or base in (".", "..") or _WIN_RESERVED.match(base):
        base = "attachment"
    return base[:200]


# ---------------------------------------------------------------------------
# hashing / safety
# ---------------------------------------------------------------------------


def sha256_file(path: Path, *, expect: os.stat_result | None = None) -> tuple[str, int, os.stat_result]:
    """Hash a regular file opened without following links; verify identity against ``expect`` if given."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise TrackerError("open_failed") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TrackerError("not_regular_file")
        if expect is not None and (st.st_dev, st.st_ino) != (expect.st_dev, expect.st_ino):
            raise TrackerError("file_swapped_during_check")
        h = hashlib.sha256()
        size = 0
        with os.fdopen(os.dup(fd), "rb") as fh:
            while True:
                chunk = fh.read(_CHUNK)
                if not chunk:
                    break
                size += len(chunk)
                h.update(chunk)
        st2 = os.fstat(fd)
    finally:
        os.close(fd)
    if (st.st_size, st.st_mtime_ns) != (st2.st_size, st2.st_mtime_ns) or size != st2.st_size:
        raise TrackerError("changed_during_read")
    return h.hexdigest(), size, st


def _is_reparse_point(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


def _check_path(
    path: Path, allowed_roots: list[str] | None, *, blacklist_targets: list[str] | None = None
) -> tuple[str | None, os.stat_result | None]:
    """Local + Fable safety checks. Returns ``(error, lstat)``.

    ``blacklist_targets`` replaces the full path for the blacklist check (managed artifacts only: their store lives
    under ``~/.gemini``); every target must pass.
    """
    try:
        lst = os.lstat(path)
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "stat_failed", None
    if stat.S_ISLNK(lst.st_mode) or _is_reparse_point(lst):
        return "symlink_or_reparse_point", None
    if not stat.S_ISREG(lst.st_mode):
        return "not_regular_file", None
    if allowed_roots is not None:
        rkeys = path_keys(os.path.realpath(path))
        roots_ok = False
        for r in allowed_roots:
            for rk in path_keys(os.path.realpath(r)) + path_keys(r):
                if any(is_under(k, rk) for k in rkeys):
                    roots_ok = True
        if not roots_ok:
            return "outside_allowed_roots", None
    try:
        sec = _security()
    except TrackerError:
        return "security_module_unavailable", None
    ok, reason = sec.validate_local_file_safe(
        path, [Path(r) for r in allowed_roots] if allowed_roots is not None else None
    )
    if not ok:
        return reason or "unsafe_path", None
    for target in blacklist_targets if blacklist_targets is not None else [str(path)]:
        blocked, rule = sec.is_blacklisted_path(target)
        if blocked:
            return f"blacklisted:{rule}", None
    return None, lst


def _guess_mime(name: str, fallback: str | None = None) -> str:
    if fallback:
        return fallback
    mime, _ = mimetypes.guess_type(name)
    return mime or "application/octet-stream"


def _is_abs(p: str) -> bool:
    return os.path.isabs(p) or bool(re.match(r"^[A-Za-z]:[\\/]", p)) or p.startswith("\\\\")


# ---------------------------------------------------------------------------
# Tracker
# ---------------------------------------------------------------------------


class AttachmentTracker:
    """Resolve :class:`RawAttachmentRef` items to local files under strict provenance rules."""

    def __init__(
        self,
        *,
        t3_data_dir: Path | None = None,
        project: ProjectBinding | None = None,
        home: Path | None = None,
        antigravity_roots: list[str | Path] | None = None,
    ) -> None:
        self.t3_data_dir = Path(t3_data_dir) if t3_data_dir else None
        self.project = project
        self.home = home
        # Only these roots may provide managed artifacts; nothing is assumed by default.
        self.antigravity_roots = [expand_home(str(r), home=home) for r in antigravity_roots or [] if str(r).strip()]

    # -- managed Antigravity artifacts ---------------------------------------

    def locate_artifact(self, local_path: str | None) -> tuple[tuple[str, str, str] | None, str | None]:
        """Validate a managed artifact path: ``((root, cid, rel), None)`` or ``(None, error)``.

        ``rel`` is the file name directly below ``<root>/brain/<cid>/``. Lexical and realpath containment must both
        hold, ``cid`` must be one safe path segment, and the file is neither nested, hidden, ``*.pb`` nor inside an
        excluded internal directory.
        """
        if not self.antigravity_roots:
            return None, "antigravity_roots_unset"
        if not local_path or "\x00" in local_path:
            return None, "missing_path"
        expanded = expand_home(local_path, home=self.home)
        if not _is_abs(expanded):
            return None, "relative_artifact_path"
        if ".." in expanded.replace("\\", "/").split("/"):
            return None, "path_traversal"
        keys = path_keys(expanded)
        hits = [
            root
            for root in self.antigravity_roots
            if any(is_under(k, bk) and k != bk for k in keys for bk in path_keys(os.path.join(root, "brain")))
        ]
        if not hits:
            return None, "outside_antigravity_roots"
        root = max(hits, key=lambda r: len(path_key(r)))  # nested roots: the innermost one owns the file
        # Recover the original-case components below ``brain/`` from the expanded path itself.
        lexical = os.path.abspath(expanded)
        brain_abs = os.path.abspath(os.path.join(root, "brain"))
        real_brain = os.path.realpath(brain_abs)
        parts = _parts_below(lexical, brain_abs)
        if parts is None:
            parts = _parts_below(os.path.realpath(lexical), real_brain)
        if parts is None:
            return None, "outside_antigravity_roots"
        if len(parts) < 2:
            return None, "not_an_artifact"
        cid, rel_parts = parts[0], parts[1:]
        if not _CID_RE.match(cid):
            return None, "invalid_conversation_id"
        if any(seg in (".", "..") for seg in rel_parts):
            return None, "path_traversal"
        if any(seg.casefold() in ARTIFACT_EXCLUDED_DIRS for seg in rel_parts):
            return None, "artifact_internal_dir"
        # Same rules as the adapter that lists artifacts: a plain file directly inside ``brain/<cid>/``, never a
        # hidden entry and never Antigravity's own protobuf state.
        if len(rel_parts) != 1:
            return None, "artifact_nested_path"
        try:
            blocked, rule = _security().is_blacklisted_path(rel_parts[0])
        except TrackerError:
            return None, "security_module_unavailable"
        if blocked:
            return None, f"blacklisted:{rule}"
        if any(seg.startswith(".") for seg in rel_parts):
            return None, "artifact_hidden_file"
        if rel_parts[-1].lower().endswith(".pb"):
            return None, "artifact_internal_file"
        return (root, cid, "/".join(rel_parts)), None

    # -- T3 attachments ----------------------------------------------------

    @property
    def attachments_dir(self) -> Path | None:
        return self.t3_data_dir / "attachments" if self.t3_data_dir else None

    def find_t3_attachment(self, attachment_id: str, *, ext_hint: str | None = None) -> tuple[Path | None, str | None]:
        """Locate ``<attachments>/<id>.<ext>`` by exact stem match inside the attachments dir only."""
        adir = self.attachments_dir
        if adir is None:
            return None, "t3_data_dir_unset"
        if not _ATTACHMENT_ID_RE.match(attachment_id or "") or ".." in attachment_id:
            return None, "invalid_attachment_id"
        if ext_hint and _EXT_RE.match(ext_hint):
            direct = adir / f"{attachment_id}.{ext_hint}"
            if os.path.lexists(direct):
                return direct, None
        matches: list[Path] = []
        try:
            with os.scandir(adir) as it:
                for entry in it:
                    stem, dot, ext = entry.name.rpartition(".")
                    if dot and stem == attachment_id and _EXT_RE.match(ext):
                        matches.append(Path(entry.path))
        except FileNotFoundError:
            return None, "attachments_dir_missing"
        except OSError:
            return None, "attachments_dir_unreadable"
        if not matches:
            return None, "attachment_missing"
        if len(matches) > 1:
            return None, "attachment_ambiguous"
        return matches[0], None

    # -- generic resolution -------------------------------------------------

    def _roots(self) -> list[str]:
        if not self.project:
            return []
        return [expand_home(r, home=self.home) for r in self.project.allowed_roots]

    def _tracked_paths(self) -> list[str]:
        if not self.project:
            return []
        out: list[str] = []
        for tf in self.project.tracked_files:
            tf = expand_home(tf, home=self.home)
            if _is_abs(tf):
                out.append(tf)
            else:
                out.extend(os.path.join(root, tf) for root in self._roots())
        return out

    def resolve(self, ref: RawAttachmentRef, *, turn_ts: str | None = None) -> ResolvedFile:
        origin = ref.origin
        path: Path | None = None
        err: str | None = None
        allowed: list[str] | None = None
        if origin == "attachment":
            ext_hint = None
            if ref.display_name and "." in ref.display_name:
                ext_hint = ref.display_name.rsplit(".", 1)[-1].lower()
            adir = self.attachments_dir
            if adir is not None:
                allowed = [str(adir)]
            if ref.local_path:
                cand = Path(ref.local_path)
                in_store = (
                    adir is not None
                    and path_key(cand.parent) == path_key(adir)
                    and cand.name.rpartition(".")[0] == ref.ref_id
                )
                roots = self._roots()
                if in_store:
                    path = cand
                elif _is_abs(ref.local_path) and any(
                    is_under(k, rk) for k in path_keys(ref.local_path) for r in roots for rk in path_keys(r)
                ):
                    # A file attached from inside the project's registered roots (not copied into the T3 store).
                    path, allowed = cand, roots
                else:
                    err = "attachment_path_mismatch"
            else:
                path, err = self.find_t3_attachment(ref.ref_id, ext_hint=ext_hint)
        elif origin == "file_change":
            roots = self._roots()
            if not roots:
                err = "no_registered_roots"
            elif not ref.local_path:
                err = "missing_path"
            elif not _is_abs(ref.local_path):
                err = "relative_file_change_path"
            else:
                path = Path(ref.local_path)
                allowed = roots
        elif origin == "tracked":
            if not ref.local_path:
                err = "missing_path"
            else:
                cand_keys = set(path_keys(expand_home(ref.local_path, home=self.home)))
                if not any(cand_keys & set(path_keys(t)) for t in self._tracked_paths()):
                    err = "not_a_tracked_file"
                else:
                    path = Path(expand_home(ref.local_path, home=self.home))
                    allowed = self._roots() or None
        elif origin == "explicit":
            if not ref.local_path or not _is_abs(expand_home(ref.local_path, home=self.home)):
                err = "missing_or_relative_path"
            else:
                path = Path(expand_home(ref.local_path, home=self.home))
                allowed = None
        elif origin == "artifact":
            return self._resolve_artifact(ref, turn_ts=turn_ts)
        else:
            err = "unsupported_origin"

        if err or path is None:
            return ResolvedFile(ref=ref, exists=False, error=err or "unresolved")

        if origin in ("file_change", "attachment") and forbidden_root_reason(str(path), home=self.home):
            # A registered root never sits in a forbidden dir; a file_change path pointing there is refused.
            if not (allowed and any(is_under(path_key(path), path_key(r)) for r in allowed)):
                return ResolvedFile(ref=ref, exists=False, error="forbidden_location")

        err, lst = _check_path(path, allowed)
        if err:
            return ResolvedFile(ref=ref, exists=False, error=err)
        return self._hashed(ref, path, lst, turn_ts=turn_ts)

    def _resolve_artifact(self, ref: RawAttachmentRef, *, turn_ts: str | None) -> ResolvedFile:
        located, err = self.locate_artifact(ref.local_path)
        if err or located is None:
            return ResolvedFile(ref=ref, exists=False, error=err or "unresolved")
        root, cid, rel = located
        path = Path(expand_home(str(ref.local_path), home=self.home))
        logical = "artifacts/" + rel
        # Containment is checked against the root (so ``brain`` and ``<cid>`` themselves may not be links either);
        # the blacklist sees the artifact's own path, never the ``.gemini`` store prefix.
        err, lst = _check_path(path, [root], blacklist_targets=[rel, logical])
        if err:
            return ResolvedFile(ref=ref, exists=False, error=err)
        real_store = path_keys(os.path.realpath(os.path.join(root, "brain", cid)))
        if not any(is_under(k, sk) for k in path_keys(os.path.realpath(path)) for sk in real_store):
            return ResolvedFile(ref=ref, exists=False, error="outside_artifact_store")
        return self._hashed(ref, path, lst, turn_ts=turn_ts)

    def _hashed(
        self, ref: RawAttachmentRef, path: Path, lst: os.stat_result | None, *, turn_ts: str | None
    ) -> ResolvedFile:
        try:
            digest, size, st = sha256_file(path, expect=lst)
        except TrackerError as exc:
            return ResolvedFile(ref=ref, exists=False, error=str(exc))

        modified_after = False
        ts = parse_iso(turn_ts or ref.recorded_at)
        if ts is not None and st.st_mtime > ts.timestamp() + 1.0:
            modified_after = True
        name = ref.display_name or path.name
        return ResolvedFile(
            ref=ref,
            exists=True,
            resolved_path=path,
            bytes_size=size,
            sha256=digest,
            mime=_guess_mime(name, ref.mime),
            modified_after_turn=modified_after,
        )

    # -- logical paths ------------------------------------------------------

    def logical_path_for(self, resolved: ResolvedFile) -> str:
        """Project-relative POSIX path for registered-dir files; ``attachments/<name>`` for uploads."""
        ref = resolved.ref
        if ref.origin == "artifact":
            # Always derived from the validated location (a hint can never move an artifact elsewhere).
            located, err = self.locate_artifact(ref.local_path)
            if err or located is None:
                raise TrackerError(err or "unresolved")
            return normalize_logical_path("artifacts/" + located[2])
        if ref.logical_path_hint:
            return normalize_logical_path(ref.logical_path_hint)
        if resolved.resolved_path is not None and ref.origin in ("file_change", "tracked", "explicit"):
            rk = path_key(resolved.resolved_path)
            best: str | None = None
            for root in self._roots():
                root_k = path_key(root)
                if is_under(rk, root_k) and rk != root_k and (best is None or len(root_k) > len(path_key(best))):
                    best = root
            if best is not None:
                rel = os.path.relpath(os.path.abspath(resolved.resolved_path), os.path.abspath(best))
                return normalize_logical_path(PurePosixPath(*Path(rel).parts).as_posix())
        return normalize_logical_path("attachments/" + _safe_display_name(ref.display_name or "attachment"))

    @staticmethod
    def _rename_clashing_uploads(candidates: dict[str, list[ResolvedFile]]) -> None:
        """Give chat uploads that share a name but not their content distinct logical paths (in place).

        ``image.png`` pasted twice is normal, so uploads never conflict with each other: the earliest keeps
        ``attachments/<name>``, later ones become ``attachments/<stem>-<hash><ext>``. The hash comes from the content,
        so the name is the same in every revision. Files with a path of their own (workspace changes, tracked or
        explicit files, hinted paths) are never renamed: for them a clash stays a conflict the user must resolve.
        """

        def movable(rf: ResolvedFile) -> bool:
            return rf.ref.origin == "attachment" and not rf.ref.logical_path_hint

        uploads = [(lp, rf) for lp, items in candidates.items() for rf in items if movable(rf)]
        uploads.sort(key=lambda x: (x[1].ref.recorded_at or "", x[0], x[1].ref.ref_id, x[1].sha256 or ""))
        owner: dict[str, tuple[str, str | None]] = {}  # collision key -> (path, sha256)
        for lp, items in candidates.items():
            for rf in items:
                if not movable(rf):
                    owner.setdefault(_security().case_key(lp), (lp, rf.sha256))
        for lp, rf in uploads:
            digest = rf.sha256 or ""
            folder, _, name = lp.rpartition("/")
            stem, dot, ext = name.rpartition(".")
            if not stem:
                stem, dot, ext = name, "", ""
            target = lp
            for size in (0, 8, 16, 64):
                if size:
                    tail = f"-{digest[:size]}{dot}{ext}"
                    target = normalize_logical_path(f"{folder}/{stem[: max(1, 200 - len(tail))]}{tail}")
                if owner.setdefault(_security().case_key(target), (target, digest)) == (target, digest):
                    break
            if target != lp:
                candidates[lp].remove(rf)
                candidates.setdefault(target, []).append(rf)
        for lp in [lp for lp, items in candidates.items() if not items]:
            del candidates[lp]

    def track(
        self,
        refs: list[RawAttachmentRef],
        *,
        state: Any | None = None,
        conversation_id: str | None = None,
        turn_ts_by_ref: dict[str, str] | None = None,
    ) -> tuple[list[TrackedFile], list[ResolvedFile]]:
        """Resolve refs, refuse ``logical_path`` / case conflicts, then allocate versions via ``state``.

        Returns ``(tracked, unresolved)``. Unresolved / conflicting items are surfaced (``error`` set), never
        silently dropped or overwritten; the caller must pick a replacement or a new path for conflicts.
        """
        unresolved: list[ResolvedFile] = []
        ts_map = turn_ts_by_ref or {}
        candidates: dict[str, list[ResolvedFile]] = {}
        for ref in refs:
            rf = self.resolve(ref, turn_ts=ts_map.get(ref.ref_id))
            if not rf.exists or not rf.sha256 or rf.error:
                unresolved.append(rf)
                continue
            try:
                lp = self.logical_path_for(rf)
            except Exception:
                rf.error = "unsafe_logical_path"
                unresolved.append(rf)
                continue
            candidates.setdefault(lp, []).append(rf)

        self._rename_clashing_uploads(candidates)
        chosen: dict[str, ResolvedFile] = {}
        for lp, items in candidates.items():
            if len({i.sha256 for i in items}) > 1:
                for i in items:
                    i.error = "logical_path_conflict"
                    unresolved.append(i)
                continue
            chosen[lp] = items[0]  # identical content observed several times: one entry

        collisions = _security().check_case_collisions(sorted(chosen))
        bad = {p for pair in collisions for p in pair}
        for lp in sorted(bad):
            rf = chosen.pop(lp, None)
            if rf is not None:
                rf.error = "case_collision"
                unresolved.append(rf)

        tracked: list[TrackedFile] = []
        for lp in sorted(chosen):
            rf = chosen[lp]
            version = 1
            if state is not None and conversation_id:
                version = int(state.allocate_file_version(conversation_id, lp, rf.sha256, rf.bytes_size))
            tracked.append(TrackedFile(resolved=rf, logical_path=lp, file_version=version))
        return tracked, unresolved


def file_change_refs_from_paths(
    paths: list[str], *, message_key: str | None = None, recorded_at: str | None = None, base_dir: str | None = None
) -> list[RawAttachmentRef]:
    """Turn ``file_change.changes[].path`` values into refs (relative paths resolved against ``base_dir`` only)."""
    out: list[RawAttachmentRef] = []
    for p in paths:
        if not p:
            continue
        full = p
        if not _is_abs(p):
            if not base_dir:
                continue
            full = os.path.join(base_dir, p)
        digest = hashlib.sha256(path_key(full).encode("utf-8")).hexdigest()[:16]
        out.append(
            RawAttachmentRef(
                ref_id=f"fc_{digest}",
                display_name=os.path.basename(full.replace("\\", "/")),
                local_path=full,
                message_key=message_key,
                recorded_at=recorded_at,
                origin="file_change",
            )
        )
    return out


__all__ = [
    "ARTIFACT_EXCLUDED_DIRS",
    "AttachmentTracker",
    "TrackedFile",
    "TrackerError",
    "file_change_refs_from_paths",
    "normalize_logical_path",
    "sha256_file",
]
