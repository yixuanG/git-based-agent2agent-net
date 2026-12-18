"""Cross-OS path policy: logical path normalization, blacklist, ``.teamshareignore`` and local file safety.

Every check here is fail-closed: anything that cannot be proven safe on macOS, Linux *and* Windows is refused.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import unicodedata
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

TEAMSHAREIGNORE_FILENAME = ".teamshareignore"
MAX_IGNORE_BYTES = 64 * 1024
MAX_SEGMENT_BYTES = 255
MAX_LOGICAL_PATH_BYTES = 1024

_ILLEGAL_CHARS = frozenset('<>:"|?*')
# Bidi overrides/isolates and invisible joiners let two different names render identically.
_DECEPTIVE_CHARS = frozenset("​‎‏‪‫‬‭‮⁠⁦⁧⁨⁩﻿")
_SUPERSCRIPT_DIGITS = str.maketrans({"¹": "1", "²": "2", "³": "3"})
_RESERVED_NAMES = frozenset(
    ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"]
    + [f"COM{i}" for i in range(10)]
    + [f"LPT{i}" for i in range(10)]
)
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_REPARSE_POINT = 0x400  # FILE_ATTRIBUTE_REPARSE_POINT

# Matched case-insensitively against EVERY path component (so nested and directory forms are covered).
BLACKLIST_COMPONENT_GLOBS: tuple[str, ...] = (
    ".env*",
    "*.pem",
    "*.key",
    "id_*",
    "credentials*",
    "*.sqlite*",
    "*.db",
    "*.db-wal",
    "*.db-shm",
    "*.db-journal",
    "*.p12",
    "*.pfx",
    "*.ppk",
    "*.jks",
    "*.keystore",
    "*.kdbx",
    ".netrc",
    "_netrc",
    ".npmrc",
    ".yarnrc*",
    ".pypirc",
    ".pgpass",
    ".my.cnf",
    ".git-credentials",
    ".htpasswd",
    ".dockercfg",
    ".bash_history",
    ".zsh_history",
    ".python_history",
    ".node_repl_history",
    ".credentials*",
    "auth.json",
    "keychain-db",
    "*.keychain",
    "*.keychain-db",
    # Agent/tool configuration is never shipped to a teammate's auto-discovery directories.
    ".mcp.json",
    ".gitattributes",
    ".gitmodules",
)
BLACKLIST_DIRS: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        "secrets",
        ".secrets",
        ".gnupg",
        ".kube",
        ".docker",
        ".azure",
        ".gcloud",
        ".git",
        ".claude",
        ".codex",
        ".gemini",
        ".team-git",
        ".password-store",
        "keychains",
    }
)


class PathPolicyError(ValueError):
    """A logical path violates the cross-OS path contract."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class IgnoreParseError(ValueError):
    """``.teamshareignore`` is malformed; callers must stop publishing (fail-closed)."""


# ---------------------------------------------------------------------------
# Logical paths
# ---------------------------------------------------------------------------


def _is_reserved_windows_name(segment: str) -> bool:
    stem = segment.split(".", 1)[0].rstrip(" ").translate(_SUPERSCRIPT_DIGITS).upper()
    return stem in _RESERVED_NAMES


def normalize_logical_path(path: str) -> str:
    """Return the canonical NFC POSIX relative path or raise :class:`PathPolicyError`."""
    if not isinstance(path, str) or not path:
        raise PathPolicyError("empty", "logical path is empty")
    try:
        path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PathPolicyError("not_utf8", "logical path is not valid UTF-8") from exc
    # NFC first: composition can introduce characters that must still be checked (e.g. U+037E -> ';').
    p = unicodedata.normalize("NFC", path)
    if p.startswith(("\\\\", "//")):
        raise PathPolicyError("unc", "UNC/network paths are not allowed")
    if _DRIVE_RE.match(p):
        raise PathPolicyError("drive_letter", "drive letters are not allowed")
    p = p.replace("\\", "/")
    if p.startswith("/"):
        raise PathPolicyError("absolute", "absolute paths are not allowed")

    out: list[str] = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise PathPolicyError("traversal", "parent traversal is not allowed")
        for ch in seg:
            if ch in _ILLEGAL_CHARS:
                raise PathPolicyError("illegal_char", "path contains a character illegal on Windows")
            if unicodedata.category(ch) == "Cc" or ch in _DECEPTIVE_CHARS:
                raise PathPolicyError("control_char", "path contains control or invisible characters")
        if seg[-1] in ". ":
            raise PathPolicyError("trailing_dot_space", "path segment ends with a dot or space")
        if _is_reserved_windows_name(seg):
            raise PathPolicyError("reserved_name", "path uses a reserved Windows device name")
        if seg == "~" or seg.casefold() == ".git":
            raise PathPolicyError("control_path", "path targets a control directory")
        if len(seg.encode("utf-8")) > MAX_SEGMENT_BYTES:
            raise PathPolicyError("too_long", "path segment is too long")
        out.append(seg)
    if not out:
        raise PathPolicyError("empty", "logical path is empty")
    result = "/".join(out)
    if len(result.encode("utf-8")) > MAX_LOGICAL_PATH_BYTES:
        raise PathPolicyError("too_long", "logical path is too long")
    return result


def case_key(path: str) -> str:
    """Collision key shared by case-insensitive and Unicode-normalizing filesystems."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFD", path.replace("\\", "/")).casefold())


def check_case_collisions(paths: Iterable[str]) -> list[tuple[str, str]]:
    """Return ``(first, second)`` pairs that would collapse onto the same file or a file/dir clash."""
    collisions: list[tuple[str, str]] = []
    seen_files: dict[str, str] = {}
    seen_dirs: dict[str, str] = {}
    for p in paths:
        key = case_key(p)
        prior = seen_files.get(key)
        if prior is not None:
            if prior != p:
                collisions.append((prior, p))
            continue
        if key in seen_dirs:  # "a/b" already exists and now "A" wants to be a file
            collisions.append((seen_dirs[key], p))
        seen_files[key] = p
        parts = p.replace("\\", "/").split("/")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i])
            pkey = case_key(parent)
            if pkey in seen_files:
                collisions.append((seen_files[pkey], p))
            other = seen_dirs.setdefault(pkey, p)
            if other != p:
                other_parent = "/".join(other.replace("\\", "/").split("/")[:i])
                if other_parent != parent:
                    collisions.append((other, p))
    return collisions


def object_path_for(sha256: str, name: str) -> str:
    """Content-addressed repository path ``objects/sha256/<hh>/<sha256>.<ext>``."""
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise PathPolicyError("bad_sha256", "invalid sha256")
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if not re.fullmatch(r"[a-z0-9]{1,16}", ext):
        ext = "bin"
    return f"objects/sha256/{sha256[:2]}/{sha256}.{ext}"


# ---------------------------------------------------------------------------
# Blacklist + .teamshareignore
# ---------------------------------------------------------------------------


def _translate_glob(glob: str) -> str:
    """Translate one gitignore-style glob to a regex body (``*``/``?`` never cross ``/``, ``**`` does)."""
    out: list[str] = []
    i, n = 0, len(glob)
    while i < n:
        ch = glob[i]
        if ch == "*":
            if glob.startswith("**/", i):
                out.append("(?:[^/]+/)*")
                i += 3
                continue
            if glob.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            j = i + 1
            if j < n and glob[j] in "!^":
                j += 1
            if j < n and glob[j] == "]":
                j += 1
            while j < n and glob[j] != "]":
                j += 1
            if j >= n:
                raise IgnoreParseError("unterminated character class")
            body = glob[i + 1 : j]
            negate = body[:1] in ("!", "^")
            body = body[1:] if negate else body
            body = re.sub(r"([\\\[\]&~|^])", r"\\\1", body)
            out.append(f"[{'^/' if negate else ''}{body}]")
            i = j + 1
            continue
        elif ch == "\\":
            if i + 1 >= n:
                raise IgnoreParseError("dangling escape")
            out.append(re.escape(glob[i + 1]))
            i += 2
            continue
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


_COMPONENT_RES = [(g, re.compile(_translate_glob(g), re.IGNORECASE)) for g in BLACKLIST_COMPONENT_GLOBS]


@lru_cache(maxsize=512)
def _compile_ignore(pattern: str) -> re.Pattern[str]:
    pat = unicodedata.normalize("NFC", pattern)
    dir_only = pat.endswith("/") and not pat.endswith("\\/")
    body = pat.strip("/") if not pat.endswith("\\/") else pat.lstrip("/")
    if not body:
        raise IgnoreParseError("empty pattern")
    regex = _translate_glob(body)
    # A match on a component also covers everything below it. Anchored patterns are evaluated at every component
    # boundary because callers also pass absolute tool paths; over-matching only ever tightens.
    tail = "/.*" if dir_only else "(?:/.*)?"
    try:
        return re.compile(f"(?:^|.*/){regex}{tail}", re.IGNORECASE | re.DOTALL)
    except re.error as exc:
        raise IgnoreParseError("invalid pattern") from exc


def validate_ignore_pattern(line: str) -> str:
    """Validate one tighten-only ignore pattern and return it stripped."""
    pat = line.strip()
    if pat.startswith("!"):
        raise IgnoreParseError("negation is not allowed: .teamshareignore can only tighten")
    if any(unicodedata.category(c) == "Cc" for c in pat):
        raise IgnoreParseError("control character in pattern")
    if _DRIVE_RE.match(pat) or pat.startswith("\\\\") or pat.startswith("~"):
        raise IgnoreParseError("patterns must be project-relative")
    if any(seg == ".." for seg in pat.split("/")):
        raise IgnoreParseError("parent traversal in pattern")
    _compile_ignore(pat)
    return pat


def load_teamshareignore(project_root: Path) -> list[str]:
    """Read ``<project_root>/.teamshareignore``; missing file -> ``[]``, anything malformed raises."""
    path = Path(project_root) / TEAMSHAREIGNORE_FILENAME
    try:
        before = os.lstat(path)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise IgnoreParseError(f"cannot read {TEAMSHAREIGNORE_FILENAME}: {type(exc).__name__}") from exc
    if not stat.S_ISREG(before.st_mode) or _is_reparse(before):
        raise IgnoreParseError(f"{TEAMSHAREIGNORE_FILENAME} must be a regular file")
    # Judge and read through one descriptor: the checks below hold for exactly the bytes that get parsed.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise IgnoreParseError(f"cannot read {TEAMSHAREIGNORE_FILENAME}: {type(exc).__name__}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise IgnoreParseError(f"{TEAMSHAREIGNORE_FILENAME} must be a regular file")
        data = b""
        while len(data) <= MAX_IGNORE_BYTES:
            chunk = os.read(fd, MAX_IGNORE_BYTES + 1 - len(data))
            if not chunk:
                break
            data += chunk
    except OSError as exc:
        raise IgnoreParseError(f"cannot read {TEAMSHAREIGNORE_FILENAME}: {type(exc).__name__}") from exc
    finally:
        os.close(fd)
    if len(data) > MAX_IGNORE_BYTES:
        raise IgnoreParseError(f"{TEAMSHAREIGNORE_FILENAME} is too large")
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise IgnoreParseError(f"cannot decode {TEAMSHAREIGNORE_FILENAME} as UTF-8") from exc
    patterns: list[str] = []
    for no, raw in enumerate(text.split("\n"), 1):
        line = raw.rstrip("\r")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            patterns.append(validate_ignore_pattern(line))
        except IgnoreParseError as exc:
            raise IgnoreParseError(f"{TEAMSHAREIGNORE_FILENAME}:{no}: {exc}") from exc
    return patterns


def _components(path: str) -> list[str]:
    """Split loosely (absolute/native paths included) applying Windows name-equivalence rules."""
    p = unicodedata.normalize("NFC", path).replace("\\", "/")
    if p.lower().startswith("file://"):
        p = p[7:]
    p = _DRIVE_RE.sub("", p)
    out = []
    for seg in p.split("/"):
        seg = seg.split(":", 1)[0]  # NTFS alternate data streams: ".env::$DATA" opens ".env"
        seg = seg.rstrip(". ") if seg.strip(". ") else seg  # Windows strips trailing dots/spaces
        if seg and seg != ".":
            out.append(seg)
    return out


def is_blacklisted_path(path: str, extra_ignore_patterns: list[str] | None = None) -> tuple[bool, str]:
    """Return ``(blocked, rule)``. Accepts logical or absolute paths; unreadable input counts as blocked."""
    if not isinstance(path, str) or not path.strip():
        return True, "invalid-path"
    comps = _components(path)
    if not comps:
        return True, "invalid-path"
    for comp in comps:
        if comp.casefold() in BLACKLIST_DIRS:
            return True, f"blacklist:{comp.casefold()}/"
        for glob, rx in _COMPONENT_RES:
            if rx.fullmatch(comp):
                return True, f"blacklist:{glob}"
    joined = "/".join(comps)
    for pat in extra_ignore_patterns or []:
        try:
            if _compile_ignore(validate_ignore_pattern(pat)).fullmatch(joined):
                return True, "teamshareignore"
        except IgnoreParseError:
            return True, "teamshareignore-invalid"
    return False, ""


# ---------------------------------------------------------------------------
# Local filesystem safety
# ---------------------------------------------------------------------------


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_POINT)


def _is_link(st: os.stat_result) -> bool:
    return stat.S_ISLNK(st.st_mode) or _is_reparse(st)


def _is_system_alias(component: Path, st: os.stat_result) -> bool:
    """macOS ships root-owned top-level links (/tmp, /var, /etc -> /private/...); users cannot plant these."""
    return sys.platform == "darwin" and component.parent == Path("/") and st.st_uid == 0


def _component_key(part: str) -> str:
    if sys.platform in ("darwin", "win32"):
        return unicodedata.normalize("NFC", unicodedata.normalize("NFC", part).casefold())
    return part


def _parts_below(target: Path, root: Path) -> tuple[str, ...] | None:
    """Components of ``target`` below ``root`` (compared the way the platform's filesystem does), or ``None``."""
    t, r = target.parts, root.parts
    if len(t) <= len(r) or any(_component_key(a) != _component_key(b) for a, b in zip(t, r, strict=False)):
        return None
    return t[len(r) :]


def _same_directory(a: Path, b: Path) -> bool:
    """Folded names can still be distinct directories on a case-sensitive volume, so ask the filesystem."""
    if a == b:
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def validate_local_file_safe(path: Path, allowed_roots: list[Path] | None = None) -> tuple[bool, str]:
    """Check that ``path`` is a plain file reached without links and contained in ``allowed_roots``.

    Returns ``(True, "")`` or ``(False, reason)``. The registered root itself may be reached through a link
    (the user chose it); every component below it must be a real directory.
    """
    raw = Path(path)
    if ".." in raw.parts:
        return False, "path_traversal"
    if "\x00" in str(raw):
        return False, "invalid_path"
    target = Path(os.path.abspath(raw))

    base: Path | None = None
    below: tuple[str, ...] = target.parts[1:]
    if allowed_roots is not None:
        for root in allowed_roots:
            expanded = Path(root).expanduser()
            for cand in (Path(os.path.abspath(expanded)), Path(os.path.realpath(expanded))):
                rest = _parts_below(target, cand)
                if rest is None or (base is not None and len(cand.parts) <= len(base.parts)):
                    continue
                if _same_directory(Path(*target.parts[: len(cand.parts)]), cand):
                    base, below = cand, rest
        if base is None:
            return False, "outside_allowed_roots"

    start = base if base is not None else Path(target.anchor)
    current = start
    try:
        for part in below:
            current = current / part
            st = os.lstat(current)
            if _is_link(st) and not (base is None and _is_system_alias(current, st)):
                return False, "reparse_point" if _is_reparse(st) else "symlink"
        st = os.lstat(target)
    except FileNotFoundError:
        return False, "missing"
    except (OSError, ValueError):
        return False, "unreadable"
    if not stat.S_ISREG(st.st_mode):
        return False, "not_regular_file"
    if base is not None:
        real = Path(os.path.realpath(target))
        if _parts_below(real, Path(os.path.realpath(base))) is None:
            return False, "outside_allowed_roots"
    return True, ""


__all__ = [
    "BLACKLIST_COMPONENT_GLOBS",
    "BLACKLIST_DIRS",
    "IgnoreParseError",
    "PathPolicyError",
    "TEAMSHAREIGNORE_FILENAME",
    "case_key",
    "check_case_collisions",
    "is_blacklisted_path",
    "load_teamshareignore",
    "normalize_logical_path",
    "object_path_for",
    "validate_ignore_pattern",
    "validate_local_file_safe",
]
