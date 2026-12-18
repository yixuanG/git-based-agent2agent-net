"""Local configuration, TEAM.toml registry I/O and project registration (macOS + Windows).

- ``~/.team-git/config.toml`` (override root with ``TEAM_GIT_HOME``) is read with ``tomllib`` and written
  atomically with ``tomli_w`` (temp file + ``os.replace``).
- Source roots honour ``T3_DATA_DIR`` / ``CLAUDE_CONFIG_DIR`` / ``CODEX_HOME`` / ``ANTIGRAVITY_ROOTS`` (never
  hard-code a single ``~/.claude`` / ``~/.codex`` / ``~/.gemini``). ``ANTIGRAVITY_ROOTS`` is an in-memory override of
  the current process: saving the configuration writes back the value ``config.toml`` had, never the override.
- ``register_project`` hard-refuses forbidden roots (``~``, ``Downloads``, ``Desktop``, ``Documents``,
  ``Documents/Codex/<date>``, temp dirs, filesystem / drive roots, system roots) as ``allowed_roots``.
"""

from __future__ import annotations

import os
import re
import secrets
import sys
import tempfile
import tomllib
import unicodedata
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import tomli_w

from team_git.models import (
    DEFAULT_COOLDOWN_SECONDS,
    DEFAULT_MAX_BUNDLE_BYTES,
    DEFAULT_MAX_FILE_BYTES,
    KNOWN_SOURCES,
    LocalConfig,
    ProjectBinding,
    TeamMemberDevice,
    TeamRegistry,
)

CONFIG_FILENAME = "config.toml"
TEAM_TOML_FILENAME = "TEAM.toml"
KNOWN_ROLES = ("member", "admin")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CODEX_DATE_DIR_RE = re.compile(r"^\d{4}-?\d{2}-?\d{2}")
_DRIVE_ROOT_RE = re.compile(r"^[a-z]:/?$")


class ConfigError(ValueError):
    """Raised on invalid configuration, registry content or a refused project registration."""


# ---------------------------------------------------------------------------
# Time helpers
# ---------------------------------------------------------------------------


class AlreadyInitializedError(ConfigError):
    """``init`` was repeated with an identity or repository that differs from the existing configuration."""

    def __init__(self, fields: list[str]) -> None:
        super().__init__("already initialized with a different " + ", ".join(fields))
        self.fields = fields


def utc_now_iso() -> str:
    """UTC RFC 3339 timestamp with second precision and ``Z`` suffix."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(ts: str | None) -> datetime | None:
    """Parse an RFC 3339 / ISO-8601 timestamp into an aware UTC datetime (``None`` on failure)."""
    if not ts:
        return None
    s = str(ts).strip()
    if s.endswith(("Z", "z")):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


# ---------------------------------------------------------------------------
# Default path resolution (macOS + Windows)
# ---------------------------------------------------------------------------


def _env_path(name: str, environ: dict[str, str] | None = None, *, home: Path | None = None) -> Path | None:
    env = os.environ if environ is None else environ
    raw = (env.get(name) or "").strip()
    return Path(expand_home(raw, home=home)) if raw else None


def home_dir() -> Path:
    """User home (``~`` / ``%USERPROFILE%``)."""
    return Path.home()


def default_team_git_home(environ: dict[str, str] | None = None, *, home: Path | None = None) -> Path:
    return _env_path("TEAM_GIT_HOME", environ, home=home) or (home or home_dir()) / ".team-git"


def default_t3_data_dir(environ: dict[str, str] | None = None) -> Path:
    return _env_path("T3_DATA_DIR", environ) or home_dir() / ".t3" / "userdata"


def default_claude_config_dir(environ: dict[str, str] | None = None) -> Path:
    return _env_path("CLAUDE_CONFIG_DIR", environ) or home_dir() / ".claude"


def default_codex_home(environ: dict[str, str] | None = None) -> Path:
    return _env_path("CODEX_HOME", environ) or home_dir() / ".codex"


ANTIGRAVITY_ROOTS_ENV = "ANTIGRAVITY_ROOTS"
# Native Antigravity stores (App, CLI, IDE). A missing directory is not an error: it is simply not installed.
ANTIGRAVITY_NATIVE_DIRNAMES = ("antigravity", "antigravity-cli", "antigravity-ide")


def default_antigravity_roots(*, home: Path | None = None) -> list[str]:
    """Native Antigravity roots under ``~/.gemini`` (never the T3 ACP store, which needs an explicit opt-in)."""
    base = (home or home_dir()) / ".gemini"
    return [str(base / name) for name in ANTIGRAVITY_NATIVE_DIRNAMES]


def parse_antigravity_roots_env(environ: dict[str, str] | None = None, *, home: Path | None = None) -> list[str] | None:
    """``ANTIGRAVITY_ROOTS`` (``os.pathsep``-separated) or ``None`` when unset / blank. ``~`` expands to ``home``."""
    env = os.environ if environ is None else environ
    raw = env.get(ANTIGRAVITY_ROOTS_ENV)
    if raw is None or not raw.strip():
        return None
    return list(dict.fromkeys(expand_home(x.strip(), home=home) for x in raw.split(os.pathsep) if x.strip()))


def effective_antigravity_roots(cfg: LocalConfig, *, home: Path | None = None) -> list[str]:
    """Roots to scan: the configured list (already overridden by ``ANTIGRAVITY_ROOTS`` on load) or the defaults.

    An explicitly empty list disables the native roots. The T3 ACP store is never part of this list.
    """
    if cfg.antigravity_roots is not None:
        return [expand_home(r, home=home) for r in cfg.antigravity_roots]
    return default_antigravity_roots(home=home)


def default_forks_root() -> Path:
    return home_dir() / "TeamShare" / "forks"


def default_config_path(environ: dict[str, str] | None = None) -> Path:
    return default_team_git_home(environ) / CONFIG_FILENAME


def apply_defaults(cfg: LocalConfig, environ: dict[str, str] | None = None) -> LocalConfig:
    """Fill every unset path on ``cfg`` with the platform default (in place; returns ``cfg``)."""
    data_dir = Path(cfg.data_dir) if cfg.data_dir else default_team_git_home(environ)
    cfg.data_dir = data_dir
    cfg.bare_repo_path = cfg.bare_repo_path or data_dir / "repo.git"
    cfg.state_db_path = cfg.state_db_path or data_dir / "state.sqlite"
    cfg.index_db_path = cfg.index_db_path or data_dir / "index.sqlite"
    cfg.forks_root = cfg.forks_root or default_forks_root()
    cfg.signing_key_path = cfg.signing_key_path or data_dir / "keys" / "device_ed25519"
    cfg.t3_data_dir = cfg.t3_data_dir or default_t3_data_dir(environ)
    cfg.claude_config_dir = cfg.claude_config_dir or default_claude_config_dir(environ)
    cfg.codex_home = cfg.codex_home or default_codex_home(environ)
    return cfg


# ---------------------------------------------------------------------------
# Cross-OS path keys & forbidden roots
# ---------------------------------------------------------------------------


def _case_insensitive_fs() -> bool:
    return sys.platform in ("darwin", "win32")


def path_key(path: str | os.PathLike[str], *, home: Path | None = None) -> str:
    """Comparable key: ``~`` expanded, ``\\`` -> ``/``, ``.``/``..`` collapsed lexically, no trailing ``/``.

    Case-folded on macOS / Windows and for any drive-letter path. Symlinks are NOT resolved here
    (see :func:`path_keys` for the realpath variant).
    """
    raw = unicodedata.normalize("NFC", os.fspath(path).strip())
    if raw == "~" or raw.startswith(("~/", "~\\")):
        base = unicodedata.normalize("NFC", (home or home_dir()).as_posix())
        raw = base + raw[1:]
    s = raw.replace("\\", "/")
    unc = s.startswith("//")
    drive = ""
    m = re.match(r"^([A-Za-z]):(.*)$", s)
    if m:
        drive, s = m.group(1).lower() + ":", m.group(2)
    parts: list[str] = []
    for part in s.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        parts.append(part)
    if drive:
        key = drive + "/" + "/".join(parts)
    elif unc:
        key = "//" + "/".join(parts)
    else:
        key = "/" + "/".join(parts)
    if len(key) > 1 and key.endswith("/") and not _DRIVE_ROOT_RE.match(key):
        key = key.rstrip("/")
    if drive or _case_insensitive_fs():
        key = key.casefold()
    return key


def expand_home(path: str | os.PathLike[str], *, home: Path | None = None) -> str:
    """Expand a leading ``~`` using ``home`` or :func:`home_dir` (honours ``Path.home`` overrides; no ``$HOME`` read)."""
    raw = os.fspath(path).strip()
    if raw == "~" or raw.startswith(("~/", "~\\")):
        return str(home or home_dir()) + raw[1:]
    return raw


def path_keys(path: str | os.PathLike[str], *, home: Path | None = None) -> list[str]:
    """Lexical key plus realpath key (when resolvable and different) — e.g. ``/tmp`` vs ``/private/tmp``."""
    keys = [path_key(path, home=home)]
    try:
        expanded = expand_home(path, home=home)
        if os.path.isabs(expanded):
            real = path_key(os.path.realpath(expanded), home=home)
            if real not in keys:
                keys.append(real)
    except (OSError, ValueError):
        pass
    return keys


def is_under(child_key: str, root_key: str) -> bool:
    """``child_key`` equals or lies inside ``root_key`` (both from :func:`path_key`)."""
    if child_key == root_key:
        return True
    root = root_key if root_key.endswith("/") else root_key + "/"
    return child_key.startswith(root)


def _temp_roots() -> list[str]:
    roots = ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders", "/private/var/folders"]
    for env in ("TMPDIR", "TEMP", "TMP"):
        v = os.environ.get(env)
        if v:
            roots.append(v)
    try:
        roots.append(tempfile.gettempdir())
    except Exception:  # pragma: no cover - extremely defensive
        pass
    return roots


_SYSTEM_ROOTS = (
    "/",
    "/users",
    "/home",
    "/root",
    "/system",
    "/library",
    "/applications",
    "/volumes",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/opt",
    "/private",
    "/private/etc",
    "/private/var",
    "/dev",
    "/proc",
    "/mnt",
    "/media",
    "/srv",
    "/boot",
    "/lib",
)
_WINDOWS_SYSTEM_SUFFIXES = ("windows", "program files", "program files (x86)", "programdata", "users")
# Credential / agent-state directories: never a project root, nothing inside them either.
SENSITIVE_DIR_NAMES = frozenset(
    {".ssh", ".aws", ".gnupg", ".team-git", ".claude", ".codex", ".gemini", ".kube", ".docker", "secrets"}
)


def forbidden_root_reason(path: str | os.PathLike[str], *, home: Path | None = None) -> str | None:
    """Return a reason code if ``path`` is a hard-forbidden project root / session cwd, else ``None``.

    Forbidden (never a project root, never auto-published, never batch-published):
      - the home directory itself, or any ancestor of it (``/Users``, ``C:/Users``, ``/``)
      - ``~/Downloads`` (and anything inside), ``~/Desktop``, ``~/Documents`` (the folders themselves)
      - ``~/Documents/Codex`` and ``~/Documents/Codex/<date>/...`` (Codex Desktop auto dirs)
      - temp dirs (``/tmp``, ``/var/tmp``, ``$TMPDIR``, ``%TEMP%``) and anything inside
      - filesystem roots, drive roots (``C:/``), UNC roots and well-known system roots
      - credential / agent-state dirs (``.ssh``, ``.aws``, ``.gnupg``, ``.team-git``, ``.claude``, ``.codex``,
        ``.gemini``, ``.kube``, ``.docker``, ``secrets``) and anything inside them
    """
    h = home or home_dir()
    home_ks = path_keys(h, home=h)
    for key in path_keys(path, home=h):
        if key in ("", "/") or _DRIVE_ROOT_RE.match(key):
            return "filesystem_root"
        if key.startswith("//") and key.count("/") <= 3:
            return "unc_root"
        if key in home_ks:
            return "home_dir"
        for seg in key.split("/"):
            if seg.casefold() in SENSITIVE_DIR_NAMES:
                return "sensitive_dir"
        if any(is_under(hk, key) for hk in home_ks):
            return "ancestor_of_home"
        sys_cmp = key.casefold()
        if sys_cmp in _SYSTEM_ROOTS:
            return "system_root"
        m = re.match(r"^[a-z]:/(.*)$", sys_cmp)
        if m and m.group(1) in _WINDOWS_SYSTEM_SUFFIXES:
            return "system_root"
        for name in ("Downloads",):
            if is_under(key, path_key(h / name, home=h)):
                return "downloads_dir"
        for name in ("Desktop", "Documents"):
            if key == path_key(h / name, home=h):
                return f"{name.lower()}_dir"
        codex_k = path_key(h / "Documents" / "Codex", home=h)
        if key == codex_k:
            return "codex_documents_dir"
        if is_under(key, codex_k):
            first = key[len(codex_k) + 1 :].split("/", 1)[0]
            if _CODEX_DATE_DIR_RE.match(first):
                return "codex_date_dir"
        for t in _temp_roots():
            for tk in path_keys(t, home=h):
                if tk in ("", "/") or not is_under(key, tk):
                    continue
                # Sandboxes / CI may place HOME inside a temp dir: the temp root itself and anything outside
                # HOME stay forbidden, but legitimate project dirs inside HOME (``~/projects/x``) are not temp.
                if any(is_under(hk, tk) for hk in home_ks) and key != tk and any(is_under(key, hk) for hk in home_ks):
                    continue
                return "temp_dir"
    return None


def is_forbidden_root(path: str | os.PathLike[str], *, home: Path | None = None) -> bool:
    return forbidden_root_reason(path, home=home) is not None


# ---------------------------------------------------------------------------
# config.toml (de)serialization
# ---------------------------------------------------------------------------

_PATH_FIELDS = (
    "data_dir",
    "bare_repo_path",
    "state_db_path",
    "index_db_path",
    "forks_root",
    "signing_key_path",
    "t3_data_dir",
    "claude_config_dir",
    "codex_home",
)


def _project_to_dict(p: ProjectBinding) -> dict[str, Any]:
    return {
        "slug": p.slug,
        "allowed_roots": list(p.allowed_roots),
        "trusted_repositories": dict(p.trusted_repositories),
        "t3_project_ids": list(p.t3_project_ids),
        "enabled_sources": list(p.enabled_sources),
        "enabled_at": p.enabled_at,
        "auto_publish": bool(p.auto_publish),
        "cooldown_seconds": int(p.cooldown_seconds),
        "binary_policy": p.binary_policy,
        "forbidden_terms": list(p.forbidden_terms),
        "tracked_files": list(p.tracked_files),
    }


def _project_from_dict(d: dict[str, Any], *, home: Path | None = None) -> ProjectBinding:
    slug = str(d.get("slug") or "")
    if not _SLUG_RE.match(slug):
        raise ConfigError(f"invalid project slug in config: {slug!r}")
    roots = [validate_allowed_root(str(r), home=home) for r in d.get("allowed_roots") or []]
    sources = d.get("enabled_sources")
    if sources is not None:
        unknown = [x for x in sources if str(x) not in KNOWN_SOURCES]
        if unknown:
            raise ConfigError(f"unknown enabled_sources for project {slug!r}: {unknown}")
    if d.get("enabled_at") and parse_iso(str(d["enabled_at"])) is None:
        raise ConfigError(f"enabled_at is not RFC 3339 for project {slug!r}")
    binary_policy = str(d.get("binary_policy") or "confirm")
    if binary_policy not in ("confirm", "auto"):
        raise ConfigError(f"invalid binary_policy for project {d.get('slug')!r}: {binary_policy!r}")
    return ProjectBinding(
        slug=slug,
        allowed_roots=roots,
        trusted_repositories={
            str(k): expand_home(str(v), home=home) for k, v in (d.get("trusted_repositories") or {}).items()
        },
        t3_project_ids=[str(x) for x in d.get("t3_project_ids") or []],
        enabled_sources=(["t3"] if d.get("enabled_sources") is None else [str(x) for x in d["enabled_sources"]]),
        enabled_at=str(d.get("enabled_at") or ""),
        auto_publish=bool(d.get("auto_publish", True)),
        cooldown_seconds=int(d.get("cooldown_seconds", DEFAULT_COOLDOWN_SECONDS)),
        binary_policy=binary_policy,  # type: ignore[arg-type]
        forbidden_terms=[str(x) for x in d.get("forbidden_terms") or []],
        tracked_files=[str(x) for x in d.get("tracked_files") or []],
    )


def _persisted_antigravity_roots(cfg: LocalConfig) -> list[str] | None:
    """The ``antigravity_roots`` to write: an unchanged ``ANTIGRAVITY_ROOTS`` override is never persisted."""
    shadow = cfg._antigravity_roots_env
    if shadow is not None:
        file_value, env_value = shadow
        if cfg.antigravity_roots == env_value:
            return None if file_value is None else list(file_value)
    return None if cfg.antigravity_roots is None else [str(r) for r in cfg.antigravity_roots]


def config_to_dict(cfg: LocalConfig) -> dict[str, Any]:
    out: dict[str, Any] = {
        "schema_version": 1,
        "author": cfg.author,
        "device_id": cfg.device_id,
        "team_repo_url": cfg.team_repo_url,
        "signer_key_id": cfg.signer_key_id,
        "gitleaks_bin": cfg.gitleaks_bin,
        "gitleaks_timeout_seconds": int(cfg.gitleaks_timeout_seconds),
    }
    roots = _persisted_antigravity_roots(cfg)
    if roots is not None:  # omitted = native defaults; an empty list is kept (explicitly no native roots)
        out["antigravity_roots"] = roots
    if cfg.antigravity_include_t3_acp:
        out["antigravity_include_t3_acp"] = True
    paths: dict[str, str] = {}
    for name in _PATH_FIELDS:
        val = getattr(cfg, name)
        if val is not None and str(val) != "":
            paths[name] = Path(val).as_posix() if os.name != "nt" else str(val)
    out["paths"] = paths
    out["projects"] = [_project_to_dict(p) for p in cfg.projects]
    return out


def config_from_dict(
    data: dict[str, Any], environ: dict[str, str] | None = None, *, home: Path | None = None
) -> LocalConfig:
    """Parse + validate (slugs, forbidden roots, sources) a config dict. Raises ``ConfigError``."""
    paths = data.get("paths") or {}

    def _p(name: str) -> Path | None:
        v = paths.get(name, data.get(name))
        return Path(expand_home(str(v), home=home)) if v else None

    raw_roots = data.get("antigravity_roots")
    if raw_roots is not None and (
        not isinstance(raw_roots, list) or not all(isinstance(r, str) and r.strip() for r in raw_roots)
    ):
        raise ConfigError("antigravity_roots must be a list of non-empty paths")
    include_acp = data.get("antigravity_include_t3_acp", False)
    if not isinstance(include_acp, bool):
        raise ConfigError("antigravity_include_t3_acp must be a boolean")

    cfg = LocalConfig(
        author=str(data.get("author") or ""),
        device_id=str(data.get("device_id") or ""),
        data_dir=_p("data_dir") or default_team_git_home(environ, home=home),
        team_repo_url=str(data.get("team_repo_url") or ""),
        bare_repo_path=_p("bare_repo_path"),
        state_db_path=_p("state_db_path"),
        index_db_path=_p("index_db_path"),
        forks_root=_p("forks_root"),
        signing_key_path=_p("signing_key_path"),
        signer_key_id=str(data.get("signer_key_id") or ""),
        gitleaks_bin=str(data.get("gitleaks_bin") or "gitleaks"),
        gitleaks_timeout_seconds=int(data.get("gitleaks_timeout_seconds") or 30),
        t3_data_dir=_p("t3_data_dir"),
        claude_config_dir=_p("claude_config_dir"),
        codex_home=_p("codex_home"),
        projects=[_project_from_dict(p, home=home) for p in data.get("projects") or []],
        antigravity_roots=None if raw_roots is None else [expand_home(r.strip(), home=home) for r in raw_roots],
        antigravity_include_t3_acp=include_acp,
    )
    # Environment overrides win over persisted source roots (CLAUDE_CONFIG_DIR / CODEX_HOME / T3_DATA_DIR).
    cfg.t3_data_dir = _env_path("T3_DATA_DIR", environ, home=home) or cfg.t3_data_dir
    cfg.claude_config_dir = _env_path("CLAUDE_CONFIG_DIR", environ, home=home) or cfg.claude_config_dir
    cfg.codex_home = _env_path("CODEX_HOME", environ, home=home) or cfg.codex_home
    env_roots = parse_antigravity_roots_env(environ, home=home)
    if env_roots is not None:
        # In-memory only: remember what the file said so that saving never persists the override.
        cfg._antigravity_roots_env = (cfg.antigravity_roots, list(env_roots))
        cfg.antigravity_roots = list(env_roots)
    seen: set[str] = set()
    for p in cfg.projects:
        if p.slug in seen:
            raise ConfigError(f"duplicate project slug in config: {p.slug!r}")
        seen.add(p.slug)
    return apply_defaults(cfg, environ)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int = 0o600) -> None:
    """Write ``data`` to ``path`` atomically (same-directory temp file, fsync, ``os.replace``)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def load_config(
    path: Path | None = None, environ: dict[str, str] | None = None, *, home: Path | None = None
) -> LocalConfig:
    """Load ``config.toml``; raises ``FileNotFoundError`` if absent and ``ConfigError`` if malformed."""
    p = Path(path) if path else default_config_path(environ)
    try:
        with p.open("rb") as fh:
            data = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"malformed config.toml at {p}: {exc}") from exc
    return config_from_dict(data, environ, home=home)


def save_config(cfg: LocalConfig, path: Path | None = None) -> Path:
    p = Path(path) if path else Path(cfg.data_dir) / CONFIG_FILENAME
    atomic_write_bytes(p, tomli_w.dumps(config_to_dict(cfg)).encode("utf-8"))
    return p


def new_device_id() -> str:
    return "d" + secrets.token_hex(6)


def init_config(
    author: str,
    *,
    device_id: str | None = None,
    team_repo_url: str = "",
    data_dir: Path | None = None,
    environ: dict[str, str] | None = None,
    overwrite: bool = False,
    config_path: Path | None = None,
) -> LocalConfig:
    """Create (or reuse) ``config.toml`` with platform defaults. Existing config is returned unless ``overwrite``.

    Reuse requires agreement: a different author, device id or repository raises ``AlreadyInitializedError`` instead of
    being ignored. Omitted values (and a repository added to a config that had none) are not a disagreement.

    ``config_path`` writes the configuration to exactly that file (its directory becomes the data dir).
    """
    if not _ID_RE.match(author or ""):
        raise ConfigError("author (uid) must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    if config_path is not None:
        cfg_path = Path(config_path)
        base = Path(data_dir) if data_dir else cfg_path.parent
    else:
        base = Path(data_dir) if data_dir else default_team_git_home(environ)
        cfg_path = base / CONFIG_FILENAME
    if cfg_path.exists() and not overwrite:
        existing = load_config(cfg_path, environ)
        wanted = {
            "author": (author, existing.author),
            "device_id": (device_id or existing.device_id, existing.device_id),
            "team_repo_url": (team_repo_url or existing.team_repo_url, existing.team_repo_url or team_repo_url),
        }
        conflicts = [name for name, (new, old) in wanted.items() if str(new) != str(old)]
        if conflicts:
            raise AlreadyInitializedError(conflicts)
        return existing
    did = device_id or new_device_id()
    if not _ID_RE.match(did):
        raise ConfigError("device_id must match [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    cfg = apply_defaults(LocalConfig(author=author, device_id=did, data_dir=base, team_repo_url=team_repo_url), environ)
    save_config(cfg, cfg_path)
    return cfg


# ---------------------------------------------------------------------------
# Project registration
# ---------------------------------------------------------------------------


def validate_allowed_root(root: str, *, home: Path | None = None) -> str:
    """Normalize a candidate ``allowed_roots`` entry or raise ``ConfigError`` if it is forbidden."""
    if not root or not str(root).strip():
        raise ConfigError("allowed_root must not be empty")
    expanded = expand_home(str(root).strip(), home=home)
    is_abs = os.path.isabs(expanded) or bool(re.match(r"^[A-Za-z]:[\\/]", expanded)) or expanded.startswith("\\\\")
    if not is_abs:
        raise ConfigError(f"allowed_root must be absolute: {root!r}")
    reason = forbidden_root_reason(expanded, home=home)
    if reason:
        raise ConfigError(f"refusing forbidden project root {root!r} ({reason})")
    return expanded


class _Unset:
    """Marks an argument that was not given, so an update can tell it from a deliberate value."""

    def __bool__(self) -> bool:
        return False

    def __repr__(self) -> str:
        return "UNSET"


UNSET: Any = _Unset()


def register_project(
    cfg: LocalConfig,
    slug: str,
    *,
    t3_project_ids: list[str] | None = UNSET,
    allowed_roots: list[str] | None = UNSET,
    trusted_repositories: dict[str, str] | None = UNSET,
    enabled_sources: list[str] | None = UNSET,
    enabled_at: str | None = UNSET,
    binary_policy: str | None = UNSET,
    auto_publish: bool | None = UNSET,
    cooldown_seconds: int | None = UNSET,
    forbidden_terms: list[str] | None = UNSET,
    tracked_files: list[str] | None = UNSET,
    replace: bool = False,
    home: Path | None = None,
    require_explicit_sources: bool = False,
) -> ProjectBinding:
    """Register (or with ``replace=True`` update) a project binding on ``cfg`` (caller persists via ``save_config``).

    - An omitted argument (``UNSET`` or ``None``) keeps the existing value when updating. The defaults below apply to new
      registrations only; pass an empty list to clear a list.
    - ``enabled_sources`` defaults to ``["t3"]`` for backward compatibility (other sources are off until explicitly
      enabled). With ``require_explicit_sources=True`` a NEW registration without ``enabled_sources`` is refused
      (``source_required``); an update keeps the existing sources either way.
    - ``enabled_at`` defaults to *now*: auto-publish only considers changes after registration.
    - ``binary_policy`` defaults to ``"confirm"`` (SEC-FILE-02: binaries are never shared without confirmation).
    - Forbidden roots are hard-refused; at least one of ``t3_project_ids`` / ``allowed_roots`` is required.
    """
    if not _SLUG_RE.match(slug or ""):
        raise ConfigError("project slug must match [a-z0-9][a-z0-9._-]{0,62}")
    existing = cfg.get_project(slug)
    if existing and not replace:
        raise ConfigError(f"project {slug!r} already registered (pass replace=True to update)")
    if require_explicit_sources and existing is None and (enabled_sources is None or enabled_sources is UNSET):
        raise ConfigError("source_required: a new project must name its enabled_sources explicitly")

    def pick(value: Any, name: str, default: Any) -> Any:
        if value is not None and value is not UNSET:
            return value
        return getattr(existing, name) if existing else default

    binary_policy = pick(binary_policy, "binary_policy", "confirm")
    auto_publish = pick(auto_publish, "auto_publish", True)
    cooldown_seconds = pick(cooldown_seconds, "cooldown_seconds", DEFAULT_COOLDOWN_SECONDS)
    forbidden_terms = pick(forbidden_terms, "forbidden_terms", [])
    tracked_files = pick(tracked_files, "tracked_files", [])
    if binary_policy not in ("confirm", "auto"):
        raise ConfigError(f"invalid binary_policy {binary_policy!r}")
    sources = list(dict.fromkeys(pick(enabled_sources, "enabled_sources", ["t3"])))
    unknown = [s for s in sources if s not in KNOWN_SOURCES]
    if unknown:
        raise ConfigError(f"unknown enabled_sources: {unknown}")
    if require_explicit_sources and not sources:
        raise ConfigError("source_required: enable at least one source")
    roots = [validate_allowed_root(r, home=home) for r in pick(allowed_roots, "allowed_roots", [])]
    roots = list(dict.fromkeys(roots))
    ids = [str(x).strip() for x in pick(t3_project_ids, "t3_project_ids", []) if str(x).strip()]
    if not roots and not ids:
        raise ConfigError("register_project requires at least one t3_project_id or allowed_root")
    if any(s != "t3" for s in sources) and not roots:
        raise ConfigError("non-T3 sources require at least one allowed_root for cwd attribution")
    repos: dict[str, str] = {}
    for alias, local in pick(trusted_repositories, "trusted_repositories", {}).items():
        if not _ID_RE.match(str(alias)):
            raise ConfigError(f"invalid repo alias {alias!r}")
        local_exp = expand_home(str(local), home=home)
        if forbidden_root_reason(local_exp, home=home):
            raise ConfigError(f"refusing trusted repository in forbidden root: {alias!r}")
        repos[str(alias)] = local_exp
    if enabled_at:
        if parse_iso(enabled_at) is None:
            raise ConfigError(f"enabled_at is not RFC 3339: {enabled_at!r}")
        at = enabled_at
    else:  # an update keeps the boundary: moving it would put running conversations "before" the registration
        at = existing.enabled_at if existing else utc_now_iso()
    # Reject an id/root already claimed by a different project (ambiguous attribution).
    for other in cfg.projects:
        if other.slug == slug:
            continue
        clash = set(other.t3_project_ids) & set(ids)
        if clash:
            raise ConfigError(f"t3_project_ids already bound to project {other.slug!r}")
        other_keys = {path_key(r, home=home) for r in other.allowed_roots}
        if any(path_key(r, home=home) in other_keys for r in roots):
            raise ConfigError(f"allowed_root already bound to project {other.slug!r}")
    binding = ProjectBinding(
        slug=slug,
        allowed_roots=roots,
        trusted_repositories=repos,
        t3_project_ids=ids,
        enabled_sources=sources,
        enabled_at=at,
        auto_publish=bool(auto_publish),
        cooldown_seconds=int(cooldown_seconds),
        binary_policy=binary_policy,  # type: ignore[arg-type]
        forbidden_terms=list(forbidden_terms or []),
        tracked_files=list(tracked_files or []),
    )
    if existing:
        cfg.projects = [binding if p.slug == slug else p for p in cfg.projects]
    else:
        cfg.projects.append(binding)
    return binding


def unregister_project(cfg: LocalConfig, slug: str) -> bool:
    before = len(cfg.projects)
    cfg.projects = [p for p in cfg.projects if p.slug != slug]
    return len(cfg.projects) != before


def suggest_project_slug(
    title: str | None = None,
    workspace_root: str | None = None,
    *,
    taken: set[str] | frozenset[str] = frozenset(),
    fallback: str = "project",
) -> str:
    """Derive a valid, collision-free project slug matching ``[a-z0-9][a-z0-9._-]{0,62}``."""

    def _clean(raw: str | None) -> str:
        s = unicodedata.normalize("NFKC", str(raw or "")).strip().lower()
        s = re.sub(r"[^a-z0-9._-]+", "-", s)
        s = s.strip("._-")
        if not s:
            return ""
        if not re.match(r"^[a-z0-9]", s):
            s = "p-" + s
        return s[:63].rstrip("._-")

    root_name = ""
    if workspace_root:
        cleaned_root = str(workspace_root).replace("\\", "/").rstrip("/")
        root_name = cleaned_root.rsplit("/", 1)[-1] if cleaned_root else ""
    base = _clean(title) or _clean(root_name) or _clean(fallback) or "project"
    if base not in taken and _SLUG_RE.match(base):
        return base
    for idx in range(2, 1000):
        suffix = f"-{idx}"
        cand = (base[: 63 - len(suffix)].rstrip("._-") or "project") + suffix
        if cand not in taken and _SLUG_RE.match(cand):
            return cand
    return f"proj-{secrets.token_hex(4)}"


# ---------------------------------------------------------------------------
# TEAM.toml
# ---------------------------------------------------------------------------


def team_registry_to_dict(reg: TeamRegistry) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "team": {"name": reg.team_name},
        "policy": {
            "max_file_bytes": int(reg.max_file_bytes),
            "max_bundle_bytes": int(reg.max_bundle_bytes),
            "forbidden_terms": list(reg.forbidden_terms),
        },
        "members": [
            {
                "uid": m.uid,
                "did": m.did,
                "key_id": m.key_id,
                "public_key": m.public_key,
                "role": m.role,
                "revoked": bool(m.revoked),
            }
            for m in sorted(reg.members, key=lambda x: (x.uid, x.did))
        ],
    }


def _refuse_case_collision(members: list[TeamMemberDevice], m: TeamMemberDevice) -> None:
    """Read side of ``upsert_member_device``: no two devices may differ only by letter case or Unicode form.

    ``members/<uid>/<did>`` are files on case-insensitive / normalizing filesystems, so such a pair would share one
    ref. Main-chain verification already refuses adding one; this keeps a registry read from anywhere fail-closed.
    """
    from team_git.security.paths import case_key

    for other in members:
        same_user = other.uid == m.uid
        if (not same_user and case_key(other.uid) == case_key(m.uid)) or (
            same_user and other.did != m.did and case_key(other.did) == case_key(m.did)
        ):
            raise ConfigError(
                f"device_case_collision: TEAM.toml device {m.uid}/{m.did} differs from {other.uid}/{other.did} "
                "only by letter case or Unicode form"
            )


def team_registry_from_dict(data: dict[str, Any]) -> TeamRegistry:
    team = data.get("team") or {}
    policy = data.get("policy") or {}
    members: list[TeamMemberDevice] = []
    seen: set[tuple[str, str]] = set()
    key_ids: set[str] = set()
    for raw in data.get("members") or []:
        if not isinstance(raw, dict):
            raise ConfigError("TEAM.toml members[] entries must be tables")
        try:
            m = TeamMemberDevice(
                uid=str(raw["uid"]),
                did=str(raw["did"]),
                key_id=str(raw["key_id"]),
                public_key=str(raw["public_key"]),
                role=str(raw.get("role") or "member"),
                revoked=bool(raw.get("revoked", False)),
            )
        except KeyError as exc:
            raise ConfigError(f"TEAM.toml member missing field {exc}") from exc
        if not _ID_RE.match(m.uid) or not _ID_RE.match(m.did):
            raise ConfigError(f"TEAM.toml invalid uid/did: {m.uid!r}/{m.did!r}")
        if m.role not in KNOWN_ROLES:
            raise ConfigError(f"TEAM.toml invalid role {m.role!r} for {m.uid}/{m.did}")
        if (m.uid, m.did) in seen:
            raise ConfigError(f"TEAM.toml duplicate device {m.uid}/{m.did}")
        if m.key_id in key_ids:
            raise ConfigError(f"TEAM.toml duplicate key_id {m.key_id!r}")
        _refuse_case_collision(members, m)
        seen.add((m.uid, m.did))
        key_ids.add(m.key_id)
        members.append(m)
    return TeamRegistry(
        team_name=str(team.get("name") or data.get("team_name") or "team"),
        max_file_bytes=int(policy.get("max_file_bytes", DEFAULT_MAX_FILE_BYTES)),
        max_bundle_bytes=int(policy.get("max_bundle_bytes", DEFAULT_MAX_BUNDLE_BYTES)),
        forbidden_terms=[str(x) for x in policy.get("forbidden_terms") or []],
        members=members,
    )


def dump_team_toml(reg: TeamRegistry) -> str:
    return tomli_w.dumps(team_registry_to_dict(reg))


def parse_team_toml(text: str | bytes) -> TeamRegistry:
    raw = text.decode("utf-8") if isinstance(text, bytes) else text
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"malformed TEAM.toml: {exc}") from exc
    return team_registry_from_dict(data)


def load_team_toml(path: Path) -> TeamRegistry:
    return parse_team_toml(Path(path).read_bytes())


def save_team_toml(path: Path, reg: TeamRegistry) -> Path:
    atomic_write_bytes(Path(path), dump_team_toml(reg).encode("utf-8"), mode=0o644)
    return Path(path)


def _same_public_key(a: str, b: str) -> bool:
    """Compare two public keys by key material (``ssh-ed25519 <base64>``), ignoring an OpenSSH comment."""

    def material(k: str) -> str:
        parts = str(k or "").split()
        if len(parts) >= 2 and parts[0].startswith("ssh-"):
            return parts[0] + " " + parts[1]
        return parts[0] if parts else ""

    return bool(material(a)) and material(a) == material(b)


def upsert_member_device(reg: TeamRegistry, device: TeamMemberDevice) -> TeamRegistry:
    """Add ``(uid, did)`` to the registry, or update its role / key_id (in place; returns ``reg``).

    SEC-JOIN-01: a device key is never rotated in place. Every commit on ``members/<uid>/<did>`` is verified against
    the key registered for that device, so replacing it would orphan (or retroactively re-attribute) its history.
    A different key for an existing ``(uid, did)`` raises ``device_key_conflict``; a revoked ``(uid, did)`` can never
    be re-enabled (``device_revoked``; replaying the revocation itself stays idempotent). Rotating a key means revoking
    the old device and joining with a new ``device_id``.
    """
    if device.role not in KNOWN_ROLES:
        raise ConfigError(f"invalid member role {device.role!r}; expected one of {KNOWN_ROLES}")
    from team_git.security.paths import case_key

    for m in reg.members:
        # ``members/<uid>/<did>`` are files on case-insensitive filesystems too: ``Alice`` would overwrite ``alice``
        # (and could revive a revoked device under another spelling).
        if (m.uid != device.uid and case_key(m.uid) == case_key(device.uid)) or (
            m.uid == device.uid and m.did != device.did and case_key(m.did) == case_key(device.did)
        ):
            raise ConfigError(
                f"device_case_collision: {device.uid}/{device.did} differs from {m.uid}/{m.did} only by letter case"
            )
    current = reg.find_device(device.uid, device.did)
    if current is not None:
        if current.revoked and not device.revoked:
            raise ConfigError("device_revoked: revoked device cannot be re-enabled; use a new device_id")
        if not _same_public_key(current.public_key, device.public_key):
            raise ConfigError("device_key_conflict: rotating a device key requires a new device_id")
    reg.members = [m for m in reg.members if not (m.uid == device.uid and m.did == device.did)]
    if any(m.key_id == device.key_id for m in reg.members):
        raise ConfigError(f"key_id {device.key_id!r} already used by another device")
    reg.members.append(device)
    return reg


def revoke_member_device(reg: TeamRegistry, uid: str, did: str) -> bool:
    dev = reg.find_device(uid, did)
    if dev is None:
        return False
    dev.revoked = True
    return True


__all__ = [
    "ANTIGRAVITY_NATIVE_DIRNAMES",
    "ANTIGRAVITY_ROOTS_ENV",
    "CONFIG_FILENAME",
    "AlreadyInitializedError",
    "ConfigError",
    "KNOWN_SOURCES",
    "SENSITIVE_DIR_NAMES",
    "TEAM_TOML_FILENAME",
    "UNSET",
    "apply_defaults",
    "atomic_write_bytes",
    "config_from_dict",
    "config_to_dict",
    "default_antigravity_roots",
    "default_claude_config_dir",
    "default_codex_home",
    "default_config_path",
    "default_forks_root",
    "default_t3_data_dir",
    "default_team_git_home",
    "dump_team_toml",
    "effective_antigravity_roots",
    "expand_home",
    "forbidden_root_reason",
    "home_dir",
    "init_config",
    "is_forbidden_root",
    "is_under",
    "load_config",
    "load_team_toml",
    "parse_antigravity_roots_env",
    "parse_iso",
    "parse_team_toml",
    "path_key",
    "path_keys",
    "register_project",
    "revoke_member_device",
    "save_config",
    "save_team_toml",
    "suggest_project_slug",
    "team_registry_from_dict",
    "team_registry_to_dict",
    "unregister_project",
    "upsert_member_device",
    "utc_now_iso",
    "validate_allowed_root",
]
