"""Unified source-adapter registry: one lazy factory for every source kind and a stat-only install probe.

- ``NATIVE_SOURCES`` are first-class and need no T3 installation; ``t3`` is the optional, experimental projection.
- :func:`build_adapter` imports an adapter module only when that kind is actually built, so a missing or broken
  optional adapter never affects the others.
- :func:`probe_installed_sources` answers "which clients look installed here?" with ``os.path.isdir`` /
  ``os.path.isfile`` checks only: it never opens, reads, lists or globs anything. ``~/.t3`` (the T3 data dir) is not
  even stat-ed unless ``include_t3=True``; the Antigravity ACP store under ``~/.t3`` is never probed here.
"""

from __future__ import annotations

import importlib
import inspect
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from team_git.config import effective_antigravity_roots
from team_git.models import LocalConfig

NATIVE_SOURCES: tuple[str, ...] = ("claude_code", "codex", "antigravity")
ALL_SOURCES: tuple[str, ...] = ("claude_code", "codex", "antigravity", "t3")

_ADAPTER_CLASSES: dict[str, tuple[str, str]] = {
    "claude_code": ("team_git.adapters.claude_code", "ClaudeCodeAdapter"),
    "codex": ("team_git.adapters.codex", "CodexAdapter"),
    "antigravity": ("team_git.adapters.antigravity", "AntigravityAdapter"),
    "t3": ("team_git.adapters.t3", "T3ProjectionAdapter"),
}


class UnknownSourceError(ValueError):
    """``kind`` is not a source this version knows."""

    def __init__(self, kind: str) -> None:
        super().__init__(f"unknown_source: {kind!r}")
        self.code = "unknown_source"
        self.kind = kind


def adapter_class(kind: str) -> type:
    """Import and return the adapter class for ``kind`` (lazily)."""
    target = _ADAPTER_CLASSES.get(kind)
    if target is None:
        raise UnknownSourceError(kind)
    return getattr(importlib.import_module(target[0]), target[1])


def t3_enabled(config: LocalConfig) -> bool:
    """True when at least one registered project enables the optional T3 source."""
    return any("t3" in p.enabled_sources for p in config.projects)


def antigravity_acp_enabled(config: LocalConfig) -> bool:
    """The ACP store under ``~/.t3`` is used only when T3 is enabled AND the user opted in."""
    return bool(config.antigravity_include_t3_acp) and t3_enabled(config)


def _accepted(cls: type, candidates: dict[str, Any]) -> dict[str, Any]:
    """The subset of ``candidates`` the constructor of ``cls`` accepts (all of them if it takes ``**kwargs``)."""
    try:
        params = inspect.signature(cls).parameters
    except (TypeError, ValueError):  # pragma: no cover - builtins / C extensions
        return {}
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return dict(candidates)
    return {k: v for k, v in candidates.items() if k in params}


def build_adapter(
    kind: str,
    config: LocalConfig,
    *,
    is_thread_private: Callable[[str], bool] | None = None,
    home: Path | None = None,
    environment: str = "local",
    is_source_private: Callable[[str], bool] | None = None,
) -> Any:
    """Build the adapter for ``kind`` from ``config`` (lazy import; nothing is read until the adapter is used).

    Callers decide whether ``kind`` is enabled; this factory only maps configuration to constructor arguments.
    For ``antigravity`` the T3 ACP store is passed only when :func:`antigravity_acp_enabled` holds; the adapter also
    learns the roots of every project that enables it (to keep sub-agents of a nested project apart) and
    ``is_source_private(source_key)``, which withholds private sub-agent conversations.
    """
    cls = adapter_class(kind)
    if kind == "claude_code":
        return cls(config.claude_config_dir, environment=environment)
    if kind == "codex":
        return cls(config.codex_home, environment=environment)
    if kind == "t3":
        return cls(
            config.t3_data_dir,
            projects=config.projects,
            is_thread_private=is_thread_private,
            native_roots={"claude_code": config.claude_config_dir, "codex": config.codex_home},
        )
    # antigravity
    include_acp = antigravity_acp_enabled(config)
    factory = getattr(cls, "from_config", None)
    if callable(factory):
        return factory(config, include_t3_acp=include_acp, home=home)
    candidates: dict[str, Any] = {
        # ``None`` lets the adapter apply its native defaults; a list (possibly empty) is used as given.
        "roots": None if config.antigravity_roots is None else effective_antigravity_roots(config, home=home),
        "include_t3_acp": include_acp,
        "environment": environment,
        "home": home,
        "project_roots": [r for p in config.projects if kind in p.enabled_sources for r in p.allowed_roots],
        "is_conversation_private": is_source_private,
    }
    if include_acp:
        candidates["t3_data_dir"] = config.t3_data_dir
    return cls(**_accepted(cls, candidates))


def _isdir(path: Path | str | None) -> bool:
    if not path:
        return False
    try:
        return os.path.isdir(path)
    except (OSError, ValueError):
        return False


def _isfile(path: Path | str | None) -> bool:
    if not path:
        return False
    try:
        return os.path.isfile(path)
    except (OSError, ValueError):
        return False


def probe_installed_sources(
    config: LocalConfig, *, include_t3: bool = False, home: Path | None = None
) -> dict[str, dict[str, Any]]:
    """Stat-only detection of locally installed clients (zero content reads, zero directory listings).

    Returns ``{kind: {"installed": bool | None, "checked": bool, "roots": [existing roots]}}`` for every kind in
    :data:`ALL_SOURCES`. ``t3`` is reported as ``{"installed": None, "checked": False}`` unless ``include_t3`` is set,
    in which case only the existence of the T3 data directory is checked.
    """
    out: dict[str, dict[str, Any]] = {}

    claude = Path(config.claude_config_dir) if config.claude_config_dir else None
    claude_hit = [str(claude)] if claude is not None and _isdir(claude / "projects") else []
    out["claude_code"] = {"installed": bool(claude_hit), "checked": True, "roots": claude_hit}

    codex = Path(config.codex_home) if config.codex_home else None
    codex_hit = (
        [str(codex)]
        if codex is not None and (_isdir(codex / "sessions") or _isdir(codex / "archived_sessions"))
        else []
    )
    out["codex"] = {"installed": bool(codex_hit), "checked": True, "roots": codex_hit}

    ag_hit = [
        root
        for root in effective_antigravity_roots(config, home=home)
        if _isdir(root) and (_isdir(Path(root) / "brain") or _isfile(Path(root) / "conversation_summaries.db"))
    ]
    out["antigravity"] = {"installed": bool(ag_hit), "checked": True, "roots": ag_hit}

    if include_t3:
        t3 = Path(config.t3_data_dir) if config.t3_data_dir else None
        t3_hit = [str(t3)] if t3 is not None and _isdir(t3) else []
        out["t3"] = {"installed": bool(t3_hit), "checked": True, "roots": t3_hit}
    else:
        out["t3"] = {"installed": None, "checked": False, "roots": []}
    return out


def installed_source_kinds(probe: dict[str, dict[str, Any]]) -> list[str]:
    """Kinds reported as installed by :func:`probe_installed_sources`, in :data:`ALL_SOURCES` order."""
    return [k for k in ALL_SOURCES if (probe.get(k) or {}).get("installed")]


__all__ = [
    "ALL_SOURCES",
    "NATIVE_SOURCES",
    "UnknownSourceError",
    "adapter_class",
    "antigravity_acp_enabled",
    "build_adapter",
    "installed_source_kinds",
    "probe_installed_sources",
    "t3_enabled",
]
