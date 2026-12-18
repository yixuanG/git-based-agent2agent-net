"""Read-only source adapters (Claude Code, Codex, Antigravity and the optional T3 projection).

Exports are resolved lazily via ``__getattr__`` so that ``import team_git.adapters.t3`` never depends on the
other adapter modules being present or importable.
"""

from __future__ import annotations

import importlib
from typing import Any

_LAZY: dict[str, tuple[str, str]] = {
    "T3ProjectionAdapter": ("team_git.adapters.t3", "T3ProjectionAdapter"),
    "ClaudeCodeAdapter": ("team_git.adapters.claude_code", "ClaudeCodeAdapter"),
    "CodexAdapter": ("team_git.adapters.codex", "CodexAdapter"),
    "AntigravityAdapter": ("team_git.adapters.antigravity", "AntigravityAdapter"),
}

__all__ = sorted(_LAZY)


def __getattr__(name: str) -> Any:
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module 'team_git.adapters' has no attribute {name!r}")
    module = importlib.import_module(target[0])
    value = getattr(module, target[1])
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY))
