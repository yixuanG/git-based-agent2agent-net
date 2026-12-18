"""Text normalization, CJK-bigram segmentation, and harness wrapper stripping (frozen from self-os)."""

from __future__ import annotations

from team_git.text.t3strip import is_agent_authored, strip_wrappers
from team_git.text.textnorm import TEXTNORM_VERSION, normalize, segment

__all__ = [
    "TEXTNORM_VERSION",
    "is_agent_authored",
    "normalize",
    "segment",
    "strip_wrappers",
]
