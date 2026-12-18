"""Attachment text extraction and provenance-restricted file tracking."""

from __future__ import annotations

from team_git.files.extract import ExtractResult, ExtractStatus, extract_bytes, extract_file
from team_git.files.tracker import AttachmentTracker, TrackedFile, TrackerError, sha256_file

__all__ = [
    "AttachmentTracker",
    "ExtractResult",
    "ExtractStatus",
    "TrackedFile",
    "TrackerError",
    "extract_bytes",
    "extract_file",
    "sha256_file",
]
