"""Delta engine: ``base revision -> target revision`` (PRD stream 2).

- First view (no base) -> ``first_view=True`` and everything counts as new.
- Turns diff on ``(stream_id, turn_id)``, counted separately for ``main / sidechat / subagent``; a late
  ``assistant_final`` arriving on an already-seen turn is a ``supplement`` (not a new turn).
- Files diff on ``logical_path -> (sha256, file_version, mode)``: ``added``, ``updated_version`` (v1 -> v2),
  ``availability_changed`` (e.g. ``reference -> original``), ``removed`` and ``concurrent_conflict`` (same or lower
  version number, different hash — e.g. two branches both producing ``v3``) with origin + hashes.
- Cross-author relay: when a forked Share has no base revision of its own, files are compared against the
  ``forked_from`` revision so version evolution is traced exactly across authors.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from typing import Any

from team_git.models import EventRecord, FileRecord, RevisionManifest, StreamRecord


@dataclass
class BundleView:
    """What the delta engine needs from one revision."""

    manifest: RevisionManifest
    events: list[EventRecord] = field(default_factory=list)

    @property
    def origin_label(self) -> str:
        m = self.manifest
        return f"{m.author}/{m.device_id}:{m.share_id}/{m.revision_id}"


def load_bundle_view(bundle_files: Mapping[str, bytes]) -> BundleView:
    """Parse ``manifest.json`` + every ``messages.jsonl`` listed by the manifest's streams."""
    manifest = RevisionManifest.from_dict(json.loads(bundle_files["manifest.json"].decode("utf-8")))
    events: list[EventRecord] = []
    paths = {s.messages_path or "messages.jsonl" for s in manifest.streams} or {"messages.jsonl"}
    for p in sorted(paths):
        data = bundle_files.get(p)
        if not data:
            continue
        for line in data.decode("utf-8").split("\n"):
            if line.strip():
                events.append(EventRecord.from_dict(json.loads(line)))
    return BundleView(manifest=manifest, events=events)


def _as_view(obj: Any) -> BundleView | None:
    if obj is None:
        return None
    if isinstance(obj, BundleView):
        return obj
    if isinstance(obj, RevisionManifest):
        return BundleView(manifest=obj, events=[])
    if hasattr(obj, "manifest") and hasattr(obj, "events"):  # bundle.BuiltBundle
        return BundleView(manifest=obj.manifest, events=list(obj.events))
    if isinstance(obj, Mapping):
        if "manifest.json" in obj:
            return load_bundle_view(obj)  # type: ignore[arg-type]
        man = obj.get("manifest")
        if isinstance(man, dict):
            man = RevisionManifest.from_dict(man)
        evs = [e if isinstance(e, EventRecord) else EventRecord.from_dict(e) for e in obj.get("events") or []]
        return BundleView(manifest=man, events=evs)
    raise TypeError(f"unsupported bundle type: {type(obj).__name__}")


@dataclass
class FileChange:
    logical_path: str
    change: str  # added | updated_version | availability_changed | removed | concurrent_conflict
    from_version: int | None = None
    to_version: int | None = None
    from_sha256: str | None = None
    to_sha256: str | None = None
    from_mode: str | None = None
    to_mode: str | None = None
    from_origin: str | None = None
    to_origin: str | None = None
    via_forked_from: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v is not None and v is not False}


@dataclass
class DeltaResult:
    first_view: bool
    base_revision_id: str | None
    target_revision_id: str
    new_turns: dict[str, int] = field(default_factory=lambda: {"main": 0, "sidechat": 0, "subagent": 0})
    supplements: dict[str, int] = field(default_factory=lambda: {"main": 0, "sidechat": 0, "subagent": 0})
    new_turn_keys: list[tuple[str, str]] = field(default_factory=list)
    supplement_turn_keys: list[tuple[str, str]] = field(default_factory=list)
    new_event_ids: list[str] = field(default_factory=list)
    new_streams: list[str] = field(default_factory=list)
    files: list[FileChange] = field(default_factory=list)
    compared_files_against: str | None = None  # "base" | "forked_from" | None

    @property
    def total_new_turns(self) -> int:
        return sum(self.new_turns.values())

    def files_by_change(self, change: str) -> list[FileChange]:
        return [f for f in self.files if f.change == change]

    def summary(self) -> dict[str, int]:
        out = {"new_turns": self.total_new_turns, "supplements": sum(self.supplements.values())}
        for c in ("added", "updated_version", "availability_changed", "removed", "concurrent_conflict"):
            out[c] = len(self.files_by_change(c))
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "first_view": self.first_view,
            "base_revision_id": self.base_revision_id,
            "target_revision_id": self.target_revision_id,
            "new_turns": dict(self.new_turns),
            "supplements": dict(self.supplements),
            "new_turn_keys": [list(k) for k in self.new_turn_keys],
            "supplement_turn_keys": [list(k) for k in self.supplement_turn_keys],
            "new_event_ids": list(self.new_event_ids),
            "new_streams": list(self.new_streams),
            "files": [f.to_dict() for f in self.files],
            "compared_files_against": self.compared_files_against,
            "summary": self.summary(),
        }


def _stream_kinds(streams: list[StreamRecord]) -> dict[str, str]:
    return {s.stream_id: s.kind for s in streams}


def _turns(view: BundleView) -> dict[tuple[str, str], list[EventRecord]]:
    out: dict[tuple[str, str], list[EventRecord]] = {}
    for ev in view.events:
        if ev.turn_id:
            out.setdefault((ev.stream_id, ev.turn_id), []).append(ev)
    return out


def _file_map(manifest: RevisionManifest) -> dict[str, FileRecord]:
    return {f.logical_path: f for f in manifest.attachments}


def _diff_files(base: BundleView, target: BundleView, *, via_fork: bool) -> list[FileChange]:
    b, t = _file_map(base.manifest), _file_map(target.manifest)
    out: list[FileChange] = []
    for lp in sorted(set(b) | set(t)):
        bf, tf = b.get(lp), t.get(lp)
        if bf is None and tf is not None:
            out.append(
                FileChange(
                    lp,
                    "added",
                    to_version=tf.file_version,
                    to_sha256=tf.sha256,
                    to_mode=tf.mode,
                    to_origin=target.origin_label,
                    via_forked_from=via_fork,
                )
            )
            continue
        if tf is None and bf is not None:
            out.append(
                FileChange(
                    lp,
                    "removed",
                    from_version=bf.file_version,
                    from_sha256=bf.sha256,
                    from_mode=bf.mode,
                    from_origin=base.origin_label,
                    via_forked_from=via_fork,
                )
            )
            continue
        assert bf is not None and tf is not None
        common = {
            "from_version": bf.file_version,
            "to_version": tf.file_version,
            "from_sha256": bf.sha256,
            "to_sha256": tf.sha256,
            "from_mode": bf.mode,
            "to_mode": tf.mode,
            "from_origin": base.origin_label,
            "to_origin": target.origin_label,
            "via_forked_from": via_fork,
        }
        if bf.sha256 == tf.sha256:
            if bf.mode != tf.mode:
                out.append(FileChange(lp, "availability_changed", **common))
            continue
        if tf.file_version > bf.file_version:
            out.append(FileChange(lp, "updated_version", **common))
        else:
            # Same (or regressed) version number with different content: concurrent branch output.
            out.append(FileChange(lp, "concurrent_conflict", **common))
    return out


def compute_delta(base_bundle: Any, target_bundle: Any, *, forked_from_bundle: Any = None) -> DeltaResult:
    """Compare ``base_bundle`` (``None`` = first view) to ``target_bundle``.

    Inputs may be :class:`BundleView`, ``bundle.BuiltBundle``, a ``{"manifest.json": bytes, ...}`` file map or a
    ``{"manifest": ..., "events": [...]}`` dict.
    """
    base = _as_view(base_bundle)
    target = _as_view(target_bundle)
    forked = _as_view(forked_from_bundle)
    if target is None:
        raise ValueError("target_bundle is required")
    kinds = _stream_kinds(target.manifest.streams)
    result = DeltaResult(
        first_view=base is None,
        base_revision_id=base.manifest.revision_id if base else None,
        target_revision_id=target.manifest.revision_id,
    )

    base_turns = _turns(base) if base else {}
    base_event_ids = {e.event_id for e in base.events} if base else set()
    target_turns = _turns(target)
    for key in sorted(target_turns, key=lambda k: (k[0], min(e.ordinal for e in target_turns[k]))):
        kind = kinds.get(key[0], "main")
        if key not in base_turns:
            result.new_turns[kind] = result.new_turns.get(kind, 0) + 1
            result.new_turn_keys.append(key)
            continue
        new_finals = [e for e in target_turns[key] if e.type == "assistant_final" and e.event_id not in base_event_ids]
        if new_finals:  # late / replaced final answer on an already-seen turn
            result.supplements[kind] = result.supplements.get(kind, 0) + 1
            result.supplement_turn_keys.append(key)
    result.new_event_ids = [e.event_id for e in target.events if e.event_id not in base_event_ids]
    base_streams = {s.stream_id for s in base.manifest.streams} if base else set()
    result.new_streams = [s.stream_id for s in target.manifest.streams if s.stream_id not in base_streams]

    if base is not None:
        result.files = _diff_files(base, target, via_fork=False)
        result.compared_files_against = "base"
    elif forked is not None:
        result.files = _diff_files(forked, target, via_fork=True)
        result.compared_files_against = "forked_from"
    else:
        result.files = [
            FileChange(
                f.logical_path,
                "added",
                to_version=f.file_version,
                to_sha256=f.sha256,
                to_mode=f.mode,
                to_origin=target.origin_label,
            )
            for f in sorted(target.manifest.attachments, key=lambda x: x.logical_path)
        ]
    return result


__all__ = ["BundleView", "DeltaResult", "FileChange", "compute_delta", "load_bundle_view"]
