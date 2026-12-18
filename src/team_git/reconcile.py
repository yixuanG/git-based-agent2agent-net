"""Cross-surface reconciliation: event-level union plus field-level authority.

``reconcile_batches`` receives every :class:`SourceBatch` that may belong to one logical conversation and returns either
one merged view, ``held`` (a human must decide) or ``fork_detected`` (the caller starts a new share). It never splits a
conversation silently, never treats a missing native file as a withdrawal and writes aliases only for merged results.

How messages are aligned, strongest evidence first:

1. source events already aliased to the same team ``event_id`` by an earlier run;
2. strong native message ids (``provider_item_id``);
3. between such anchors, a monotonic alignment of ``HMAC(role, normalized visible text)`` digests, then truncated or
   differently wrapped copies of a message. Digests exist only in memory.

Step 3 alone identifies a conversation only if T3 recorded the native session id (a *binding*). Without ids and without
a binding, at least two consecutive complete question/answer turns must match at a unique position, attachments
included; otherwise the result is ``held``.

Callers should pass complete batches (``read_delta(ref, None)``): the result is a full snapshot, not a delta.
"""

from __future__ import annotations

import bisect
import contextlib
import hashlib
import hmac
import json
import re
import secrets
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from difflib import SequenceMatcher
from typing import Any
from urllib.parse import unquote

from team_git.models import (
    Completeness,
    EventRecord,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    RawTask,
    SourceBatch,
    StreamRecord,
    TaskRecord,
)
from team_git.text import normalize

MIN_WEAK_TURNS = 2
DISTINCTIVE_CHARS = 24  # shorter texts ("continue", "done") do not identify a message on their own
MAX_ALIGNMENT_CELLS = 4_000_000
NEAR_SECONDS = 180.0  # clock tolerance when pairing differently wrapped copies of one message
MAIN_STREAM_KEY = "main"
_QA_TYPES = frozenset({"user_message", "assistant_progress", "assistant_final"})
_ASSISTANT_TYPES = frozenset({"assistant_progress", "assistant_final"})
# What a native transcript may contribute to a turn T3 does not have. System notices, raw tool output and reasoning of
# the native client are never "missing content".
_FILL_TYPES = frozenset({"user_message", "assistant_progress", "assistant_final", "tool_summary", "attachment"})
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_HARNESS = {"claude_code": "claude", "codex": "codex", "antigravity": "antigravity"}
# Adapters whose T3 binding is only trusted with a verified ``(environment, store_id)``: several independent stores
# (App, CLI, IDE, ACP) reuse the same id space, so an id alone never proves two transcripts are one conversation.
_STORE_VERIFIED_ADAPTERS = frozenset({"antigravity"})
_TRUNCATION_MARKS = ("…", "...", "[truncated]", "<truncated")


class _Held(Exception):  # noqa: N818 - control flow, not an error
    pass


class _Fork(Exception):  # noqa: N818
    """``child`` is set when that source declared its parent itself; otherwise the contents diverged."""

    def __init__(self, reason: str, common_turns: int, child: SourceBatch | None = None) -> None:
        super().__init__(reason)
        self.common_turns, self.child = common_turns, child


# ---------------------------------------------------------------------------
# Ids
# ---------------------------------------------------------------------------


def native_turn_id(value: str | None) -> str | None:
    """Strip T3's ``provider-turn:provider:<driver>:native-turn:<id>`` envelope."""
    if not value:
        return None
    return unquote(value.rsplit("native-turn:", 1)[-1]) if "native-turn:" in value else value


def _turn_driver(value: str | None) -> str | None:
    if value and value.startswith("provider-turn:provider:"):
        return value.split(":")[2].lower()
    return None


class _Ids:
    """Stable team ids through ``StateDB``; keyed-hash ids (secret, deterministic) when no state is supplied."""

    def __init__(self, state: Any, conversation_id: str, secret: bytes) -> None:
        self.state, self.conv, self.secret = state, conversation_id, secret
        self.warnings: list[str] = []

    def _derive(self, prefix: str, *parts: str) -> str:
        msg = "\0".join((self.conv, *parts)).encode("utf-8", errors="surrogatepass")
        return f"{prefix}_{hmac.new(self.secret, msg, hashlib.sha256).hexdigest()[:16]}"

    @contextlib.contextmanager
    def transaction(self) -> Iterator[None]:
        tx = getattr(self.state, "transaction", None)
        if tx is None:
            yield
        else:
            with tx():
                yield

    def event(self, source_key: str, key: str) -> str | None:
        if self.state is None:
            return None
        found = self.state.lookup_event_id(self.conv, source_key, key)
        return str(found) if found else None

    def stream(self, keys: list[str], kind: str) -> str:
        """``keys[0]`` is canonical; the others are aliases of the same stream."""
        if self.state is None:
            return self._derive("s", "stream", keys[0])
        existing = next((s for s in (self.state.lookup_stream_id(self.conv, k) for k in keys) if s), None)
        stream_id = existing or self.state.get_or_alloc_stream_id(self.conv, keys[0], kind)
        for k in keys:
            current = self.state.lookup_stream_id(self.conv, k)
            if current is None:
                self.state.bind_stream_alias(self.conv, k, stream_id, kind)
            elif current != stream_id:
                self.warnings.append("stream alias conflict: kept the earlier stream id")
        return str(stream_id)

    def turn(self, stream_id: str, keys: list[str]) -> str:
        if self.state is None:
            return self._derive("t", "turn", stream_id, keys[0])
        existing = next((t for t in (self.state.lookup_turn_id(self.conv, stream_id, k) for k in keys) if t), None)
        turn_id = existing or self.state.get_or_alloc_turn_id(self.conv, stream_id, keys[0])
        for k in keys:
            current = self.state.lookup_turn_id(self.conv, stream_id, k)
            if current is None:
                self.state.bind_turn_alias(self.conv, stream_id, k, turn_id)
            elif current != turn_id:
                self.warnings.append("turn alias conflict: kept the earlier turn id")
        return str(turn_id)

    def task(self, parent_stream_id: str, key: str) -> str:
        """Task ids share the per-stream turn alias table under a ``task:`` key."""
        return "k" + self.turn(parent_stream_id, [key])[1:]

    def alloc_event(self, sources: list[tuple[str, str]], stream_id: str, turn_id: str | None) -> str:
        if self.state is None:
            return self._derive("e", "event", *sources[0])
        existing = next((e for e in (self.event(*s) for s in sources) if e), None)
        event_id = existing or self.state.get_or_alloc_event_id(
            self.conv, sources[0][0], sources[0][1], stream_id=stream_id, turn_id=turn_id
        )
        for source_key, key in sources:
            current = self.event(source_key, key)
            if current is None:
                self.state.bind_event_alias(
                    self.conv, source_key, key, event_id=event_id, stream_id=stream_id, turn_id=turn_id
                )
            elif current != event_id:
                self.warnings.append("event alias conflict: kept the earlier event id")
        return str(event_id)


# ---------------------------------------------------------------------------
# Working model
# ---------------------------------------------------------------------------


@dataclass
class _Event:
    raw: RawEvent
    sources: list[tuple[str, str]]  # (source_key, source_event_key), authoritative source first
    adapters: list[str]
    attachment: RawAttachmentRef | None = None  # local record behind an attachment event, for its digest


@dataclass
class _TurnGroup:
    keys: list[str]  # namespaced local turn keys
    events: list[_Event] = field(default_factory=list)
    adapter: str = ""

    def of(self, *types: str) -> list[_Event]:
        return [e for e in self.events if e.raw.type in types]

    @property
    def complete(self) -> bool:
        return bool(self.of("user_message")) and bool(self.of("assistant_final"))

    @property
    def start(self) -> str:
        return min((e.raw.created_at for e in self.events if e.raw.created_at), default="")

    @property
    def end(self) -> str:
        return max((e.raw.created_at for e in self.events if e.raw.created_at), default="")


@dataclass
class _Stream:
    raw: RawStream
    local_keys: list[str]  # namespaced alias keys, canonical first
    turns: list[_TurnGroup]
    adapter: str
    native_ids: set[str] = field(default_factory=set)


@dataclass
class _Batch:
    batch: SourceBatch
    streams: dict[str, _Stream]

    @property
    def adapter(self) -> str:
        return self.batch.ref.adapter

    @property
    def is_t3(self) -> bool:
        return self.adapter == "t3"


def _alias(adapter: str, key: str) -> str:
    return f"{adapter}:{key}"


def _native_ids(refs: Iterable[dict[str, Any]]) -> set[str]:
    out = set()
    for ref in refs:
        for key in ("native_id", "nativeId", "native_thread_id"):
            if isinstance(ref.get(key), str) and ref[key]:
                out.add(ref[key].lower())
    return out


def _group_turns(batch: SourceBatch, stream_key: str, warnings: Counter[str]) -> list[_TurnGroup]:
    adapter, source_key = batch.ref.adapter, batch.ref.source_key
    turns: list[_TurnGroup] = []
    by_key: dict[str, _TurnGroup] = {}
    seen: set[str] = set()
    refs = {a.ref_id: a for a in batch.attachments}
    for raw in sorted((e for e in batch.events if e.local_stream_key == stream_key), key=lambda e: e.ordinal):
        if raw.is_streaming:
            warnings["streaming_event_pending"] += 1
            continue
        if raw.source_event_key in seen:
            continue
        seen.add(raw.source_event_key)
        event = _Event(
            raw,
            [(source_key, raw.source_event_key)],
            [adapter],
            refs.get(str((raw.file_ref or {}).get("ref_id") or "")),
        )
        if raw.turn_key is None:
            # Unattributed user input opens its own turn; loose notices stay next to what precedes them.
            key = f"event:{raw.source_event_key}"
            if raw.type != "user_message" and turns:
                turns[-1].events.append(event)
                continue
        else:
            key = raw.turn_key
        group = by_key.get(key)
        if group is None:
            group = by_key[key] = _TurnGroup([_alias(adapter, key)], adapter=adapter)
            turns.append(group)
        group.events.append(event)
    return turns


def _prepare(batch: SourceBatch, warnings: Counter[str]) -> _Batch:
    streams: dict[str, _Stream] = {}
    for raw in batch.streams:
        if raw.deleted or raw.local_stream_key in streams:
            continue
        keys = [MAIN_STREAM_KEY] if raw.kind == "main" else []
        keys.append(_alias(batch.ref.adapter, raw.local_stream_key))
        native = _native_ids(raw.provider_refs)
        if raw.kind == "main":
            native |= _native_ids(
                b for b in batch.provider_bindings if b.get("kind") in (None, "provider_thread", "native_session")
            )
            if batch.ref.adapter != "t3":
                native.add(batch.ref.native_id.lower())
        streams[raw.local_stream_key] = _Stream(
            raw, keys, _group_turns(batch, raw.local_stream_key, warnings), batch.ref.adapter, native
        )
    orphaned = {e.local_stream_key for e in batch.events} - set(streams)
    if orphaned:
        warnings["events_without_stream"] += len(orphaned)
    return _Batch(batch, streams)


# ---------------------------------------------------------------------------
# Alignment
# ---------------------------------------------------------------------------


class _Aligner:
    """Finds which visible messages of two sources are the same message."""

    def __init__(self, ids: _Ids, secret: bytes) -> None:
        self.ids, self.secret = ids, secret
        self._file_hashes: dict[str, str | None] = {}

    def _digest(self, role: str, text: str, attachments: Iterable[str] = ()) -> bytes:
        body = "\0".join([role, normalize(text), *sorted(attachments)]).encode("utf-8", errors="surrogatepass")
        return hmac.new(self.secret, body, hashlib.sha256).digest()

    def attachment_digest(self, e: _Event) -> str:
        """Content hash when recorded or readable; otherwise a digest of everything known about the attachment.

        The fallback includes source-local ids, so two unreadable attachments never count as equal evidence.
        """
        known = e.raw.file_ref or {}
        if known.get("sha256"):
            return str(known["sha256"]).strip().lower().removeprefix("sha256:")
        ref = e.attachment
        path = ref.local_path if ref else None
        if path and path not in self._file_hashes:
            from team_git.adapters.base import resolve_local_file

            self._file_hashes[path] = resolve_local_file(ref).sha256 if ref else None
        if path and self._file_hashes[path]:
            return str(self._file_hashes[path])
        facts = [
            known.get("display_name") or (ref.display_name if ref else ""),
            known.get("mime") or (ref.mime if ref else ""),
            known.get("bytes"),
            known.get("ref_id") or e.raw.source_event_key,
        ]
        return "meta:" + hashlib.sha256(json.dumps(facts, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()

    def turn_digest(self, turn: _TurnGroup) -> tuple[bytes, bytes] | None:
        """Digest pair of a complete QA turn; ``None`` for turns that cannot serve as evidence."""
        if not turn.complete:
            return None
        attached = [self.attachment_digest(e) for e in turn.of("attachment")]
        question = "\n".join(e.raw.text or "" for e in turn.of("user_message"))
        answer = turn.of("assistant_final")[-1].raw.text or ""
        if not normalize(question) or not normalize(answer):
            return None
        return self._digest("user", question, attached), self._digest("assistant", answer)

    def _strong_keys(self, e: _Event) -> list[tuple[str, str]]:
        keys = [(f"event:{adapter}", source[1]) for adapter, source in zip(e.adapters, e.sources, strict=True)]
        keys += [("alias", found) for source in e.sources if (found := self.ids.event(*source))]
        if e.raw.provider_item_id:
            keys.append(("item", e.raw.provider_item_id))
        return keys

    def strong_pairs(self, a: list[_Event], b: list[_Event]) -> list[tuple[int, int]]:
        """Pairs proven by native message ids or by aliases recorded in an earlier run."""
        index: dict[tuple[str, str], int] = {}
        for i, e in enumerate(a):
            for key in self._strong_keys(e):
                index.setdefault(key, i)
        pairs, used = [], set()
        for j, e in enumerate(b):
            i = next((index[k] for k in self._strong_keys(e) if k in index and index[k] not in used), None)
            if i is not None and _role(a[i]) == _role(e):
                used.add(i)
                pairs.append((i, j))
        # The same native turn id proves the pair when each side has exactly one such message and at least one of them
        # carries no message id of its own (two different ids are two different messages).
        done = {j for _, j in pairs}
        slots_a, slots_b = _turn_slots(a), _turn_slots(b)
        for slot in slots_a.keys() & slots_b.keys():
            if len(slots_a[slot]) != 1 or len(slots_b[slot]) != 1:
                continue
            i, j = slots_a[slot][0], slots_b[slot][0]
            ids_known = a[i].raw.provider_item_id and b[j].raw.provider_item_id
            if i in used or j in done or (ids_known and a[i].raw.type != "user_message"):
                continue
            used.add(i)
            done.add(j)
            pairs.append((i, j))
        return sorted(pairs, key=lambda p: p[1])

    def require_weak_evidence(self, a: list[_TurnGroup], b: list[_TurnGroup]) -> bool:
        """Without ids or a session binding, demand a unique run of ``MIN_WEAK_TURNS`` equal consecutive turns.

        Returns ``False`` when nothing matches at all; raises when the match is too short or ambiguous.
        """
        da, db = [self.turn_digest(t) for t in a], [self.turn_digest(t) for t in b]
        runs: list[tuple[int, int, int]] = []
        for i in range(len(a)):
            for j in range(len(b)):
                if da[i] is None or da[i] != db[j] or (i and j and da[i - 1] is not None and da[i - 1] == db[j - 1]):
                    continue
                n = 0
                while i + n < len(a) and j + n < len(b) and da[i + n] is not None and da[i + n] == db[j + n]:
                    n += 1
                runs.append((n, i, j))
        if not runs:
            return False
        n, i, j = max(runs)
        if n < MIN_WEAK_TURNS:
            raise _Held(
                f"only {n} matching question/answer turn; at least {MIN_WEAK_TURNS} consecutive turns are required"
            )
        rivals = [
            r
            for r in runs
            if r != (n, i, j) and ((r[1] < i + n and r[1] + r[0] > i) or (r[2] < j + n and r[2] + r[0] > j))
        ]
        if rivals:
            raise _Held("repeated content matches at more than one position")
        return True

    def match(self, a: list[_Event], b: list[_Event]) -> tuple[dict[int, int], set[int]]:
        """``({index in b: index in a}, indexes of b matched by id)``."""
        strong = self.strong_pairs(a, b)
        mapping = {j: i for i, j in strong}
        by_id = set(mapping)
        taken = set(mapping.values())
        da = [(self._digest(_role(e), e.raw.text) if e.raw.text else b"") for e in a]
        db = [(self._digest(_role(e), e.raw.text) if e.raw.text else b"") for e in b]
        clocks_agree = _clocks_agree(a, b, strong, da, db)

        def score(i: int, j: int) -> float:
            """0 when ``a[i]`` and ``b[j]`` cannot be the same message, otherwise 1 plus a bonus for closeness in time."""
            if da[i] != db[j] or _different_ids(a[i].raw, b[j].raw):
                return 0.0
            apart = _seconds_apart(a[i].raw.created_at, b[j].raw.created_at)
            if apart is None:
                return 1.0
            # "done" repeats all over a conversation: only its own moment identifies it. Prompts are exempt because a
            # queued prompt is stamped when typed on one side and when delivered on the other.
            vague = repeated[da[i]] or len(normalize(a[i].raw.text or "")) < DISTINCTIVE_CHARS
            if clocks_agree and vague and apart > NEAR_SECONDS and _role(a[i]) == "assistant":
                return 0.0
            return 1.0 + 0.001 / (1.0 + apart)

        ca, cb = Counter(da), Counter(db)
        repeated = {d: ca[d] > 1 or cb[d] > 1 for d in (*da, *db)}
        for (i0, j0), (i1, j1) in _gaps(_increasing(strong), len(a), len(b)):
            free_a = [i for i in range(i0 + 1, i1) if i not in taken and da[i]]
            free_b = [j for j in range(j0 + 1, j1) if j not in mapping and db[j]]
            for i, j in _lcs(free_a, free_b, da, db, score):
                mapping[j] = i
                taken.add(i)
        # What is left differs textually: truncation, stripped wrappers, or genuinely different messages.
        for (i0, j0), (i1, j1) in _gaps(_increasing([(i, j) for j, i in mapping.items()]), len(a), len(b)):
            last = i0
            for j in range(j0 + 1, j1):
                if j in mapping:
                    continue
                i = next(
                    (
                        i
                        for i in range(last + 1, i1)
                        if i not in taken and not _different_ids(a[i].raw, b[j].raw) and _same_message(a[i], b[j])
                    ),
                    None,
                )
                if i is not None:
                    mapping[j] = last = i
                    taken.add(i)
        # A vague answer ("done") that replies to different prompts at different times is two messages.
        prompt_a, prompt_b = _prompts(a), _prompts(b)
        for j, i in list(mapping.items()):
            if j in by_id or _role(a[i]) == "user" or len(normalize(a[i].raw.text or "")) >= DISTINCTIVE_CHARS:
                continue
            pa, pb = prompt_a[i], prompt_b[j]
            apart = _seconds_apart(a[i].raw.created_at, b[j].raw.created_at)
            if pa is not None and pb is not None and mapping.get(pb) != pa and (apart is None or apart > NEAR_SECONDS):
                del mapping[j]
        # Likewise a vague prompt ("continue") sent at different times whose replies have nothing in common.
        for j, i in list(mapping.items()):
            if j in by_id or _role(a[i]) != "user" or len(normalize(a[i].raw.text or "")) >= DISTINCTIVE_CHARS:
                continue
            apart = _seconds_apart(a[i].raw.created_at, b[j].raw.created_at)
            replies_a = {n for n, p in enumerate(prompt_a) if p == i and n != i}
            replies_b = {n for n, p in enumerate(prompt_b) if p == j and n != j}
            if (
                apart is not None
                and apart > NEAR_SECONDS
                and replies_a
                and replies_b
                and not any(mapping.get(n) in replies_a for n in replies_b)
            ):
                del mapping[j]
        return mapping, by_id


def _turn_slots(events: list[_Event]) -> dict[tuple[str, str], list[int]]:
    """Index prompts and final answers by native turn id."""
    out: dict[tuple[str, str], list[int]] = {}
    for n, e in enumerate(events):
        turn = native_turn_id(e.raw.provider_turn_id)
        if turn and e.raw.type in ("user_message", "assistant_final"):
            out.setdefault((turn, e.raw.type), []).append(n)
    return out


def _prompts(events: list[_Event]) -> list[int | None]:
    """For every message the index of the user prompt it follows."""
    out: list[int | None] = []
    current: int | None = None
    for n, e in enumerate(events):
        if e.raw.type == "user_message":
            current = n
        out.append(current)
    return out


def _role(e: _Event) -> str:
    return "user" if e.raw.type == "user_message" else "assistant"


def _increasing(pairs: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Longest chain of pairs increasing on both sides; the rest is still matched but cannot act as an order anchor."""
    ordered = sorted(pairs, key=lambda p: (p[1], p[0]))
    tails: list[int] = []
    tail_index: list[int] = []
    back: list[int] = [-1] * len(ordered)
    for n, (i, _) in enumerate(ordered):
        k = bisect.bisect_left(tails, i)
        back[n] = tail_index[k - 1] if k else -1
        tails[k : k + 1] = [i]
        tail_index[k : k + 1] = [n]
    out = []
    n = tail_index[-1] if tail_index else -1
    while n >= 0:
        out.append(ordered[n])
        n = back[n]
    return out[::-1]


def _gaps(anchors: list[tuple[int, int]], na: int, nb: int) -> Iterable[tuple[tuple[int, int], tuple[int, int]]]:
    bounds = [(-1, -1), *anchors, (na, nb)]
    return list(zip(bounds, bounds[1:], strict=False))


def _id_shape(value: str) -> str:
    return "uuid" if _UUID_RE.fullmatch(value) else re.match(r"[A-Za-z]*[_-]?", value).group(0)  # type: ignore[union-attr]


def _different_ids(a: RawEvent, b: RawEvent) -> bool:
    """Both sides name the message (or its turn) in the same id scheme and the names differ."""
    for x, y in (
        (a.provider_item_id, b.provider_item_id),
        (native_turn_id(a.provider_turn_id), native_turn_id(b.provider_turn_id)),
    ):
        if x and y and _id_shape(x) == _id_shape(y):
            return x != y
    return False


def _clocks_agree(
    a: list[_Event], b: list[_Event], strong: list[tuple[int, int]], da: list[bytes], db: list[bytes]
) -> bool:
    """Whether both sources stamped the same messages with about the same time (imported history does not)."""
    pairs = list(strong)
    ca, cb = Counter(da), Counter(db)
    where = {d: j for j, d in enumerate(db)}
    unique = [(i, where[d]) for i, d in enumerate(da) if d and ca[d] == 1 and cb.get(d) == 1]
    distinctive = [(i, j) for i, j in unique if len(normalize(a[i].raw.text or "")) >= DISTINCTIVE_CHARS]
    pairs += distinctive or unique
    gaps = sorted(x for i, j in pairs if (x := _seconds_apart(a[i].raw.created_at, b[j].raw.created_at)) is not None)
    return bool(gaps) and gaps[len(gaps) // 2] <= NEAR_SECONDS


def _lcs(
    ia: list[int], ib: list[int], da: list[bytes], db: list[bytes], score: Callable[[int, int], float]
) -> list[tuple[int, int]]:
    """Best monotonic pairing under ``score`` (0 forbids a pair)."""
    if not ia or not ib:
        return []
    if len(ia) * len(ib) > MAX_ALIGNMENT_CELLS:
        matcher = SequenceMatcher(None, [da[i] for i in ia], [db[j] for j in ib], autojunk=False)
        found = [(ia[m.a + k], ib[m.b + k]) for m in matcher.get_matching_blocks() for k in range(m.size)]
        return [(i, j) for i, j in found if score(i, j)]
    width = len(ib) + 1
    rows = [[0.0] * width]
    for i in ia:
        above, row = rows[-1], [0.0] * width
        for n, j in enumerate(ib, 1):
            s = score(i, j) if da[i] == db[j] else 0.0
            row[n] = max(above[n], row[n - 1], above[n - 1] + s if s else 0.0)
        rows.append(row)
    out: list[tuple[int, int]] = []
    m, n = len(ia), len(ib)
    while m and n:
        if rows[m][n] == rows[m - 1][n]:
            m -= 1
        elif rows[m][n] == rows[m][n - 1]:
            n -= 1
        else:
            out.append((ia[m - 1], ib[n - 1]))
            m, n = m - 1, n - 1
    return out[::-1]


# ---------------------------------------------------------------------------
# Merging
# ---------------------------------------------------------------------------


def _same_text(a: str, b: str) -> bool:
    return normalize(a) == normalize(b)


def _cut_at_mark(short: str, full: str, *, min_chars: int = 8) -> bool:
    """``short`` carries an explicit truncation mark and is a prefix of ``full`` up to it."""
    s = short.strip()
    for mark in _TRUNCATION_MARKS:
        if s.endswith(mark) or (mark.startswith(("[", "<")) and mark in s[-64:]):
            ns = normalize(s[: s.rfind(mark)])
            return min_chars <= len(ns) < len(normalize(full)) and normalize(full).startswith(ns)
    return False


def _looks_truncated(short: str, full: str) -> bool:
    """Marked truncation, or an unmarked prefix long enough not to be a coincidence."""
    ns, nf = normalize(short), normalize(full)
    return _cut_at_mark(short, full) or (24 <= len(ns) < len(nf) and nf.startswith(ns))


def _compatible(a: str, b: str) -> bool:
    """False when one message id carries two mutually exclusive bodies."""
    na, nb = normalize(a), normalize(b)
    if not na or not nb or na in nb or nb in na or _cut_at_mark(a, b, min_chars=1) or _cut_at_mark(b, a, min_chars=1):
        return True
    return SequenceMatcher(None, na[:4000], nb[:4000], autojunk=False).ratio() >= 0.6


def _seconds_apart(a: str, b: str) -> float | None:
    from team_git.adapters.base import parse_epoch

    ta, tb = parse_epoch(a), parse_epoch(b)
    return abs(ta - tb) if ta is not None and tb is not None else None


def _whole_lines_within(a: str, b: str) -> bool:
    """One text is the other plus complete extra lines (client wrappers, attachment notes) - never a mere substring."""
    la = "\n".join(x for line in a.splitlines() if (x := normalize(line)))
    lb = "\n".join(x for line in b.splitlines() if (x := normalize(line)))
    short, full = sorted((la, lb), key=len)
    return bool(short) and f"\n{short}\n" in f"\n{full}\n"


def _same_message(a: _Event, b: _Event) -> bool:
    """Provable textual kinship only: similar wording is *not* enough, because dropping a real turn is worse than a hold."""
    ta, tb = a.raw.text, b.raw.text
    if _role(a) != _role(b) or not ta or not tb:
        return False
    if _cut_at_mark(ta, tb) or _cut_at_mark(tb, ta):
        return True
    apart = _seconds_apart(a.raw.created_at, b.raw.created_at)
    if apart is None or apart > NEAR_SECONDS:
        return False
    if _role(a) == "assistant" and (_looks_truncated(ta, tb) or _looks_truncated(tb, ta)):
        return True
    return _whole_lines_within(ta, tb)


def _union(*lists: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(x for items in lists for x in items if x))


def _merge_event(base: _Event, other: _Event, *, by_id: bool, common: int) -> None:
    """Fold ``other`` into ``base`` (the authoritative side) field by field."""
    a, b = base.raw, other.raw
    text = a.text
    if b.text:
        if not a.text:
            text = b.text
        elif not _same_text(a.text, b.text):
            cut = _looks_truncated(a.text, b.text) or (by_id and _cut_at_mark(a.text, b.text, min_chars=1))
            # A prompt that only gained whole lines on the native side gained client wrappers, not user text.
            if cut and not (a.type == "user_message" and _whole_lines_within(a.text, b.text)):
                text = b.text
            elif by_id and not _compatible(a.text, b.text):
                what = "questions" if a.type == "user_message" else "answers"
                raise _Fork(f"the same message id carries two different {what}", common)
    etype, flags = a.type, list(a.flags)
    if a.type in _ASSISTANT_TYPES and b.type in _ASSISTANT_TYPES:
        if "inferred" in a.flags and "inferred" not in b.flags:  # an explicit native phase beats T3's guess
            etype, flags = b.type, [f for f in a.flags if f != "inferred"]
        elif a.type == "assistant_progress" and b.type == "assistant_final" and "inferred" not in b.flags:
            etype = b.type
    base.raw = replace(
        a,
        text=text,
        type=etype,
        flags=flags,
        provider_turn_id=a.provider_turn_id or b.provider_turn_id,
        provider_item_id=a.provider_item_id or b.provider_item_id,
        created_at=a.created_at or b.created_at,
        tool_name=a.tool_name or b.tool_name,
        tool_paths=_union(a.tool_paths, b.tool_paths),
        cited_thread_ids=_union(a.cited_thread_ids, b.cited_thread_ids),
        is_inherited=a.is_inherited or b.is_inherited,
        cwd=b.cwd or a.cwd,  # native cwd is per turn, T3's per thread
    )
    for adapter, source in zip(other.adapters, other.sources, strict=True):
        if source not in base.sources:
            base.sources.append(source)
            base.adapters.append(adapter)


def _segments(turns: list[_TurnGroup]) -> list[_TurnGroup]:
    """Split turns at every prompt. Steering and queued prompts make one native turn cover several T3 runs."""
    out: list[_TurnGroup] = []
    for turn in turns:
        part: _TurnGroup | None = None
        for e in turn.events:
            opens = e.raw.type == "user_message" or (
                e.raw.type == "system_notification" and "agent_authored" in e.raw.flags
            )
            if part is None:
                part = _TurnGroup(list(turn.keys), [e], turn.adapter)
                out.append(part)
            elif opens and any(x.raw.type in _ASSISTANT_TYPES for x in part.events):
                part = _TurnGroup([f"{turn.keys[0]}#{e.sources[0][1]}"], [e], turn.adapter)
                out.append(part)
            else:
                part.events.append(e)
    return out


def _foreign(turn: _TurnGroup, harness: str | None) -> bool:
    """A T3 turn answered by another provider is legitimately absent from this native transcript."""
    if harness is None:
        return False
    drivers = {d for e in turn.events if (d := _turn_driver(e.raw.provider_turn_id))}
    return bool(drivers) and not any(harness in d for d in drivers)


def _disjoint(a: list[_TurnGroup], b: list[_TurnGroup]) -> bool:
    """True when every turn has timestamps and one side lies entirely before the other."""
    if not all(t.start and t.end for t in (*a, *b)):
        return False
    return max(t.end for t in a) <= min(t.start for t in b) or max(t.end for t in b) <= min(t.start for t in a)


def _native_turns(group: _TurnGroup) -> set[str]:
    return {t for e in group.events if (t := native_turn_id(e.raw.provider_turn_id))}


def _merge_turns(
    aligner: _Aligner,
    base: list[_TurnGroup],
    other: list[_TurnGroup],
    *,
    bound: bool,
    harness: str | None,
    filter_fill: bool,
    warnings: Counter[str],
    content_evidence_only: bool = False,
) -> tuple[list[_TurnGroup], set[int]]:
    """Union two turn lists of one stream. Returns the merged list and the ids of groups only ``other`` had."""

    def fill(turn: _TurnGroup) -> _TurnGroup | None:
        events = [e for e in turn.events if e.raw.type in _FILL_TYPES] if filter_fill else turn.events
        return replace(turn, events=events) if not filter_fill or any(e.raw.type in _QA_TYPES for e in events) else None

    mine = [(n, e) for n, t in enumerate(base) for e in t.of(*_QA_TYPES)]
    segments = _segments(other)
    theirs = [(n, e) for n, t in enumerate(segments) for e in t.of(*_QA_TYPES)]
    if not bound and (not mine or not theirs):
        # Nothing to align on one side is no evidence at all. An unbound source is never attached to an empty
        # conversation, and a source without a single question or answer brings no attachment or task along either.
        raise _Held("no reliable overlap between two sources of this conversation")
    if not base:
        kept = [f for t in other if (f := fill(t)) is not None]
        return kept, {id(t) for t in kept}
    if not theirs:
        return base, set()
    a, b = [e for _, e in mine], [e for _, e in theirs]

    if not bound:
        # ``content_evidence_only``: ids alone are not accepted, the unique monotonic run of equal turns is mandatory.
        by_ids = not content_evidence_only and bool(aligner.strong_pairs(a, b))
        if not by_ids and not aligner.require_weak_evidence(base, other):
            raise _Held("no reliable overlap between two sources of this conversation")
    mapping, by_id = aligner.match(a, b)
    if not mapping and a and not _disjoint([base[n] for n, _ in mine], [segments[n] for n, _ in theirs]):
        raise _Held("no reliable overlap between two sources of this conversation")

    matched_base = {mine[i][0] for i in mapping.values()}
    matched_segments = {theirs[j][0] for j in mapping}
    for j, i in sorted(mapping.items()):
        _merge_event(a[i], b[j], by_id=j in by_id, common=len(matched_base))

    # Exclusive complete turns on both sides of one gap compete for the same position in the conversation.
    anchors = _increasing([(i, j) for j, i in mapping.items()])
    for (i0, j0), (i1, j1) in _gaps(anchors, len(a), len(b)):
        # One prompt (matched on both sides) with two unmatched final answers is a divergence, not a missing message.
        answers_a = [
            a[i]
            for i in range(i0 + 1, i1)
            if a[i].raw.type == "assistant_final"
            and mine[i][0] in matched_base
            and not _foreign(base[mine[i][0]], harness)
        ]
        answers_b = [
            b[j] for j in range(j0 + 1, j1) if b[j].raw.type == "assistant_final" and theirs[j][0] in matched_segments
        ]
        if (
            answers_a
            and answers_b
            and not any(_compatible(x.raw.text or "", y.raw.text or "") for x in answers_a for y in answers_b)
        ):
            raise _Fork("the same prompt has mutually exclusive answers in two sources", len(matched_base))
        own = [base[n] for n in dict.fromkeys(mine[i][0] for i in range(i0 + 1, i1)) if n not in matched_base]
        new = [segments[n] for n in dict.fromkeys(theirs[j][0] for j in range(j0 + 1, j1)) if n not in matched_segments]
        own = [t for t in own if t.complete and not _foreign(t, harness)]
        new = [t for t in new if t.complete]
        if not own or not new:
            continue
        if any(_native_turns(x) & _native_turns(y) for x in own for y in new):
            raise _Fork("the same turn has mutually exclusive content in two sources", len(matched_base))
        tail = i1 == len(a) and j1 == len(b)
        if bound and (not tail or _disjoint(own, new)):
            warnings["unmatched_turns_kept_from_both_sources"] += 1  # one session that rejoins, or simply continues
        elif tail or i0 < 0:
            raise _Fork("both sources continue from the same point with different turns", len(matched_base))
        else:
            raise _Held("two sources contain different turns between the same neighbours")

    position = {id(e): (n, k) for n, t in enumerate(base) for k, e in enumerate(t.events)}
    inserts: dict[int, list[tuple[int, _Event]]] = {}
    merged_into: dict[int, int] = {}
    for j, i in mapping.items():
        merged_into.setdefault(theirs[j][0], mine[i][0])
    new_groups: list[tuple[int, _TurnGroup]] = []
    previous: _Event | None = None  # last matched message of the authoritative side, walking ``other`` in order
    upcoming = {j: a[mapping[j]] for j in mapping}
    matched_events = {id(e) for e in upcoming.values()}
    j = -1
    floor = 0
    for n, segment in enumerate(segments):
        if n not in matched_segments:
            j += len(segment.of(*_QA_TYPES))
            kept = fill(segment)
            if kept is None:
                continue
            at = position[id(previous)][0] + 1 if previous is not None else 0
            following = next((upcoming[k] for k in range(j + 1, len(b)) if k in upcoming), None)
            limit = position[id(following)][0] if following is not None else len(base)
            while at < limit and base[at].start and kept.start and base[at].start <= kept.start:
                at += 1
            floor = max(floor, at)
            new_groups.append((floor, kept))
            continue
        home = base[merged_into[n]]
        for e in segment.of(*_QA_TYPES):
            j += 1
            if j in mapping:
                previous = a[mapping[j]]
                continue
            owner = base[position[id(previous)][0]] if previous is not None else home
            if _role(e) == "assistant" and any(
                _role(x) == "assistant"
                and id(x) not in matched_events
                and _whole_lines_within(x.raw.text or "", e.raw.text or "")
                and len(x.raw.text or "") > len(e.raw.text or "")
                for x in owner.of(*_QA_TYPES)
            ):
                continue  # T3 stored several native blocks as one message
            slot = position[id(previous)] if previous is not None and owner is home else (merged_into[n], -1)
            inserts.setdefault(slot[0], []).append((slot[1], e))

    for n, items in inserts.items():
        events = base[n].events
        for at, e in reversed(items):  # later messages first, so equal slots keep their order
            events.insert(at + 1, e)
    # A native turn id belongs to the group holding the turn's first matched message.
    claimed: set[str] = set()
    for n in sorted(matched_segments):
        fresh = [k for k in segments[n].keys if k not in claimed]
        claimed.update(fresh)
        base[merged_into[n]].keys = _union(base[merged_into[n]].keys, fresh)
    merged: list[_TurnGroup] = []
    queue = list(new_groups)
    for n, turn in enumerate(base):
        while queue and queue[0][0] <= n:
            merged.append(queue.pop(0)[1])
        merged.append(turn)
    merged.extend(g for _, g in queue)
    return merged, {id(g) for _, g in new_groups}


# ---------------------------------------------------------------------------
# Conversation level
# ---------------------------------------------------------------------------


def _check_store_isolation(one: _Batch, two: _Batch) -> bool:
    """Two native sources: ``True`` when they are the same session. Raises when they come from different stores.

    Checked for *every* pair of native sources of a conversation, not only against the primary: with a T3 projection
    in front, two sessions from different configuration roots would otherwise each be merged into it in turn.
    """
    a, b = one.batch.ref, two.batch.ref
    same = (a.adapter, a.native_id) == (b.adapter, b.native_id)
    if same and (a.store_id, a.environment) != (b.store_id, b.environment):
        raise _Held("equal native ids come from different configuration roots")
    if (
        a.adapter == b.adapter
        and a.adapter in _STORE_VERIFIED_ADAPTERS
        and (a.store_id, a.environment) != (b.store_id, b.environment)
    ):
        raise _Held("sources from different stores are never merged")
    return same


def _is_bound(primary: _Batch, other: _Batch, ids: _Ids) -> bool:
    """Whether independent evidence says both batches observe the same native session."""
    if not primary.is_t3 and not other.is_t3:
        return _check_store_isolation(primary, other)
    t3, native = (primary, other) if primary.is_t3 else (other, primary)
    harness = _HARNESS.get(native.adapter, native.adapter)
    for binding in t3.batch.provider_bindings:
        if binding.get("kind") not in (None, "provider_thread", "native_session"):
            continue
        if native.batch.ref.native_id.lower() not in _native_ids([binding]):
            continue
        driver = str(binding.get("driver") or binding.get("provider") or "").lower()
        store = binding.get("store_id") or binding.get("native_store_id")
        if driver and harness not in driver:
            continue
        if store and store != native.batch.ref.store_id:
            raise _Held("the bound native session belongs to another configuration root")
        if native.adapter in _STORE_VERIFIED_ADAPTERS:
            environment = binding.get("native_environment") or binding.get("environment")
            if not store or environment != native.batch.ref.environment:
                return False  # unverified store: never a strong binding, whatever the projection claims
        return str(binding.get("strength") or "strong") != "weak"
    if native.adapter in _STORE_VERIFIED_ADAPTERS:
        return False  # an earlier content alignment does not turn into a standing binding either
    source_key = native.batch.ref.source_key
    return any(ids.event(source_key, e.source_event_key) for e in native.batch.events)


def _inherited_turns(batch: SourceBatch) -> int:
    return len({e.turn_key for e in batch.events if e.is_inherited})


def _fork_parent(batch: SourceBatch) -> str | None:
    origin = batch.forked_from_native
    if not isinstance(origin, dict):
        return None
    for key in ("native_id", "session_id", "thread_id"):
        if isinstance(origin.get(key), str) and origin[key]:
            return origin[key].lower()
    return None


def _identities(b: _Batch) -> set[str]:
    """Every id under which a source's main conversation is known (T3 thread id and bound native sessions)."""
    out = {b.batch.ref.native_id.lower()}
    for stream in b.streams.values():
        if stream.raw.kind == "main":
            out |= stream.native_ids
    return out


def _check_declared_forks(primary: _Batch, other: _Batch, bound: bool) -> None:
    """``--fork-session``: the child declares its parent, so it is a new share however much history they share."""
    if bound:
        # A T3 thread that is itself a fork runs on a native session carrying the same declaration: one conversation.
        # Otherwise a declared parent contradicts the binding or alias, and the declaration wins.
        t3 = next((b for b in (primary, other) if b.is_t3), None)
        for b in (primary, other):
            origin = _fork_parent(b.batch)
            if b.is_t3 or origin is None or origin == b.batch.ref.native_id.lower():
                continue
            if t3 is None or t3.batch.forked_from_native is None:
                raise _Fork("session was explicitly forked from another session", _inherited_turns(b.batch), b.batch)
        return
    for child, parent in ((other, primary), (primary, other)):
        origin = _fork_parent(child.batch)
        if origin is None:
            continue
        if origin in _identities(parent):
            raise _Fork(
                "session was explicitly forked from the other source", _inherited_turns(child.batch), child.batch
            )


def _match_stream(theirs: _Stream, mine: dict[str, _Stream], aligner: _Aligner, taken: set[str]) -> _Stream | None:
    if theirs.raw.kind == "main":
        return next((s for s in mine.values() if s.raw.kind == "main"), None)
    candidates = [s for k, s in mine.items() if s.raw.kind == theirs.raw.kind and k not in taken]
    for s in candidates:
        if s.native_ids & theirs.native_ids or set(s.local_keys) & set(theirs.local_keys):
            return s

    def messages(stream: _Stream) -> list[_Event]:
        return [e for t in stream.turns for e in t.of(*_QA_TYPES)]

    by_ids = [s for s in candidates if aligner.strong_pairs(messages(s), messages(theirs))]
    if len(by_ids) == 1:
        return by_ids[0]

    def fingerprint(stream: _Stream) -> str:
        # Delegation prompts are system_notification/agent_authored, so compare every visible text.
        return normalize(
            "\n".join(e.raw.text or "" for t in stream.turns for e in t.events if e.raw.type != "tool_summary")
        )

    mark = fingerprint(theirs)
    same = [s for s in candidates if mark and fingerprint(s) == mark]
    return same[0] if len(same) == 1 else None


def _public_flags(raw: RawEvent) -> list[str]:
    flags = [f for f in raw.flags if not f.startswith("_")]
    if raw.is_inherited:
        flags.append("inherited")
    return list(dict.fromkeys(flags))


def _completeness(batches: list[SourceBatch], warnings: Counter[str]) -> Completeness:
    states = {b.completeness for b in batches}
    if "partial" in states or any(b.source_unavailable for b in batches) or warnings["events_without_stream"]:
        return "partial"
    return "unknown" if "unknown" in states else "complete"


def reconcile_batches(
    batches: list[SourceBatch], *, state: Any, conversation_id: str, hmac_secret: bytes
) -> dict[str, Any]:
    """Merge all observations of one logical conversation.

    ``events`` and ``raw_events`` are parallel lists. ``raw_events[i]`` is the local-only evidence for ``events[i]`` and
    must not leave this machine. When ``status`` is not ``"merged"`` no conversation content is returned.
    """
    counter: Counter[str] = Counter()
    warnings: list[str] = [f"{b.ref.adapter}: {w}" for b in batches for w in b.parse_warnings]
    usable = [b for b in batches if b.events or b.streams]
    surfaces = _union(*([b.surface, *(e.source_surface for e in b.events)] for b in batches))
    result: dict[str, Any] = {
        "status": "held",
        "reason": "",
        "streams": [],
        "tasks": [],
        "events": [],
        "raw_events": [],
        "attachments": [],
        "surfaces": surfaces,
        "completeness": "unknown",
        "adapter_versions": {b.ref.adapter: b.adapter_version for b in batches},
        "cwds_observed": _union(*([*b.cwds_observed, *(e.cwd or "" for e in b.events)] for b in batches)),
        "has_unverified_origin": any(b.has_unverified_origin for b in batches),
        "source_unavailable": any(b.source_unavailable for b in batches),
        "forked_from_native": None,
        "warnings": warnings,
    }

    def finish(status: str, reason: str) -> dict[str, Any]:
        result["status"], result["reason"] = status, reason
        result["completeness"] = _completeness(batches, counter) if batches else "unknown"
        warnings.extend(f"{k}: {n}" for k, n in sorted(counter.items()) if n)
        return result

    if not hmac_secret:
        return finish("held", "no local HMAC secret is available for alignment")
    if not usable:
        return finish("held", "no readable source: previously published revisions stay valid")

    # T3 is authoritative for structure and attachments, so it goes first; otherwise the richest transcript leads.
    ordered = sorted(usable, key=lambda b: (b.ref.adapter != "t3", -len(b.events), b.ref.source_key))
    ids = _Ids(state, conversation_id, hmac_secret)
    aligner = _Aligner(ids, hmac_secret)
    prepared = [_prepare(b, counter) for b in ordered]
    primary = prepared[0]
    streams: dict[str, _Stream] = dict(primary.streams)
    tasks: list[tuple[str, RawTask]] = [(primary.adapter, t) for t in primary.batch.tasks]
    attachments: list[RawAttachmentRef] = list(primary.batch.attachments)
    child_links: dict[str, str] = {_alias(primary.adapter, k): k for k in primary.streams}

    try:
        natives = [b for b in prepared if not b.is_t3]
        for n, one in enumerate(natives):
            for two in natives[n + 1 :]:
                _check_store_isolation(one, two)
        for other in prepared[1:]:
            bound = _is_bound(primary, other, ids)
            content_only = not bound and bool({primary.adapter, other.adapter} & _STORE_VERIFIED_ADAPTERS)
            _check_declared_forks(primary, other, bound)
            harness = _HARNESS.get(other.adapter) if primary.is_t3 else None
            added_turns: set[int] = set()
            taken: set[str] = set()
            for key, theirs in other.streams.items():
                mine = _match_stream(theirs, streams, aligner, taken)
                alias = _alias(other.adapter, key)
                if mine is None:
                    if theirs.raw.kind == "main":
                        raise _Held("a source has no main conversation to attach to")
                    if not theirs.turns and not theirs.raw.title:
                        continue
                    if alias in streams:  # two roots of the same adapter reuse one local key
                        raise _Held("two sources use the same stream id")
                    streams[alias] = theirs
                    child_links[alias] = alias
                    added_turns.update(id(t) for t in theirs.turns)
                    continue
                mine_key = next(k for k, s in streams.items() if s is mine)
                taken.add(mine_key)
                child_links[alias] = mine_key
                mine.local_keys = _union(mine.local_keys, theirs.local_keys)
                mine.native_ids |= theirs.native_ids
                mine.raw.title = mine.raw.title or theirs.raw.title
                mine.turns, added = _merge_turns(
                    aligner,
                    mine.turns,
                    theirs.turns,
                    bound=bound or theirs.raw.kind != "main",
                    harness=harness,
                    filter_fill=primary.is_t3 or not bound,
                    warnings=counter,
                    content_evidence_only=content_only and theirs.raw.kind == "main",
                )
                added_turns |= added

            # Only attachments of turns the primary never saw are new; for shared turns the primary already decided.
            added_events = {
                e.raw.source_event_key
                for s in streams.values()
                for t in s.turns
                if id(t) in added_turns
                for e in t.events
            }
            have_paths = {a.local_path for a in attachments if a.local_path}
            have_ids = {a.ref_id for a in attachments}
            for att in other.batch.attachments:
                if att.ref_id in have_ids or (att.local_path and att.local_path in have_paths):
                    continue
                if not primary.is_t3 or att.message_key is None or att.message_key in added_events:
                    attachments.append(att)
                    have_ids.add(att.ref_id)
                    have_paths.add(att.local_path or "")
            known_children = {
                child_links.get(_alias(a, t.child_local_stream_key)) for a, t in tasks if t.child_local_stream_key
            }
            for task in other.batch.tasks:
                child = child_links.get(_alias(other.adapter, task.child_local_stream_key or ""))
                if child is not None and child in known_children:
                    continue
                if (
                    primary.is_t3
                    and child is None
                    and not (
                        task.turn_key
                        and any(
                            _alias(other.adapter, task.turn_key) in t.keys
                            for s in streams.values()
                            for t in s.turns
                            if id(t) in added_turns
                        )
                    )
                ):
                    continue  # T3 already lists its own tasks for shared turns
                tasks.append((other.adapter, task))
    except _Held as exc:
        return finish("held", str(exc))
    except _Fork as exc:
        if exc.child is not None:
            # The declaration names the parent. It may be a session outside this call: then no source key is claimed,
            # and the caller looks the real parent up by ``native_id``.
            child, declared = exc.child, exc.child.forked_from_native or {}
            origin = _fork_parent(child)
            parent_key = next(
                (p.batch.ref.source_key for p in prepared if p.batch is not child and origin in _identities(p)), None
            )
            native_id = declared.get("native_id") or declared.get("session_id") or declared.get("thread_id")
        else:
            child = next((p.batch for p in prepared if _fork_parent(p.batch)), prepared[-1].batch)
            rival = next((p.batch for p in prepared if p.batch is not child), primary.batch)
            declared, parent_key, native_id = {}, rival.ref.source_key, rival.ref.native_id
        result["forked_from_native"] = {
            **declared,
            "harness": declared.get("harness") or child.ref.adapter,
            "native_id": native_id,
            "parent_source_key": parent_key,
            "child_source_key": child.ref.source_key,
            "common_turns": exc.common_turns,
        }
        return finish("fork_detected", str(exc))

    origins = [p.batch.forked_from_native for p in prepared if p.batch.forked_from_native]
    result["forked_from_native"] = origins[0] if origins else None
    with ids.transaction():
        _emit(result, streams, tasks, attachments, child_links, ids)
    warnings.extend(dict.fromkeys(ids.warnings))
    return finish("merged", "single_source" if len(prepared) == 1 else "merged")


def _emit(
    result: dict[str, Any],
    streams: dict[str, _Stream],
    tasks: list[tuple[str, RawTask]],
    attachments: list[RawAttachmentRef],
    child_links: dict[str, str],
    ids: _Ids,
) -> None:
    """Allocate team ids and write the public records."""
    stream_ids = {
        key: ids.stream(s.local_keys, s.raw.kind)
        for key, s in sorted(streams.items(), key=lambda kv: kv[1].raw.kind != "main")
    }
    main_id = next((stream_ids[k] for k, s in streams.items() if s.raw.kind == "main"), None)

    def stream_for(adapter: str, local_key: str | None) -> str | None:
        key = child_links.get(_alias(adapter, local_key)) if local_key else None
        return stream_ids.get(key) if key is not None else None

    event_ids: dict[tuple[str, str], str] = {}
    turn_ids: dict[tuple[str, str], str] = {}
    for key, s in streams.items():
        sid = stream_ids[key]
        ordinal = 0
        for turn in s.turns:
            tid = ids.turn(sid, turn.keys)
            for k in turn.keys:
                turn_ids[(sid, k)] = tid
            for e in turn.events:
                ordinal += 1
                eid = ids.alloc_event(e.sources, sid, tid)
                for adapter, source in zip(e.adapters, e.sources, strict=True):
                    event_ids[(adapter, source[1])] = eid
                raw = replace(e.raw, ordinal=ordinal)
                result["events"].append(
                    EventRecord(
                        event_id=eid,
                        stream_id=sid,
                        ordinal=ordinal,
                        type=raw.type,
                        turn_id=tid,
                        text=raw.text,
                        file_ref=dict(raw.file_ref) if raw.file_ref else None,
                        flags=_public_flags(raw),
                        created_at=raw.created_at or None,
                    )
                )
                result["raw_events"].append(raw)
    for key, s in streams.items():
        parent = stream_for(s.adapter, s.raw.parent_local_key)
        if s.raw.kind != "main" and parent is None:
            parent = main_id
        anchor = event_ids.get((s.adapter, s.raw.anchor_source_event_key or ""))
        result["streams"].append(
            StreamRecord(
                stream_id=stream_ids[key],
                kind=s.raw.kind,
                status=s.raw.status,
                parent_stream_id=parent if s.raw.kind != "main" else None,
                anchor_event_id=anchor,
                flags=list(s.raw.flags),
                title=s.raw.title or None,
            )
        )
    result["streams"].sort(key=lambda r: r.kind != "main")
    for adapter, task in tasks:
        parent = stream_for(adapter, task.parent_local_stream_key) or main_id
        if parent is None:
            continue
        result["tasks"].append(
            TaskRecord(
                task_id=ids.task(parent, _alias(adapter, f"task:{task.local_task_key}")),
                parent_stream_id=parent,
                turn_id=turn_ids.get((parent, _alias(adapter, task.turn_key or ""))),
                child_stream_id=stream_for(adapter, task.child_local_stream_key),
                origin=task.origin,
                status=task.status,
                title=task.title,
            )
        )
    result["attachments"] = attachments


def new_hmac_secret() -> bytes:
    """Fresh per-device secret for :func:`reconcile_batches`; store it locally with 0600 permissions, never share it."""
    return secrets.token_bytes(32)


__all__ = ["MIN_WEAK_TURNS", "native_turn_id", "new_hmac_secret", "reconcile_batches"]
