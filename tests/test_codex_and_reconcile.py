"""M04–M11: real synthetic native stores, alignment evidence, persisted event identity."""

import hashlib
import hmac
import json
import sqlite3
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import Turn, database, stamp, write_jsonl

from team_git.adapters.claude_code import ClaudeCodeAdapter
from team_git.adapters.codex import CodexAdapter
from team_git.adapters.t3 import T3ProjectionAdapter
from team_git.bundle import build_bundle
from team_git.delta import compute_delta
from team_git.models import (
    DiscoveryScope,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    RevisionManifest,
    SourceBatch,
    SourceRef,
)
from team_git.reconcile import reconcile_batches
from team_git.state import StateDB

SECRET = b"local-only-qa-alignment-material"


def turns(numbers):
    return [Turn(i, f"question {i}", f"answer {i}") for i in numbers]


def test_M04_wal_and_all_rollout_types(codex_store, workspace, monkeypatch):
    store = codex_store
    paths = store.sample(workspace)
    assert paths["compressed"].read_bytes().startswith(bytes.fromhex("28b52ffd"))
    adapter = CodexAdapter()
    assert adapter.codex_home == store.root
    with database(store.db) as db:
        db.execute("pragma wal_autocheckpoint=0")
        db.execute("UPDATE threads SET originator='Codex Desktop' WHERE rollout_path=?", (str(paths["main"]),))
        db.commit()
        db.execute("UPDATE threads SET originator='uncommitted'")
        connect = sqlite3.connect
        uris = []

        def observe(uri, /, *args, **kwargs):
            uris.append(str(uri))
            return connect(uri, *args, **kwargs)

        monkeypatch.setattr(sqlite3, "connect", observe)
        refs = {Path(r.file_path): r for r in adapter.discover(DiscoveryScope())}
        assert set(refs) == {paths[x] for x in ("main", "compressed", "archived")}
        main = refs[paths["main"]]
        assert main.originator == "Codex Desktop" and main.surface == "codex_desktop"
        assert main.cwd == str(workspace) and refs[paths["archived"]].metadata["archived"]
        for name in ("compressed", "archived"):
            batch = adapter.read_delta(refs[paths[name]], None)
            assert [e.text for e in batch.events] == [name, "reply:" + name]
        batch = adapter.read_delta(main, None)
        assert batch.git_sha == "1" * 40 and batch.cwds_observed == [str(workspace)]
        assert [s.kind for s in batch.streams] == ["main", "subagent"]
        (edge,) = batch.tasks
        assert (edge.parent_local_stream_key, edge.child_local_stream_key) == (
            main.native_id,
            batch.streams[1].local_stream_key,
        )
        assert "reply:child" in [e.text for e in batch.events] and "guardian" not in repr(batch)
        (att,) = batch.attachments
        assert att.display_name == "codex-note.txt" and Path(att.local_path).read_bytes() == b"QA_NOTE"
        assert uris and all("mode=ro" in u and "immutable=1" not in u for u in uris)
        db.rollback()


def test_M04_auto_directory_and_guardian(codex_store, sandbox):
    auto = sandbox / "Documents" / "Codex" / "2026-12-16"
    codex_store.session(str(uuid4()), auto, turns([1]), guardian=True)
    sid = str(uuid4())
    codex_store.session(sid, auto, turns([1]), originator="codex_work_desktop")
    adapter = CodexAdapter()
    scope = DiscoveryScope(allowed_roots=[str(sandbox)])
    (ref,) = adapter.discover(scope)
    assert ref.native_id == sid and ref.metadata["unattributed_reason"] == "codex_auto_directory"
    assert not ref.metadata["attributed"] and not list(adapter.discover(replace(scope, include_unattributed=False)))


@pytest.mark.parametrize("compressed", [False, True])
def test_M05_incremental_and_rewrite(codex_store, workspace, compressed):
    sid = str(uuid4())
    first = Turn(1, "question", "done", progress="working")
    path = codex_store.session(sid, workspace, [first], compressed=compressed)
    adapter = CodexAdapter()
    (ref,) = adapter.discover(DiscoveryScope())
    a = adapter.read_delta(ref, None)
    assert [e.type for e in a.events] == ["user_message", "assistant_progress", "assistant_final"]
    assert {e.provider_turn_id for e in a.events} == {first.uid(sid, "turn")}
    assert [e.provider_item_id for e in a.events] == [first.uid(sid, x) for x in ("user", "commentary", "final_answer")]
    write_jsonl(path, codex_store.records(sid, workspace, turns([2])), append=True)
    b = adapter.read_delta(ref, a.next_cursor)
    assert [e.text for e in b.events] == ["question 2", "answer 2"]
    assert not adapter.read_delta(ref, b.next_cursor).events
    generation = b.next_cursor.generation
    write_jsonl(path, codex_store.records(sid, workspace, turns([3])))
    c = adapter.read_delta(ref, b.next_cursor)
    assert c.next_cursor.generation > generation and [e.text for e in c.events] == ["question 3", "answer 3"]


def test_M05_corrupt_then_partial_line(codex_store, workspace):
    sid = str(uuid4())
    path = codex_store.session(sid, workspace, turns([1]))
    adapter = CodexAdapter()
    (ref,) = adapter.discover(DiscoveryScope())
    rows = list(codex_store.records(sid, workspace, turns([2])))
    tail = json.dumps(rows[0]).encode()
    with path.open("ab") as f:
        f.write(b"broken-record\n" + tail[:15])
    a = adapter.read_delta(ref, None)
    assert a.completeness == "partial" and "corrupt_line" in str(a.parse_warnings)
    assert "incomplete_last_line" in str(a.parse_warnings)
    with path.open("ab") as f:
        f.write(tail[15:] + b"\n")
    write_jsonl(path, rows[1:], append=True)
    b = adapter.read_delta(ref, a.next_cursor)
    assert [e.text for e in b.events] == ["question 2", "answer 2"]
    assert not adapter.read_delta(ref, b.next_cursor).events


@pytest.mark.parametrize("history", ["closed", "no_shm", "incompatible", "absent"])
def test_M09_M10_history_fallback(codex_store, workspace, history, monkeypatch):
    sid = str(uuid4())
    path = codex_store.session(sid, workspace, turns([1]))
    adapter = CodexAdapter()
    (ref,) = adapter.discover(DiscoveryScope())
    path.unlink()
    hist = codex_store.root / "thread_history_1.sqlite"
    if history != "absent":
        with database(hist) as db:
            db.execute("pragma journal_mode=wal")
            db.execute("CREATE TABLE thread_turns(thread_id,turn_id,rollout_ordinal,status)")
            if history != "incompatible":
                db.execute(
                    "CREATE TABLE thread_items(thread_id,turn_id,item_id,rollout_ordinal,created_at_ms,item_json,item_type)"
                )
                db.execute("INSERT INTO thread_turns VALUES (?,'turn',1,'completed')", (sid,))
                for i, (kind, value) in enumerate(
                    [
                        ("userMessage", {"content": [{"type": "text", "text": "history question"}]}),
                        ("agentMessage", {"text": "history answer", "phase": "final_answer"}),
                    ]
                ):
                    db.execute(
                        "INSERT INTO thread_items VALUES (?,?,?,?,?,?,?)",
                        (sid, "turn", f"msg_{i}", i, 1780000000000, json.dumps(value), kind),
                    )
        before = hist.read_bytes()
    opened = []
    connect = sqlite3.connect

    def observe(uri, /, *args, **kwargs):
        if hist.name in str(uri):
            opened.append(str(uri))
            if history == "no_shm" and "immutable=1" not in str(uri):
                raise sqlite3.OperationalError("read-only fixture without shared memory")
        return connect(uri, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", observe)
    batch = adapter.read_delta(ref, None)
    assert batch.completeness == "partial" and batch.parse_warnings
    if history != "absent":
        assert hist.read_bytes() == before and opened and all("mode=ro" in u for u in opened)
    if history in ("closed", "no_shm"):
        assert [e.text for e in batch.events] == ["history question", "history answer"]
        assert not batch.source_unavailable and "degraded" in str(batch.parse_warnings)
        if history == "no_shm":
            assert any("immutable=1" in u for u in opened)
    else:
        assert batch.source_unavailable and not batch.events


def merge(db, cid, *batches):
    return reconcile_batches(list(batches), state=db, conversation_id=cid, hmac_secret=SECRET)


def read_t3(store):
    a = T3ProjectionAdapter(store.root)
    return a.read_delta(a.ref_for_thread("local-thread"), None)


def transcript(adapter, numbers, *, strong=False):
    root = "local-thread" if adapter == "t3" else "native-session"
    ref = SourceRef(adapter, "local", "store", root)
    batch = SourceBatch(ref, streams=[RawStream(root, "main")], surface=adapter)
    if adapter == "t3":
        batch.provider_bindings = [
            dict(driver="codex", native_id="native-session", strength="strong" if strong else "weak")
        ]
    for n, t in enumerate(turns(numbers), 1):
        for role, text in [("user_message", t.question), ("assistant_final", t.answer)]:
            batch.events.append(
                RawEvent(
                    f"{adapter}-{n}-{role}",
                    root,
                    len(batch.events),
                    role,
                    turn_key=f"{adapter}-{n}",
                    text=text,
                    provider_turn_id=f"turn-{n}" if strong else None,
                    created_at=stamp(n),
                )
            )
    return batch


@pytest.mark.parametrize(
    "case", ["unique", "short", "ambiguous", "reversed", "incomplete", "different_digest", "same_digest"]
)
def test_M07_weak_unique_monotonic(team_home, case):
    a = transcript("t3", [1, 2, 1, 2] if case == "ambiguous" else [1, 2])
    b = transcript("codex", [2, 1] if case == "reversed" else [1, 2])
    if case == "short":
        b.events = b.events[:2]
    if case == "incomplete":
        b.events.pop()
    if case == "unique":
        b.events[0].text = "  question 1  "
    if case.endswith("_digest"):
        for batch, label in [(a, "a"), (b, "b")]:
            first = batch.events[0]
            digest = hashlib.sha256((label if case == "different_digest" else "same").encode()).hexdigest()
            batch.events.append(
                replace(
                    first,
                    type="attachment",
                    source_event_key="attachment-" + label,
                    text=None,
                    file_ref={"sha256": digest},
                )
            )
    with StateDB(team_home / "state.sqlite") as db:
        cid = db.create_conversation()
        r = merge(db, cid, a, b)
        if case in ("unique", "same_digest"):
            assert r["status"] == "merged", r["reason"]
            assert [e.text for e in r["events"] if e.text] == ["question 1", "answer 1", "question 2", "answer 2"]
            public = json.dumps([e.to_dict() for e in r["events"]])
            assert (
                SECRET.decode() not in public and hmac.digest(SECRET, b"user\0question 1", "sha256").hex() not in public
            )
        else:
            assert r["status"] == "held", r["reason"]
            assert not r["events"] and not db.get_conversation(cid)["share_id"]


@pytest.mark.parametrize("field", ["store_id", "environment"])
def test_M06_distinct_roots(team_home, field):
    a = transcript("codex", [1, 2], strong=True)
    b = replace(a, ref=replace(a.ref, **{field: "other"}))
    with StateDB(team_home / "state.sqlite") as db:
        assert merge(db, db.create_conversation(), a, b)["status"] == "held"


def test_M06_claude_item_only(claude_store, t3_store, workspace, team_home):
    sid = str(uuid4())
    (t,) = turns([1])
    claude_store.session(sid, workspace, [t])
    adapter = ClaudeCodeAdapter(desktop_dirs=[])
    (ref,) = adapter.discover(DiscoveryScope())
    native = adapter.read_delta(ref, None)
    item = f"msg_{t.uid(sid, 'final_answer')}:text:0"
    assert native.events[-1].provider_item_id == item
    t3_store.thread("local-thread", driver="claudeAgent")
    pid = t3_store.provider("local-thread", sid, driver="claudeAgent")
    t3_store.qa("local-thread", 1, t.question, t.answer, item_id=item, provider_id=pid)
    projection = read_t3(t3_store)
    assert projection.events[-1].provider_item_id == item
    with StateDB(team_home / "state.sqlite") as db:
        r = merge(db, db.create_conversation(), native, projection)
        assert r["status"] == "merged" and [e.text for e in r["events"]] == [t.question, t.answer], r["reason"]


def project_turn(store, pid, sid, t, **kwargs):
    store.qa(
        "local-thread",
        t.number,
        t.question,
        t.answer,
        provider_id=pid,
        turn="provider-turn:provider:codex:native-turn:" + t.uid(sid, "turn"),
        item_id=t.uid(sid, "final_answer"),
        **kwargs,
    )


def test_M06_M08_authority_and_restart(codex_store, t3_store, workspace, team_home):
    sid = str(uuid4())
    q = turns([1, 2, 3])
    t = t3_store
    t.thread("local-thread")
    pid = t.provider("local-thread", sid, first=2, last=3)
    project_turn(t, pid, sid, replace(q[1], answer="answer…"), attachments=[t.attach("primary.txt", b"QA")])
    project_turn(t, pid, sid, q[2])
    t.thread("side", parent="local-thread", sidechat=True)
    t.qa("side", 1, "sidebar", "side reply")
    path = codex_store.session(sid, workspace, q)
    codex_store.session(str(uuid4()), workspace, [Turn(1, "agent", "child reply")], parent=sid)
    internal = [
        {"type": "message", "role": "developer", "content": [{"type": "input_text", "text": "EXCLUDED_SYSTEM"}]},
        {"type": "reasoning", "text": "EXCLUDED_REASONING"},
        {"type": "function_call_output", "output": "EXCLUDED_TOOL"},
    ]
    write_jsonl(path, [{"type": "response_item", "payload": p, "timestamp": stamp(40)} for p in internal], append=True)
    a = CodexAdapter()
    (ref,) = a.discover(DiscoveryScope())
    native = a.read_delta(ref, None)
    projection = read_t3(t)
    binding = projection.provider_bindings[0]
    assert (binding["first_run_ordinal"], binding["last_run_ordinal"]) == (2, 3)
    native.attachments.append(
        RawAttachmentRef("secondary", "secondary.txt", message_key=native.events[2].source_event_key)
    )
    dbpath = team_home / "state.sqlite"
    with StateDB(dbpath) as db:
        cid = db.create_conversation()
        r = merge(db, cid, native, projection)
        assert r["status"] == "merged", r["reason"]
        assert {s.kind for s in r["streams"]} == {"main", "subagent", "sidechat"}
        main = next(s.stream_id for s in r["streams"] if s.kind == "main")
        assert [e.text for e in r["events"] if e.stream_id == main and e.text] == [
            v for t in q for v in (t.question, t.answer)
        ]
        assert {"child reply", "side reply"} <= {e.text for e in r["events"]}
        assert "EXCLUDED_" not in repr(r["events"]) and [f.display_name for f in r["attachments"]] == ["primary.txt"]
    with StateDB(dbpath) as db:
        again = merge(db, cid, projection, native)
        for key in ("events", "streams", "tasks"):
            assert again[key] == r[key]


@pytest.mark.parametrize("declared", [True, False])
def test_M09_explicit_or_mutually_exclusive(team_home, declared):
    a = transcript("t3", [1, 2], strong=True)
    b = transcript("codex", [1, 2], strong=True)
    if declared:
        b.ref = replace(b.ref, native_id="separate-session")
        b.forked_from_native = {"native_id": "local-thread"}
    else:
        b.events[-1].text = "unrelated and mutually exclusive conclusion"
    with StateDB(team_home / "state.sqlite") as db:
        r = merge(db, db.create_conversation(), a, b)
        assert r["status"] == "fork_detected" and r["forked_from_native"] and not r["events"], r["reason"]


@pytest.mark.parametrize("reverse", [False, True])
def test_M11_alternating_snapshots(codex_store, t3_store, workspace, team_home, reverse):
    schedule = (
        [("t3", 5), ("cli", 8), ("desktop", 10)] if reverse else [("cli", 2), ("desktop", 3), ("t3", 5), ("cli", 6)]
    )
    sid = str(uuid4())
    adapter = CodexAdapter()
    t = t3_store
    t.thread("local-thread")
    pid = t.provider("local-thread", sid, first=1 if reverse else 4, last=5)
    previous = None
    seen = {}
    shares = set()
    start = 0
    has_t3 = False
    with StateDB(team_home / "state.sqlite") as db:
        cid = db.create_conversation()
        for surface, end in schedule:
            if surface == "t3":
                has_t3 = True
                for row in turns(range(start + 1, end + 1)):
                    project_turn(t, pid, sid, row)
            originator = {"t3": "T3 Code", "cli": "codex_exec", "desktop": "Codex Desktop"}[surface]
            if start == 0:
                path = codex_store.session(sid, workspace, turns(range(1, end + 1)), originator=originator)
            else:
                write_jsonl(path, codex_store.records(sid, workspace, turns(range(start + 1, end + 1))), append=True)
                with database(codex_store.db) as conn:
                    conn.execute("UPDATE threads SET originator=?", (originator,))
            (ref,) = adapter.discover(DiscoveryScope())
            sources = [adapter.read_delta(ref, None)]
            if has_t3:
                sources.append(read_t3(t))
            r = merge(db, cid, *sources)
            assert r["status"] == "merged", r["reason"]
            actual = r["events"]
            assert [e.text for e in actual] == [v for q in turns(range(1, end + 1)) for v in (q.question, q.answer)]
            assert len({e.turn_id for e in actual}) == end and len({e.event_id for e in actual}) == 2 * end
            for e in actual:
                ids = (e.stream_id, e.turn_id, e.event_id)
                assert seen.setdefault(e.text, ids) == ids
            share = db.get_or_alloc_share_id(cid)
            shares.add(share)
            m = RevisionManifest("bid", share, f"r{end}", "alice", "mac", "key", stamp(end), surfaces=r["surfaces"])
            snapshot = build_bundle(m, streams=r["streams"], events=actual, tasks=r["tasks"])
            assert compute_delta(previous, snapshot).total_new_turns == end - start
            previous = snapshot
            start = end
        assert len(shares) == 1
        path.unlink()
        gone = adapter.read_delta(ref, None)
        assert merge(db, cid, gone)["source_unavailable"] and not db.is_withdrawn(share)
