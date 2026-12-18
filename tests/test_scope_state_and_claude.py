"""C01–10 and M01–03/M12–14: attribution and local workflow invariants."""

import json
from uuid import uuid4

import pytest
from fixtures import Turn, stamp

from team_git.adapters.claude_code import ClaudeCodeAdapter
from team_git.config import ConfigError, register_project
from team_git.models import AdapterCursor, DiscoveryScope, LocalConfig
from team_git.scope import check_privacy_contagion, is_auto_publishable, resolve_scope
from team_git.state import StateDB, StateError


@pytest.fixture
def cfg(team_home, workspace):
    c = LocalConfig("alice", "mac", team_home)
    register_project(
        c,
        "bid",
        allowed_roots=[str(workspace)],
        t3_project_ids=["proj"],
        enabled_at=stamp(),
        enabled_sources=["t3", "claude_code"],
    )
    return c


def test_C01_unregistered_and_legacy_history(cfg, workspace):
    def decide(pid, at):
        return resolve_scope(cfg, adapter="t3", t3_project_id=pid, cwds=[str(workspace)], created_at=at)

    assert is_auto_publishable(decide("proj", stamp()))
    for pid in ("other", None):
        d = decide(pid, stamp(1))
        assert d.project_slug is None and not is_auto_publishable(d)
    for ts in (None, stamp(-1)):
        assert not is_auto_publishable(decide("proj", ts))


def test_M12_longest_unique_and_explicit(cfg, workspace):
    path = workspace / "sub"
    path.mkdir()
    register_project(cfg, "sub", allowed_roots=[str(path)], enabled_sources=["claude_code"], enabled_at=stamp())

    def decide(**kwargs):
        return resolve_scope(cfg, adapter="claude_code", cwds=[str(path / "inner")], created_at=stamp(1), **kwargs)

    assert decide().verdict == "review"
    assert decide(follow_approved=True).project_slug == "sub"
    assert decide(explicit_project_slug="bid", follow_approved=True).project_slug == "bid"
    assert is_auto_publishable(decide(follow_approved=True))
    assert resolve_scope(cfg, adapter="codex", cwds=[str(path)], follow_approved=True).verdict == "review"
    assert not is_auto_publishable(
        resolve_scope(cfg, adapter="claude_code", cwds=[str(workspace) + "2"], follow_approved=True, created_at=stamp())
    )


@pytest.mark.parametrize("adapter", ["t3", "claude_code"])
@pytest.mark.parametrize("mid", [False, True])
def test_M13_scope_escape(cfg, workspace, adapter, mid):
    outside = str(workspace.parent / "personal")
    cwds = [str(workspace), outside, str(workspace)] if mid else [outside]
    d = resolve_scope(
        cfg,
        adapter=adapter,
        t3_project_id="proj",
        explicit_project_slug="bid" if adapter != "t3" else None,
        cwds=cwds,
        follow_approved=True,
        created_at=stamp(1),
    )
    assert d.verdict == "review" and not is_auto_publishable(d)
    assert d.reason == ("mid_session_cwd_escape" if mid else "cwd_outside_allowed_roots")


@pytest.mark.parametrize(
    "root", ["~", "~/Downloads", "~/Desktop", "~/Documents", "~/Documents/Codex/2026-12-16", "/tmp", "/", "C:/"]
)
def test_M14_forbidden_root(cfg, root):
    with pytest.raises(ConfigError):
        register_project(cfg, "bad", allowed_roots=[root])
    d = resolve_scope(cfg, adapter="codex", cwds=[root], follow_approved=True)
    assert d.project_slug is None and not is_auto_publishable(d)
    assert "no_batch_publish" in d.warnings


def queued(db, cid, after=60, **kwargs):
    return db.enqueue_publish(cid, project_slug="bid", trigger="auto", actor="t3", execute_after=stamp(after), **kwargs)


def test_V02_C02_C05_C08_C10_aliases_and_privacy(team_home):
    path = team_home / "state.sqlite"
    with StateDB(path) as db:
        cid = db.get_or_create_conversation("t3-key", adapter="t3", store_id="a", native_id="t3-native")
        db.bind_source_alias(cid, "cli-key", adapter="claude_code", store_id="b", native_id="native")
        assert db.get_conversation_for_source("cli-key") == cid
        assert len(db.list_source_aliases(cid)) == 2
        share = db.get_or_alloc_share_id(cid)
        stream = db.get_or_alloc_stream_id(cid, "t3-native", "main")
        turn = db.get_or_alloc_turn_id(cid, stream, "run-id")
        event = db.get_or_alloc_event_id(cid, "t3-key", "item-id", stream_id=stream, turn_id=turn)
        db.bind_event_alias(cid, "cli-key", "uuid", stream_id=stream, turn_id=turn, event_id=event)
        assert len({share, cid, stream, turn, event, "item-id", "t3-native", "run-id"}) == 8
        db.save_cursor(AdapterCursor("cli-key", byte_offset=90))
        assert db.get_cursor("t3-key") is None
        child = db.create_conversation(parent_conversation_id=cid)
        grand = db.create_conversation(parent_conversation_id=child)
        for subject in (cid, child, grand):
            queued(db, subject)
            assert db.upsert_triage_item(subject, subject, adapter="claude_code")
        db.update_publish_status(
            db.list_publish_queue(conversation_id=cid)[0]["request_id"], "held", held_reason="offline"
        )
        db.mark_private(cid)
    with StateDB(path) as db:
        assert db.get_cursor("cli-key").byte_offset == 90
        assert db.lookup_event_id(cid, "cli-key", "uuid") == event == db.lookup_event_id(cid, "t3-key", "item-id")
        assert db.get_conversation_by_share(share) == cid
        assert db.is_source_private("t3-key") and db.is_source_private("cli-key")
        assert not db.list_triage_items()
        assert [r["status"] for r in db.list_publish_queue()] == ["cancelled"] * 3
        for subject in (cid, child, grand, db.create_conversation(parent_conversation_id=grand)):
            assert db.is_private(subject) and queued(db, subject)["status"] == "cancelled"
            assert not db.upsert_triage_item(subject, subject, adapter="claude_code")
        target = db.create_conversation()
        db.bind_source_alias(target, "cli-key", adapter="claude_code", store_id="b", native_id="native", rebind=True)
        assert db.is_private(target)


def test_C03_C04_C05_C06_C09_C10_recheck(team_home, cfg):
    with StateDB(team_home / "state.sqlite") as db:
        cid = db.create_conversation()
        source = db.get_or_create_conversation("alias", adapter="t3", store_id="a", native_id="parent")
        assert not check_privacy_contagion(db, cid, cited_thread_ids=["parent"]).blocked
        db.mark_private(source)
        for kwargs in [
            dict(source_aliases=["alias"]),
            dict(cited_thread_ids=["parent"]),
            dict(inherited_from_thread_ids=["parent"]),
            dict(inherited_from_thread_ids=["absent"]),
            dict(adapter_restricted_refs=["cross-project"]),
            dict(adapter_unverified_origin=True),
            dict(cited_thread_ids=["missing"], unknown_cited_is_unverified=True),
        ]:
            contagion = check_privacy_contagion(db, cid, **kwargs)
            assert contagion.blocked, kwargs
            d = resolve_scope(
                cfg, adapter="t3", t3_project_id="proj", created_at=stamp(), **contagion.as_scope_kwargs()
            )
            assert d.verdict == "deny" and not d.project_slug
        assert check_privacy_contagion(db, "absent").blocked and db.is_private("absent")
        with pytest.raises(StateError):
            queued(db, "absent")
        with pytest.raises(StateError):
            db.create_conversation(parent_conversation_id="absent")


def test_C07_cooldown_undo(team_home):
    with StateDB(team_home / "state.sqlite") as db:
        cid = db.create_conversation()
        rid = queued(db, cid)["request_id"]
        assert not db.list_publish_queue(status="queued", due_before=stamp(59))
        assert queued(db, cid, 119)["request_id"] == rid
        assert not db.list_publish_queue(status="queued", due_before=stamp(60))
        assert len(db.list_publish_queue(status="queued", due_before=stamp(119))) == 1
        assert db.cancel_publish(rid)
        assert not db.list_publish_queue(status="queued", due_before=stamp(120))


def test_M01_M02_native_and_desktop(claude_store, workspace, cfg):
    sid = str(uuid4())
    outside = workspace.parent / "elsewhere"
    first = Turn(1, "first", "reply")
    second = Turn(2, "second", "done", cwd=outside, entrypoint="claude-desktop")
    path = claude_store.session(sid, workspace, [first, second])
    claude_store.session(sid, workspace, [Turn(1, "delegation", "child reply")], agent="worker")
    pointer = claude_store.pointer(sid, workspace, archived=True)
    pointer.with_name("local_copy.json").write_bytes(pointer.read_bytes())
    claude_store.pointer(str(uuid4()), workspace)
    adapter = ClaudeCodeAdapter(desktop_dirs=[claude_store.desktop.parent])
    assert adapter.config_dir == claude_store.root
    (ref,) = adapter.discover(DiscoveryScope())
    assert ref.native_id == sid and ref.metadata["desktop"]["is_archived"]
    batch = adapter.read_delta(ref, None)
    assert batch.cwds_observed == [str(workspace), str(outside)]
    assert (
        resolve_scope(
            cfg, adapter="claude_code", cwds=batch.cwds_observed, follow_approved=True, created_at=stamp()
        ).verdict
        == "review"
    )
    main = [e for e in batch.events if e.local_stream_key == sid]
    assert [e.text for e in main] == ["first", "reply", "second", "done"]
    assert [e.source_surface for e in main] == ["claude_cli"] * 2 + ["claude_desktop"] * 2
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    parents = next(b["parents"] for b in batch.provider_bindings if b["kind"] == "event_parents")
    assert all(parents[row["uuid"]] == row["parentUuid"] for row in rows)
    (child,) = [s for s in batch.streams if s.kind == "subagent"]
    assert child.parent_local_key == sid and child.provider_refs[0]["native_id"] == "worker"
    assert [e.text for e in batch.events if e.local_stream_key == child.local_stream_key] == [
        "delegation",
        "child reply",
    ]
    assert not adapter.read_delta(ref, batch.next_cursor).events
    path.unlink()
    assert adapter.read_delta(ref, batch.next_cursor).source_unavailable


def test_M03_fork_ancestry(claude_store, workspace):
    parent, child = str(uuid4()), str(uuid4())
    original = Turn(1, "old", "original")
    origin = {"sessionId": parent, "messageUuid": original.uid(parent)}
    claude_store.session(child, workspace, [original], forked_from=origin)
    claude_store.session(child, workspace, [Turn(2, "new", "fresh")], append=True)
    adapter = ClaudeCodeAdapter(desktop_dirs=[])
    (ref,) = adapter.discover(DiscoveryScope())
    batch = adapter.read_delta(ref, None)
    assert batch.forked_from_native["native_id"] == parent
    assert batch.forked_from_native["message_uuid"] == origin["messageUuid"]
    assert [e.text for e in batch.events if not e.is_inherited] == ["new", "fresh"]
