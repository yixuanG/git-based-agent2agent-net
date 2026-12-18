"""v1.3: registering a project shares nothing. Every T3 thread is locked until the user unlocks or pushes it.

Real SQLite stores, device keys and a local bare remote; the clock and the T3 database are synthetic.
"""

import inspect
import json
import os
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fixtures import ClaudeStore, Turn, database, from_t3, git, png, stamp
from test_cli_mcp_export_scheduler import invoke as invoke
from test_e2e_service_and_10priv1pub import devices as devices
from test_e2e_service_and_10priv1pub import disconnected, publish, reachable, unlock

from team_git import mcp_server, service, thread_status
from team_git.adapters.t3 import T3ProjectionAdapter
from team_git.config import load_config, register_project, save_config
from team_git.git_sync import plumbing
from team_git.models import LocalConfig
from team_git.scope import independent_roots, resolve_scope
from team_git.search import TeamSearchIndex
from team_git.security import gate
from team_git.service import MCP_APPROVAL, TeamGitService
from team_git.state import _SCHEMA, STATE_SCHEMA_VERSION, StateDB, StateError

PAYLOAD = {
    "thread_id",
    "share_state",
    "registered",
    "project_slug",
    "auto_sync",
    "auto_publish",
    "generation",
    "has_published",
    "previously_shared",
    "has_inherited_history",
    "locked_root_count",
    "root_unlocked",
    "reason",
    "pending",
    "project_candidate",
}


def say(device, tid, text, *, wait=5):
    """One more message, written at the current time of the test clock."""
    device.clock.tick(wait)
    n = device.clock.seconds
    device.t3.message(tid, n, "user", text, at=stamp(n))
    return stamp(n)


def status(device, tid):
    data = thread_status.thread_status(device.service.config, tid)
    assert set(data) == PAYLOAD
    return data


def grant(device, tid):
    with from_t3(device.service) as s:
        return s.state.get_thread_grant(s.adapter("t3").source_key_for(tid))


def push(device, tid, **kwargs):
    """``stage --thread`` from the T3 extension, which always passes ``--include-t3``."""
    device.clock.tick()
    with from_t3(device.service) as s:
        return s.stage(f"thread:{tid}", now=True, **{"actor": "t3x", **kwargs})


def auto(device, tid, **kwargs):
    return push(device, tid, trigger="auto", **kwargs)


def sync_all(device):
    for _ in range(3):
        device.service.sync()
        device.clock.tick(4 * 3600)


def shared(device):
    return reachable(device.remote) if git(device.remote, "for-each-ref", "refs/heads/members") else b""


def same_session(device, *tids, sid="native-1"):
    """T3 threads resumed from one native session belong to one conversation."""
    for tid in tids:
        device.t3.provider(tid, sid)
    cids = {device.service.resolve_conversation(f"thread:{tid}") for tid in tids}
    assert len(cids) == 1
    return cids.pop()


# ------------------------------------------------------------------------------------------------ locked by default


def test_registering_shares_nothing(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "FIRST")
    data = status(a, "t")  # nobody has touched the thread yet
    assert data["share_state"] == "locked" and data["registered"] and data["project_slug"] == "bid"
    assert (data["generation"], data["auto_sync"], data["auto_publish"], data["reason"]) == (0, False, True, None)
    say(a, "t", "SECOND")
    for kwargs in ({"now": True}, {"now": False}):
        r = s.stage("thread:t", trigger="turn", actor="t3x", **kwargs)
        assert (r.status, r.error_code) == ("held", "thread_locked")
        assert r.data["thread_status"]["share_state"] == "locked"
    sync_all(a)
    assert shared(a) == b"" and not s.queue_status().data["items"]
    # The mode alone is not consent: an older version (or a stray write) cannot open a locked thread.
    s.state.set_publish_mode(s.resolve_conversation("thread:t"), "follow")
    assert auto(a, "t").error_code == "thread_locked"
    sync_all(a)
    assert shared(a) == b""


@pytest.mark.parametrize("trigger", ["something", "triage_approve", "cooldown"])
def test_only_the_manual_trigger_is_an_explicit_push(devices, trigger):
    a, _ = devices
    a.conversation("t", "text")
    assert push(a, "t", trigger=trigger).error_code == "thread_locked"
    assert a.service.stage("thread:t", now=True, actor="scheduler").error_code == "thread_locked"
    assert shared(a) == b""


def test_thread_older_than_the_registration(devices):
    """The reported bug (``before_enabled_at`` on a manual push) and C01 (a new turn made an old thread "new")."""
    a, _ = devices
    s = a.service
    a.conversation("old", "OLD-HISTORY")
    s.register("bid", enabled_at=stamp(500), replace=True)
    say(a, "old", "NEW-TURN")
    cid = s.resolve_conversation("thread:old")
    refs = s._source_refs(cid)
    assert refs[0].updated_at > stamp(500)
    assert s._scope(cid, refs).reason == "before_enabled_at"
    assert s._scope(cid, refs, explicit=True).verdict == "allow"
    assert auto(a, "old").status == "held"
    sync_all(a)
    assert shared(a) == b""
    assert status(a, "old")["share_state"] == "locked"  # its age is no obstacle for the user
    r = push(a, "old", actor="cli")
    assert r.status == "published" and r.data["pushed"], r
    assert s.unlock_thread("thread:old").data["changed"]
    say(a, "old", "AFTER-UNLOCK")
    assert auto(a, "old").status == "published"
    assert b"AFTER-UNLOCK" in shared(a)


def test_history_approval_lifts_nothing_but_the_age(tmp_path, workspace):
    cfg = LocalConfig("alice", "mac", tmp_path)
    register_project(cfg, "bid", allowed_roots=[str(workspace)], t3_project_ids=["proj"], enabled_at=stamp())

    def decide(**kwargs):
        base = {"adapter": "t3", "t3_project_id": "proj", "cwds": [str(workspace)], "created_at": stamp(-5)}
        return resolve_scope(cfg, history_approved=True, **{**base, **kwargs}).reason

    assert decide() == "matched_by_t3_project_id"
    assert decide(created_at=None) == "change_time_unknown"
    assert decide(t3_project_id="other") == "unregistered_t3_project"
    assert decide(is_private=True) == "private"
    assert decide(has_unverified_origin=True) == "unverified_origin"
    assert decide(cwds=["/tmp"]).startswith("forbidden_root")
    assert decide(cwds=[str(workspace.parent / "other")]) == "cwd_outside_allowed_roots"


# --------------------------------------------------------------------------------------------------------- register


def test_register_replace_keeps_what_is_not_mentioned(devices, invoke, monkeypatch):
    a, _ = devices
    s = a.service
    repo = a.cwd.parent / "repo"
    full = {
        "enabled_at": "2021-02-03T04:05:06Z",
        "auto_publish": False,
        "cooldown_seconds": 17,
        "binary_policy": "auto",
        "enabled_sources": ["t3", "codex"],
        "trusted_repositories": {"code": str(repo)},
        "tracked_files": ["a.md"],
        "forbidden_terms": ["secretword"],
    }
    s.register("bid", replace=True, **full)
    config = ["--config", s.data_dir / "config.toml"]

    def project():
        return load_config(s.data_dir / "config.toml", environ={}).get_project("bid")

    invoke(*config, "register", "bid", "--replace")
    p = project()
    assert {k: getattr(p, k) for k in full} == full
    assert p.allowed_roots == [str(a.cwd)] and p.t3_project_ids == ["proj"]
    invoke(*config, "register", "bid", "--replace", "--auto", "--cooldown", "30")
    p = project()
    assert p.auto_publish and p.cooldown_seconds == 30 and p.enabled_at == full["enabled_at"]
    invoke(*config, "register", "bid", "--replace", "--no-auto", "--track", "b.md")
    p = project()
    assert not p.auto_publish and p.tracked_files == ["b.md"] and p.binary_policy == "auto"
    # New registrations get the defaults.
    fresh = register_project(LocalConfig("x", "y", Path("z")), "new", t3_project_ids=["p"])
    assert (fresh.auto_publish, fresh.cooldown_seconds, fresh.binary_policy) == (True, 60, "confirm")
    assert fresh.enabled_sources == ["t3"] and fresh.enabled_at
    assert register_project(LocalConfig("x", "y", Path("z")), "new", t3_project_ids=["p"], replace=True).enabled_at


def test_consent_belongs_to_one_registration(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    unlock(a, "t")
    s.register("bid", replace=True)  # an update without a new boundary keeps it
    assert status(a, "t")["share_state"] == "unlocked"
    r = s.unregister("bid")
    assert r.data["locked_threads"] == 1
    g = grant(a, "t")
    assert (g["active"], g["generation"], g["revoked_generation"]) == (0, 2, 2)
    s.register("bid", t3_project_ids=["proj"], allowed_roots=[str(a.cwd)], enabled_at="2020-01-01T00:00:00Z")
    assert status(a, "t")["share_state"] == "locked"
    unlock(a, "t")
    s.register("bid", enabled_at="2020-01-02T00:00:00Z", replace=True)
    assert status(a, "t")["share_state"] == "locked" and auto(a, "t").error_code == "thread_locked"


def test_unregister_locks_before_the_configuration_changes(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "text")
    unlock(a, "t")

    def crash(self):
        raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(TeamGitService, "save", crash)
        with pytest.raises(KeyboardInterrupt):
            a.service.unregister("bid")
    a.restart()
    assert a.service.config.get_project("bid") and status(a, "t")["share_state"] == "locked"


# --------------------------------------------------------------------------------------------------- unlock, baseline


def test_unlock_is_a_permission_for_what_comes_next(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "HISTORY")
    r = s.unlock_thread("thread:t")
    assert r.status == "ok" and r.data["changed"]
    data = r.data["thread_status"]
    assert set(data) == PAYLOAD and data["share_state"] == "unlocked" and data["auto_sync"] and data["generation"] == 1
    assert data == status(a, "t")
    g = grant(a, "t")
    assert g["baseline_at"] == stamp(a.clock.seconds) and g["granted_via"] == "unlock"
    sync_all(a)
    assert auto(a, "t").error_code == "no_new_content"
    with database(a.t3.db) as db:  # a rename touches the thread, not its content
        db.execute("UPDATE orchestration_v2_projection_threads SET title='renamed', updated_at=?", (stamp(99_000),))
    a.clock.tick(99_000)
    assert auto(a, "t").error_code == "no_new_content"
    sync_all(a)
    assert shared(a) == b"" and not s.queue_status().data["items"]
    say(a, "t", "NEXT-TURN")
    sync_all(a)
    assert b"NEXT-TURN" in shared(a) and b"HISTORY" in shared(a)
    again = s.unlock_thread("thread:t")  # no new baseline that could swallow content still waiting
    assert not again.data["changed"] and grant(a, "t")["generation"] == 1


def test_unlock_without_automatic_publishing(devices):
    a, _ = devices
    a.service.register("bid", auto_publish=False, replace=True)
    a.conversation("t", "text")
    unlock(a, "t")
    data = status(a, "t")
    assert data["share_state"] == "unlocked" and not data["auto_sync"] and not data["auto_publish"]
    assert auto(a, "t").error_code == "not_auto_publishable"


def test_baseline_is_the_last_published_message(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "first")
    last = say(a, "t", "second")
    a.clock.tick(500)
    scan = gate.run_pre_push_gitleaks

    def turn_ends_meanwhile(*args, **kwargs):
        say(a, "t", "MID-PUSH", wait=1)
        return scan(*args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(gate, "run_pre_push_gitleaks", turn_ends_meanwhile)
        assert push(a, "t", unlock=True).status == "published"
    assert grant(a, "t")["baseline_at"] == last and b"MID-PUSH" not in shared(a)
    r = auto(a, "t")
    assert r.status == "published" and r.data["pushed"] and b"MID-PUSH" in shared(a)
    assert auto(a, "t").error_code == "no_new_content"


@pytest.mark.parametrize("state", ["unregistered", "private", "missing", "deleted", "paused", "forbidden"])
def test_unlock_refusals(devices, state):
    a, _ = devices
    s = a.service
    if state in ("unregistered", "forbidden"):
        a.t3.project(a.cwd.parent / "elsewhere" if state == "unregistered" else Path.home(), "elsewhere")
    if state == "forbidden":
        s.config.get_project("bid").t3_project_ids.append("elsewhere")
    if state != "missing":
        project = "elsewhere" if state in ("unregistered", "forbidden") else "proj"
        a.conversation("t", "text", project=project, deleted=state == "deleted")
    if state == "private":
        assert s.mark_private("thread:t").data["thread_status"]["share_state"] == "private"
    if state == "paused":
        s.state.set_publish_mode(s.resolve_conversation("thread:t"), "paused")
    r = s.unlock_thread("thread:t")
    before = status(a, "t")
    expected = {
        "unregistered": ("held", "unregistered_t3_project", "blocked"),
        "private": ("held", "conversation_private", "private"),
        "missing": ("error", "conversation_not_found", "blocked"),
        "deleted": ("error", "thread_not_found", "blocked"),
        "paused": ("held", "paused", "blocked"),
        "forbidden": ("held", "forbidden_root", "blocked"),
    }[state]
    assert (r.status, r.error_code, before["share_state"]) == expected
    assert not (grant(a, "t") or {}).get("active")
    if r.status == "held":
        assert r.data["thread_status"] == before and before["reason"] == r.error_code
    else:
        assert before["reason"] == "thread_not_found"
    candidate = before["project_candidate"]
    assert bool(candidate) == (state == "unregistered")
    if candidate:
        assert candidate["t3_project_id"] == "elsewhere" and candidate["name"] and candidate["suggested_slug"]
        assert candidate["workspace_root"] == str(a.cwd.parent / "elsewhere") and candidate["can_register"]
        assert not before["registered"] and before["project_slug"] is None


# ---------------------------------------------------------------------------------------------------- push and --unlock


def test_push_unlocks_only_when_asked(devices, invoke, monkeypatch):
    a, _ = devices
    monkeypatch.setenv("T3_DATA_DIR", str(a.t3.root))
    a.conversation("t", "text")
    config = ["--config", a.service.data_dir / "config.toml"]
    now = [*config, "stage", "--thread", "t", "--now"]
    r = invoke(*now, "--actor", "cli", status="published")["data"]
    assert (r["pushed"], r["unchanged"], r["has_remote"]) == (True, False, True)
    assert r["thread_status"]["share_state"] == "locked" and r["thread_status"]["has_published"]
    assert grant(a, "t") is None
    r = invoke(*now, "--turns", "1", "--unlock", status="published")["data"]  # a selection is never lasting consent
    assert r["thread_status"]["share_state"] == "locked" and grant(a, "t") is None
    # Nothing new to send, but the team verifiably has it: that is enough to unlock.
    r = invoke(*now, "--trigger", "manual", "--actor", "t3x", "--unlock", status="published")["data"]
    assert r["unchanged"] and r["thread_status"]["share_state"] == "unlocked" and r["thread_status"]["auto_sync"]
    assert grant(a, "t")["granted_via"] == "push" and grant(a, "t")["baseline_at"] == stamp(12)
    assert invoke(*config, "thread-status", "--thread", "t")["data"] == r["thread_status"]
    locked = invoke(*config, "lock", "--thread", "t")["data"]
    assert locked["changed"] and locked["thread_status"]["share_state"] == "locked"
    assert invoke(*config, "unlock", "--thread", "t", "--via", "resume")["data"]["changed"]
    assert grant(a, "t")["granted_via"] == "resume"


def test_automation_never_unlocks(devices):
    a, _ = devices
    a.conversation("t", "text")
    assert auto(a, "t", unlock=True).error_code == "thread_locked"
    assert a.service.stage("thread:t", actor="mcp", unlock=True).error_code == MCP_APPROVAL
    assert grant(a, "t") is None


def picture(device, tid):
    path = png(device.cwd / "p.png")
    device.t3.thread(tid)
    upload = device.t3.attach("p.png", path.read_bytes(), "image/png")
    device.t3.qa(tid, 1, "look", "ok", attachments=[upload])


@pytest.mark.parametrize("unlocking", [True, False])
def test_confirming_a_file_keeps_the_original_intent(devices, unlocking):
    a, _ = devices
    picture(a, "t")
    held = push(a, "t", unlock=unlocking)
    assert held.error_code == "confirm_required" and grant(a, "t") is None
    files = held.data["pending_confirm_files"]
    r = push(a, "t", request_id=held.request_id, confirmed_binary_paths=files, unlock=not unlocking)
    assert r.status == "published", r
    assert r.data["thread_status"]["share_state"] == ("unlocked" if unlocking else "locked")


def test_confirming_an_automatic_hold_never_unlocks(devices):
    a, _ = devices
    picture(a, "t")
    unlock(a, "t")
    held = auto(a, "t")
    assert held.error_code == "confirm_required"
    files = held.data["pending_confirm_files"]
    with a.service.state.transaction() as c:  # consent expired without a lock, e.g. the project was registered anew
        c.execute("UPDATE thread_grants SET binding_epoch='earlier'")
    r = push(a, "t", request_id=held.request_id, confirmed_binary_paths=files, unlock=True)
    assert r.status == "published" and r.data["thread_status"]["share_state"] == "locked"


@pytest.mark.parametrize("replay", ["confirm", "crashed"])
def test_repeating_a_request_never_sends_what_was_written_after_it(devices, monkeypatch, replay):
    a, _ = devices
    s = a.service
    picture(a, "t")
    if replay == "confirm":
        first = push(a, "t", unlock=True)
        assert first.error_code == "confirm_required"
        again = {"request_id": first.request_id, "confirmed_binary_paths": first.data["pending_confirm_files"]}
    else:  # the process died while it was sending
        again = {"request_id": "rq-crashed", "confirmed_binary_paths": ["p.png"]}
        with monkeypatch.context() as m:
            m.setattr(TeamGitService, "_publish_locked", lambda *_a, **_k: (_ for _ in ()).throw(KeyboardInterrupt))
            with pytest.raises(KeyboardInterrupt):
                push(a, "t", unlock=True, **again)
        assert s.state.get_publish_request("rq-crashed")["status"] == "pending"
    boundary = s.state.get_sync_status(f"request_meta:{again['request_id']}")["content_until"]
    say(a, "t", "WRITTEN-LATER")
    r = push(a, "t", **again)
    assert (r.status, r.error_code) == ("held", "content_changed_since_request"), r
    assert s.state.get_sync_status(f"request_meta:{again['request_id']}")["content_until"] == boundary
    assert shared(a) == b"" and r.data["thread_status"]["share_state"] == "locked"
    r = push(a, "t", **again)  # insisting does not move the boundary either
    assert r.error_code == "content_changed_since_request" and shared(a) == b""
    fresh = push(a, "t", confirmed_binary_paths=["p.png"])  # a new push is about what is there now
    if fresh.error_code == "confirm_required":
        files = fresh.data["pending_confirm_files"]
        fresh = push(a, "t", request_id=fresh.request_id, confirmed_binary_paths=files)
    assert fresh.status == "published" and b"WRITTEN-LATER" in shared(a)


def edit_last_message(device, tid, text):
    """The answer of the last ``qa`` changes; its id and its time stay."""
    table = "orchestration_v2_projection_messages"
    with database(device.t3.db) as db:
        mid, payload = db.execute(
            f"SELECT message_id, payload_json FROM {table} WHERE thread_id=? ORDER BY created_at DESC LIMIT 1", (tid,)
        ).fetchone()
        db.execute(
            f"UPDATE {table} SET payload_json=? WHERE message_id=?",
            (json.dumps({**json.loads(payload), "text": text}), mid),
        )


@pytest.mark.parametrize("change", [None, "message", "edit"])
@pytest.mark.parametrize("replay", ["confirm", "crashed", "offline", "held_automatic"])
def test_a_repeated_request_is_bound_to_its_messages_not_to_their_time(devices, monkeypatch, replay, change):
    """Two messages can carry the same timestamp, and a message can change without getting a new one."""
    a, _ = devices
    s = a.service
    again, via_queue = {}, replay == "offline"
    if via_queue:
        a.conversation("t", "SEEN")
    else:
        picture(a, "t")
    if replay == "confirm":
        first = push(a, "t", unlock=True)
    elif replay == "held_automatic":
        unlock(a, "t")
        first = auto(a, "t")
        with s.state.transaction() as c:  # consent expired without a lock, e.g. the project was registered anew
            c.execute("UPDATE thread_grants SET binding_epoch='earlier'")
    elif replay == "crashed":
        again = {"request_id": "rq-crashed", "confirmed_binary_paths": ["p.png"]}
        with monkeypatch.context() as m:
            m.setattr(TeamGitService, "_publish_locked", lambda *_a, **_k: (_ for _ in ()).throw(KeyboardInterrupt))
            with pytest.raises(KeyboardInterrupt):
                push(a, "t", **again)
    else:
        with disconnected(a):
            assert push(a, "t").status == "queued"
    if replay in ("confirm", "held_automatic"):
        assert first.error_code == "confirm_required"
        again = {"request_id": first.request_id, "confirmed_binary_paths": first.data["pending_confirm_files"]}
    if change == "message":
        a.t3.message("t", 77, "user", "WRITTEN-LATER", at=stamp(12))  # like the last one
    elif change == "edit":
        edit_last_message(a, "t", "WRITTEN-LATER")
    if via_queue:
        a.clock.tick(1000)
        (done,) = s.process_due().data["processed"]
        outcome = done["status"], done["error_code"]
    else:
        r = push(a, "t", **again)
        if replay == "crashed" and r.error_code == "confirm_required":  # it died before it could ask about the file
            assert change is None
            r = push(a, "t", **{**again, "confirmed_binary_paths": r.data["pending_confirm_files"]})
        outcome = r.status, r.error_code
    if change is None:
        assert outcome == ("published", None) and shared(a)
    else:
        assert outcome == ("held", "content_changed_since_request") and b"WRITTEN-LATER" not in shared(a)


def test_a_selection_is_only_bound_to_the_selected_messages(devices):
    a, _ = devices
    a.t3.thread("t")
    a.t3.qa("t", 1, "SELECTED", "x")
    a.t3.qa("t", 2, "NOT-SELECTED", "y")
    with disconnected(a):
        assert push(a, "t", turn_range="1").status == "queued"
    edit_last_message(a, "t", "EDITED-BUT-NOT-SELECTED")
    a.clock.tick(1000)
    assert [x["status"] for x in a.service.process_due().data["processed"]] == ["published"]
    assert b"SELECTED" in shared(a) and b"NOT-SELECTED" not in shared(a)


def test_repeating_a_request_on_an_unlocked_thread(devices):
    """Later content may travel along only if the thread would have sent it by itself."""
    a, _ = devices
    s = a.service
    picture(a, "t")
    held = push(a, "t")
    say(a, "t", "BEFORE-UNLOCK")
    s.unlock_thread("thread:t")  # a permission for what comes next
    again = {"request_id": held.request_id, "confirmed_binary_paths": held.data["pending_confirm_files"]}
    assert push(a, "t", **again).error_code == "content_changed_since_request"
    s.register("bid", auto_publish=False, replace=True)
    say(a, "t", "AFTER-UNLOCK")
    assert push(a, "t", **again).error_code == "content_changed_since_request" and shared(a) == b""
    s.register("bid", auto_publish=True, replace=True)
    assert push(a, "t", **again).status == "published" and b"AFTER-UNLOCK" in shared(a)


def test_confirming_a_request_of_an_older_version_keeps_its_age(devices):
    """v1.2 did not record the boundary: the time of the request stands in for it."""
    a, _ = devices
    s = a.service
    picture(a, "t")
    held = push(a, "t")
    key = f"request_meta:{held.request_id}"
    meta = s.state.get_sync_status(key)
    s.state.set_sync_status(key, {k: meta[k] for k in ("turn_range", "confirmed_binary_paths")})
    with s.state.transaction() as c:
        c.execute("UPDATE publish_queue SET created_at=?", (stamp(a.clock.seconds),))
    say(a, "t", "WRITTEN-LATER")
    r = push(a, "t", request_id=held.request_id, confirmed_binary_paths=held.data["pending_confirm_files"])
    assert r.error_code == "content_changed_since_request" and shared(a) == b""


def test_approving_what_a_model_asked_for_is_a_request_of_its_own(devices):
    a, _ = devices
    a.conversation("t", "text")
    asked = a.service.stage("thread:t", actor="mcp")
    say(a, "t", "SEEN-BY-THE-USER")
    assert push(a, "t", request_id=asked.request_id).status == "published"
    assert b"SEEN-BY-THE-USER" in shared(a)


def test_expect_generation(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    unlock(a, "t")
    armed = grant(a, "t")["generation"]
    s.lock_thread("thread:t")
    unlock(a, "t")
    assert auto(a, "t", expect_generation=armed).error_code == "grant_stale"
    stale = push(a, "t", expect_generation=armed)  # an explicit push is stopped by a lock as well
    assert stale.error_code == "grant_stale" and stale.data["thread_status"]["share_state"] == "unlocked"
    assert shared(a) == b""
    assert push(a, "t", expect_generation=grant(a, "t")["revoked_generation"]).status == "published"
    say(a, "t", "more")
    assert auto(a, "t", expect_generation=grant(a, "t")["generation"]).status == "published"


@pytest.mark.parametrize("trigger", ["manual", "auto"])
def test_expected_generation_is_checked_again_before_sending(devices, monkeypatch, trigger):
    a, _ = devices
    a.conversation("t", "SECRET-TEXT")
    unlock(a, "t")

    def relocked(*_args, **_kwargs):
        with TeamGitService(a.service.config, clock=a.clock, env_secrets={}) as other:
            other.lock_thread("thread:t")
            other.unlock_thread("thread:t")
        return True, []

    monkeypatch.setattr(gate, "run_pre_push_gitleaks", relocked)
    r = push(a, "t", trigger=trigger, expect_generation=grant(a, "t")["generation"])
    assert (r.status, r.error_code) == ("held", "grant_stale") and shared(a) == b""


# -------------------------------------------------------------------------------------------------- offline and retries


@pytest.mark.parametrize("changed", [False, True])
def test_offline_push_sends_only_what_the_user_saw(devices, changed):
    a, _ = devices
    s = a.service
    a.conversation("t", "SEEN")
    with disconnected(a):
        r = push(a, "t", unlock=True)
        assert (r.status, r.error_code, r.data["pushed"], r.data["has_remote"]) == (
            "queued",
            "push_failed",
            False,
            True,
        )
        data = r.data["thread_status"]
        assert data["share_state"] == "locked"  # not before the team really has it
        assert data["pending"]["kind"] == "retry" and data["pending"]["request_id"] == r.request_id
        assert data["pending"]["execute_after"]
    if changed:
        say(a, "t", "WRITTEN-LATER")
    a.clock.tick(1000)
    (done,) = s.process_due().data["processed"]
    if changed:
        assert (done["status"], done["error_code"]) == ("held", "content_changed_since_request")
        assert shared(a) == b"" and status(a, "t")["share_state"] == "locked"
    else:
        assert done["status"] == "published" and status(a, "t")["share_state"] == "unlocked"


def test_offline_selection_survives_later_turns(devices):
    a, _ = devices
    a.t3.thread("t")
    a.t3.qa("t", 1, "SELECTED", "x")
    a.t3.qa("t", 2, "NOT-SELECTED", "y")
    with disconnected(a):
        assert push(a, "t", turn_range="1").status == "queued"
    say(a, "t", "WRITTEN-LATER")
    a.clock.tick(1000)
    assert [x["status"] for x in a.service.process_due().data["processed"]] == ["published"]
    sent = shared(a)
    assert b"SELECTED" in sent and b"NOT-SELECTED" not in sent and b"WRITTEN-LATER" not in sent


def test_unchanged_push_unlocks_only_once_the_remote_answers(devices):
    a, _ = devices
    a.conversation("t", "text")
    publish(a, "t")
    with disconnected(a):
        assert push(a, "t", unlock=True).status == "queued" and grant(a, "t") is None
    a.clock.tick(1000)
    (done,) = a.service.process_due().data["processed"]
    assert done["status"] == "published" and status(a, "t")["share_state"] == "unlocked"
    assert git(a.remote, "rev-list", "--count", a.service.branch) == "1"


def test_a_successful_push_settles_its_own_retry(devices):
    a, _ = devices
    a.conversation("t", "text")
    with disconnected(a):
        push(a, "t")
    assert push(a, "t").status == "published"
    assert status(a, "t")["pending"] is None


def test_a_waiting_request_is_bound_to_the_bytes_of_its_files(devices):
    """Not on the branch yet: the remote was unreachable when the user pushed."""
    a, _ = devices
    f = a.t3.attach("notes.txt", b"CONSENTEDFILE")
    a.t3.thread("t")
    a.t3.qa("t", 1, "look", "ok", attachments=[f])
    with disconnected(a):
        assert push(a, "t").status == "queued"
    (a.t3.attachments / (f["id"] + ".txt")).write_bytes(b"NEWUNSEENFILE")
    sync_all(a)
    cid = a.service.resolve_conversation("thread:t")
    held = [i["held_reason"] for i in a.service.state.list_publish_queue(conversation_id=cid, status="held")]
    assert shared(a) == b"" and held == ["content_changed_since_request"]


# ------------------------------------------------------------------------------------------------- held by a file

PASSWORD = 'db = connect(user="qa", password="Zk9-fixture-Only!42")\n'


def test_a_held_conversation_names_its_files(devices):
    a, _ = devices
    a.t3.thread("t")
    files = [a.t3.attach("call-13800138000.txt", b"x"), a.t3.attach("notes.txt", PASSWORD.encode())]
    a.t3.qa("t", 1, "look", "ok", attachments=files)
    r = push(a, "t")
    assert (r.status, r.error_code) == ("held", "gate_held")
    assert r.data["blocked_files"] == [
        {"path": "attachments/call-13800138000.txt", "code": "NAME_HIGH_RISK"},
        {"path": "attachments/notes.txt", "code": "ATTACHMENT_HIGH_RISK"},
    ]
    assert "13800138000" not in json.dumps(r.data["issues"]) and shared(a) == b""


def test_an_ignore_rule_lets_the_thread_go_without_the_file(devices):
    """Reported case: agents edit test fixtures full of fake secrets, and the whole thread could never be pushed."""
    a, _ = devices
    a.t3.thread("t")
    a.t3.qa("t", 1, "TALK", "ok")
    fixture = a.cwd / "tests" / "fixture.py"
    fixture.parent.mkdir()
    fixture.write_text(PASSWORD, encoding="utf-8")
    a.change("t", 1, fixture)
    r = push(a, "t")
    assert (r.status, r.error_code) == ("held", "gate_held") and shared(a) == b""
    assert r.data["blocked_files"] == [{"path": "tests/fixture.py", "code": "ATTACHMENT_HIGH_RISK"}]
    (a.cwd / ".teamshareignore").write_text("tests/\n", encoding="utf-8")
    r = push(a, "t")
    assert r.status == "published" and r.data["pushed"], r
    assert b"TALK" in shared(a) and b"Zk9-fixture" not in shared(a) and b"fixture.py" not in shared(a)


# ---------------------------------------------------------------------------------------------------- stop in flight


@pytest.mark.parametrize("moment", ["final_scan", "committed"])
@pytest.mark.parametrize("stop", ["cancel", "lock", "lock_unlock", "private", "unregister"])
def test_stopping_a_running_push(devices, monkeypatch, moment, stop):
    a, _ = devices
    a.conversation("t", "SECRET-TEXT")
    results = []

    def act():
        seen = status(a, "t")["pending"]
        assert seen["kind"] == "publishing" and seen["execute_after"] is None
        with TeamGitService(load_config(a.service.config_path, environ={}), clock=a.clock, env_secrets={}) as other:
            if stop == "cancel":
                results.append(other.cancel_queued("thread:t").data["cancelled"])
            elif stop == "private":
                results.append(other.mark_private("thread:t").data["cancelled_queue_items"])
            elif stop == "unregister":
                results.append(other.unregister("bid").data["cancelled_queued"])
            else:
                results.append(other.lock_thread("thread:t").data["cancelled"])
                if stop == "lock_unlock":
                    other.unlock_thread("thread:t")

    if moment == "final_scan":
        monkeypatch.setattr(gate, "run_pre_push_gitleaks", lambda *_a, **_k: (act(), (True, []))[1])
    else:
        commit = plumbing.commit_revision_to_bare_repo
        monkeypatch.setattr(plumbing, "commit_revision_to_bare_repo", lambda *x, **k: (commit(*x, **k), act())[0])
    r = push(a, "t", unlock=True)
    assert r.status == "held" and results == [1], r
    assert r.error_code == {"cancel": "cancelled", "private": "private", "unregister": "cancelled"}.get(
        stop, "thread_locked"
    )
    assert shared(a) == b"" and b"SECRET-TEXT" not in reachable(a.service.bare)
    g = grant(a, "t")
    if stop == "lock_unlock":
        assert g["granted_via"] == "unlock"
    else:
        assert not (g and g["active"])
    a.clock.tick(9999)
    assert not a.service.process_due().data["processed"]


def test_lock_wins_over_a_push_that_already_left(devices, monkeypatch):
    """Too late to stop the content, but the push must not turn the lock back into an unlock."""
    a, _ = devices
    a.conversation("t", "text")
    deliver = TeamGitService._push_or_rollback

    def locked_meanwhile(self, *args):
        result = deliver(self, *args)
        with TeamGitService(self.config, clock=self.clock, env_secrets={}) as other:
            other.lock_thread("thread:t")
        return result

    monkeypatch.setattr(TeamGitService, "_push_or_rollback", locked_meanwhile)
    r = push(a, "t", unlock=True)
    assert r.status == "published" and r.data["thread_status"]["share_state"] == "locked"
    assert not grant(a, "t")["active"]


def test_lock_is_immediate_and_repeatable(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    first = s.lock_thread("thread:t")  # never unlocked: still a decision that stops older requests
    assert first.status == "ok" and not first.data["changed"] and first.data["thread_status"]["generation"] == 1
    unlock(a, "t")
    queued = s.stage("thread:t", trigger="turn", actor="t3x")
    assert queued.status == "queued" and queued.data["thread_status"]["pending"]["kind"] == "cooldown"
    moved = a.t3.db.rename(a.t3.db.with_name("gone"))  # T3 unreadable: locking has to work anyway
    r = s.lock_thread("thread:t")
    assert r.data["changed"] and r.data["cancelled"] == 1
    assert r.data["thread_status"]["share_state"] == "blocked"
    assert r.data["thread_status"]["reason"] == "t3_unavailable"
    moved.rename(a.t3.db)
    g = grant(a, "t")
    assert (g["generation"], g["revoked_generation"]) == (3, 3)
    assert s.state.get_conversation(g["conversation_id"])["publish_mode"] == "manual"
    assert s.state.get_publish_request(queued.request_id)["status"] == "cancelled"
    s.state.set_publish_mode(g["conversation_id"], "paused")  # a withdrawn conversation must not return through a lock
    s.lock_thread("thread:t")
    assert s.state.get_conversation(g["conversation_id"])["publish_mode"] == "paused"


def test_cancel_reports_what_was_already_sent(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    assert s.cancel_queued("thread:t").data == {"cancelled": 0, "already_sent": False}
    r = push(a, "t")
    for target in ("thread:t", r.request_id, r.data["conversation_id"]):
        assert s.cancel_queued(target).data == {"cancelled": 0, "already_sent": True}
    cid = r.data["conversation_id"]
    for n, state in enumerate(("queued", "held", "confirm_required", "pending")):
        s.state.enqueue_publish(
            cid, project_slug="bid", trigger="manual", actor="t3x", request_id=f"r{n}", status=state
        )
    assert s.cancel_queued("thread:t").data == {"cancelled": 4, "already_sent": False}


# ------------------------------------------------------------------------------------------- published without a remote


def test_revisions_saved_without_a_remote(devices):
    """None of them is delivered later, whatever was decided since (test_v13_offline_discard)."""
    a, _ = devices
    s = a.service
    git(s.bare, "remote", "remove", "origin")
    a.conversation("keep", "KEEP-ME")
    a.conversation("gone", "RELOCKED-TEXT")
    a.conversation("again", "LOCKED-AND-UNLOCKED")
    a.t3.thread("part")
    a.t3.qa("part", 1, "LEFT-OUT", "x")
    a.t3.qa("part", 2, "CHOSEN", "y")
    for tid in ("keep", "gone", "again"):
        r = push(a, tid, unlock=True)
        assert (r.status, r.data["pushed"], r.data["has_remote"]) == ("published", False, False)
        assert r.data["thread_status"]["share_state"] == "unlocked"
    s.lock_thread("thread:part")
    assert push(a, "part", turn_range="2").status == "published"
    s.lock_thread("thread:gone")
    s.lock_thread("thread:again")
    unlock(a, "again")  # new consent does not cover what was published under the old one
    git(s.bare, "remote", "add", "origin", str(a.remote))
    for _ in range(2):
        s.sync()
        a.clock.tick(120)
    assert shared(a) == b"" and b"KEEP-ME" not in reachable(s.bare)
    assert status(a, "part")["share_state"] == "locked" and status(a, "keep")["share_state"] == "unlocked"
    assert not status(a, "keep")["has_published"]
    assert push(a, "keep").data["pushed"] and push(a, "part", turn_range="2").data["pushed"]
    sent = shared(a)
    assert b"KEEP-ME" in sent and b"CHOSEN" in sent
    assert b"RELOCKED-TEXT" not in sent and b"LOCKED-AND-UNLOCKED" not in sent and b"LEFT-OUT" not in sent


def offline(device):
    git(device.service.bare, "remote", "remove", "origin")


def online(device):
    git(device.service.bare, "remote", "add", "origin", str(device.remote))


def elsewhere(device, action, tid):
    """Another process (the T3 plugin runs one command per click)."""
    config = load_config(device.service.config_path, environ={})
    with TeamGitService(config, clock=device.clock, env_secrets={}) as other:
        r = getattr(other, action)(f"thread:{tid}")
        assert r.status == "ok", r


@pytest.mark.parametrize("stop", ["lock_thread", "mark_private"])
@pytest.mark.parametrize("unchanged", [False, True])
def test_pushing_one_thread_never_carries_a_revoked_one(devices, monkeypatch, stop, unchanged):
    """``git push`` sends every commit on the branch: nothing but the pushed revision may be on it."""
    a, _ = devices
    s = a.service
    offline(a)
    for tid in ("a", "keep", "b"):
        a.conversation(tid, f"TEXT-OF-{tid.upper()}")
    for tid in ("a", "keep", *(["b"] if unchanged else [])):
        r = push(a, tid)
        assert r.status == "published" and not r.data["pushed"]
    online(a)
    acted = []

    def once(original):
        def wrapped(*args, **kwargs):
            result = original(*args, **kwargs)
            if not acted:
                acted.append(True)
                elsewhere(a, stop, "a")
            return result

        return wrapped

    if unchanged:  # saved without a remote before: discarded like the others, so it is a push like any other
        monkeypatch.setattr(TeamGitService, "_native_fork_origin", once(TeamGitService._native_fork_origin))
    else:
        monkeypatch.setattr(plumbing, "commit_revision_to_bare_repo", once(plumbing.commit_revision_to_bare_repo))
    r = push(a, "b", unlock=True)
    assert acted and r.status == "published" and r.data["pushed"], r
    sent = shared(a)
    assert b"TEXT-OF-B" in sent and b"TEXT-OF-A" not in sent and b"TEXT-OF-KEEP" not in sent
    assert b"TEXT-OF-A" not in reachable(s.bare) and not status(a, "a")["has_published"]
    for _ in range(2):
        a.clock.tick(120)
        s.sync()
    assert b"TEXT-OF-KEEP" not in shared(a) and b"TEXT-OF-A" not in shared(a)


def during_the_last_check(monkeypatch, act):
    """Run ``act`` once after the last check before sending: nothing but the authorization point can notice it."""
    check, acted = TeamGitService._unsent_revisions, []

    def last(self, tip):
        result = check(self, tip)
        if not acted:
            acted.append(True)
            act()
        return result

    monkeypatch.setattr(TeamGitService, "_unsent_revisions", last)
    return acted


@pytest.mark.parametrize("stop", ["lock_thread", "mark_private", "cancel_queued"])
def test_stopping_a_push_after_its_last_check(devices, monkeypatch, stop):
    """Its own checks had passed already: only the authorization point is left to notice."""
    a, _ = devices
    offline(a)
    a.conversation("a", "TEXT-OF-A")
    assert push(a, "a").status == "published"
    online(a)
    a.conversation("b", "TEXT-OF-B")
    acted = during_the_last_check(monkeypatch, lambda: elsewhere(a, stop, "b"))
    r = push(a, "b", unlock=True)
    reason = {"lock_thread": "thread_locked", "mark_private": "private", "cancel_queued": "cancelled"}[stop]
    assert acted and (r.status, r.error_code) == ("held", reason), r
    assert b"TEXT-OF-B" not in shared(a) and b"TEXT-OF-B" not in reachable(a.service.bare)
    assert not (grant(a, "b") or {}).get("active")
    a.clock.tick(9999)
    a.service.sync()
    assert shared(a) == b""


def test_the_authorization_point_is_after_the_last_wait(devices, monkeypatch):
    """Waiting for the branch lock or for an answer of the remote leaves time to change one's mind."""
    a, _ = devices
    a.conversation("a", "TEXT-OF-A")
    send, resolve, events = plumbing.push_member_commit, plumbing.resolve_ref, []

    def sending(*args, **kwargs):
        events.append("sending")
        return send(*args, **kwargs)

    def waited():
        if events == ["sending"]:
            events.append("locked")
            elsewhere(a, "lock_thread", "a")

    monkeypatch.setattr(plumbing, "resolve_ref", lambda *x, **k: (resolve(*x, **k), waited())[0])
    monkeypatch.setattr(plumbing, "push_member_commit", sending)
    assert push(a, "a").error_code == "thread_locked"
    assert "locked" in events and shared(a) == b""


def test_decisions_about_other_threads_only_delay_a_push(devices, monkeypatch):
    a, _ = devices
    s = a.service
    for tid in ("other", "t"):
        a.conversation(tid, f"TEXT-OF-{tid.upper()}")
    check, often = TeamGitService._unsent_revisions, [1]

    def busy(self, tip):
        result = check(self, tip)
        if often[0]:
            often[0] -= 1
            elsewhere(a, "lock_thread", "other")
        return result

    monkeypatch.setattr(TeamGitService, "_unsent_revisions", busy)
    r = push(a, "t", unlock=True)
    assert r.status == "published" and r.data["pushed"] and r.data["thread_status"]["share_state"] == "unlocked"
    assert git(a.remote, "rev-list", "--count", s.branch) == "1"
    say(a, "t", "SECOND")
    often[0] = 99  # never a quiet moment: not sent unchecked, but tried again later
    r = push(a, "t")
    assert (r.status, r.error_code) == ("queued", "push_failed") and b"SECOND" not in shared(a)
    often[0] = 0
    a.clock.tick(1000)
    assert [x["status"] for x in s.process_due().data["processed"]] == ["published"] and b"SECOND" in shared(a)


@pytest.mark.parametrize(
    "change,trigger,code",
    [
        ({"auto_publish": False}, "auto", "not_auto_publishable"),
        ({"enabled_at": "2020-01-02T00:00:00Z"}, "auto", "thread_locked"),
        ({"t3_project_ids": ["another"]}, "manual", "unregistered_t3_project"),
        (None, "manual", "cancelled"),
    ],
)
def test_changing_the_registration_stops_a_running_push(devices, monkeypatch, change, trigger, code):
    a, _ = devices
    a.conversation("t", "FIRST")
    unlock(a, "t")
    say(a, "t", "SECOND")

    def act():
        with TeamGitService(load_config(a.service.config_path, environ={}), clock=a.clock, env_secrets={}) as other:
            r = other.unregister("bid") if change is None else other.register("bid", replace=True, **change)
            assert r.status == "ok", r

    acted = during_the_last_check(monkeypatch, act)
    r = push(a, "t", trigger=trigger)
    assert acted and r.status == "held" and shared(a) == b"", r
    assert r.error_code == code or (change is None and r.error_code == "thread_locked")


def another(device):
    """Another ``team-git`` process on the same device."""
    return TeamGitService(load_config(device.service.config_path, environ={}), clock=device.clock, env_secrets={})


def reregister(device, **change):
    with another(device) as other:
        r = other.unregister("bid") if change == {"gone": True} else other.register("bid", replace=True, **change)
        assert r.status == "ok", r


NEW_REGISTRATIONS = [
    ({"auto_publish": False}, "auto", "not_auto_publishable"),
    ({"enabled_at": "2020-01-02T00:00:00Z"}, "auto", "thread_locked"),
    ({"t3_project_ids": ["another"]}, "manual", "unregistered_t3_project"),
    ({"gone": True}, "manual", "thread_locked"),
]


@pytest.mark.parametrize("change,trigger,code", NEW_REGISTRATIONS)
def test_changing_the_registration_before_the_last_check(devices, monkeypatch, change, trigger, code):
    """Nothing changes after the first look at the epoch, so comparing it cannot tell that the project is outdated."""
    a, _ = devices
    a.conversation("t", "FIRST")
    unlock(a, "t")
    say(a, "t", "SECOND")
    scan, scanned = gate.run_pre_push_gitleaks, []

    def during_the_final_scan(*args, **kwargs):
        result = scan(*args, **kwargs)
        if not scanned:
            scanned.append(True)
            reregister(a, **change)
        return result

    monkeypatch.setattr(gate, "run_pre_push_gitleaks", during_the_final_scan)
    r = push(a, "t", trigger=trigger)
    assert scanned and (r.status, r.error_code) == ("held", code) and shared(a) == b"", r


@pytest.mark.parametrize("change,trigger,code", [c for c in NEW_REGISTRATIONS if c[1] == "manual"])
def test_changing_the_registration_before_an_unchanged_push(devices, monkeypatch, change, trigger, code):
    """Nothing is sent, but the push would unlock its thread."""
    a, _ = devices
    a.conversation("t", "DELIVERED")
    publish(a, "t")
    noop, seen = service.is_noop, []

    def just_before(*args):
        result = noop(*args)
        if not seen:
            seen.append(result)
            reregister(a, **change)
        return result

    monkeypatch.setattr(service, "is_noop", just_before)
    r = push(a, "t", trigger=trigger, unlock=True)
    assert seen == [True] and r.status == "held" and not (grant(a, "t") or {}).get("active"), r
    assert r.error_code == code or (change == {"gone": True} and r.error_code == "cancelled")


def test_a_new_rule_of_the_project_applies_to_a_running_push(devices, monkeypatch):
    """What was built under the old registration is not sent under the new one, even where both allow the push."""
    a, _ = devices
    a.conversation("t", "the codename is BLUEBIRD")
    scan, scans = gate.run_pre_push_gitleaks, []

    def during_the_final_scan(*args, **kwargs):
        scans.append(True)
        if len(scans) == 1:
            reregister(a, forbidden_terms=["BLUEBIRD"])
        return scan(*args, **kwargs)

    monkeypatch.setattr(gate, "run_pre_push_gitleaks", during_the_final_scan)
    push(a, "t")
    assert scans and b"BLUEBIRD" not in shared(a)


def test_a_new_rule_of_the_team_applies_to_a_running_push(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "the codename is BLUEBIRD")
    scan, scans = gate.run_pre_push_gitleaks, []

    def during_the_final_scan(*args, **kwargs):
        scans.append(True)
        if len(scans) == 1:
            _, registry = a.service.trusted_main()
            registry.forbidden_terms = ["BLUEBIRD"]
            key = a.service.config.signing_key_path
            plumbing.init_or_update_team_toml(a.service.bare, registry, signing_key_path=key)
        return scan(*args, **kwargs)

    monkeypatch.setattr(gate, "run_pre_push_gitleaks", during_the_final_scan)
    assert push(a, "t").status == "published"
    assert len(scans) == 2 and b"codename" in shared(a) and b"BLUEBIRD" not in shared(a)


def test_a_local_rule_of_an_admin_stops_a_running_push(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "the codename is BLUEBIRD")

    def act():
        with another(a) as other:
            before = other.state.consent_epoch()
            _, registry = other.trusted_main()
            registry.forbidden_terms = ["BLUEBIRD"]
            plumbing.init_or_update_team_toml(other.bare, registry, signing_key_path=other.config.signing_key_path)
            assert other.trusted_main()[1].forbidden_terms == ["BLUEBIRD"]
            assert other.state.consent_epoch() > before

    acted = during_the_last_check(monkeypatch, act)
    push(a, "t")
    assert acted and b"BLUEBIRD" not in shared(a)


def test_registrations_that_keep_changing_only_delay_a_push(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "CHURN")
    scan, scans = gate.run_pre_push_gitleaks, []

    def hook(*args, **kwargs):
        scans.append(True)
        reregister(a, cooldown_seconds=30 + len(scans))
        return scan(*args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(gate, "run_pre_push_gitleaks", hook)
        assert (push(a, "t").status, shared(a)) == ("queued", b"")
    a.clock.tick(4 * 3600)
    a.service.sync()
    assert b"CHURN" in shared(a)


def test_a_change_of_members_counts_before_it_is_pushed(devices, monkeypatch):
    """Pushing ``main`` may take minutes, and the change is in force here already."""
    a, b = devices
    epochs = []
    send = plumbing.push_main_branch
    monkeypatch.setattr(
        plumbing, "push_main_branch", lambda *x, **k: (epochs.append(a.service.state.consent_epoch()), send(*x, **k))[1]
    )
    before = a.service.state.consent_epoch()
    cfg = b.service.config
    assert a.service.revoke_member(cfg.author, cfg.device_id).status == "ok"
    assert epochs[0] > before
    before = a.service.state.consent_epoch()
    a.service.trusted_main(), a.restart().trusted_main()
    assert a.service.state.consent_epoch() == before  # looking is not changing


def test_the_epoch_counts_every_change_of_the_team_rules(tmp_path):
    with StateDB(tmp_path / "state.sqlite") as state, StateDB(tmp_path / "state.sqlite") as other:

        def raises_it(act):
            before = other.consent_epoch()
            act()
            return other.consent_epoch() > before

        assert raises_it(lambda: state.set_trusted_tip("main", "1" * 40))  # the first one ever
        assert raises_it(lambda: state.set_trusted_tip("main", "2" * 40))
        assert not raises_it(lambda: state.set_trusted_tip("main", "2" * 40))
        assert not raises_it(lambda: state.set_trusted_tip("members/a/b", "2" * 40))
        for key, value in (("team_policy", "3" * 40), ("team_policy", "4" * 40), ("main_unverified", True)):
            assert raises_it(lambda key=key, value=value: state.set_sync_status(key, value))
            assert not raises_it(lambda key=key, value=value: state.set_sync_status(key, value))
        assert json.loads(state._one("SELECT value_json FROM sync_status WHERE key='team_policy'")[0]) == "4" * 40


@pytest.mark.parametrize("how", ["join", "rebind"])
def test_a_thread_joining_during_a_manual_push_is_not_sent(devices, monkeypatch, how):
    """The conversation is ``manual`` already, so the new locked member is the only thing that changes."""
    a, _ = devices
    s = a.service
    a.conversation("t", "MANUAL")
    a.t3.provider("t", "native-1")
    a.conversation("t2", "MANUAL")
    if how == "join":
        a.t3.provider("t2", "native-1")
    else:
        s.resolve_conversation("thread:t2")
    cid = s.resolve_conversation("thread:t")
    assert s.state.get_conversation(cid)["publish_mode"] == "manual"

    def act():
        with another(a) as other:
            if how == "join":
                assert other.resolve_conversation("thread:t2") == cid
            else:
                ref = other.adapter("t3").ref_for_thread("t2")
                other.state.bind_source_alias(
                    cid, ref.source_key, adapter="t3", store_id=ref.store_id, native_id="t2", rebind=True
                )
            assert len(other._t3_roots(cid)) == 2

    acted = during_the_last_check(monkeypatch, act)
    r = push(a, "t")
    assert acted and (r.status, r.error_code) == ("held", "merged_thread_locked") and shared(a) == b"", r


def test_consent_epoch_counts_members_of_a_conversation(tmp_path):
    with StateDB(tmp_path / "state.sqlite") as state:

        def alias(cid, key, **kwargs):
            base = {"adapter": "t3", "store_id": "s", "native_id": key}
            return lambda: state.bind_source_alias(cid, key, **{**base, **kwargs})

        def raises_it(act):
            before = state.consent_epoch()
            act()
            return state.consent_epoch() > before

        one, two = state.create_conversation(), state.create_conversation()
        private = state.create_conversation(privacy_state="private", publish_mode="paused")
        child = state.create_conversation(parent_conversation_id=one)
        assert not raises_it(alias(one, "k1"))  # a conversation nobody can be pushing yet: discovery delays no push
        assert not raises_it(alias(two, "k2"))
        assert raises_it(alias(one, "k3"))
        assert raises_it(alias(private, "k4")) and raises_it(alias(child, "k5"))  # citing it now has consequences
        assert raises_it(alias(two, "k3", rebind=True))
        assert raises_it(alias(two, "k3", native_id="other")) and raises_it(alias(two, "k3", store_id="other"))
        assert raises_it(alias(two, "k3", adapter="codex"))
        with state.transaction() as c:
            assert raises_it(lambda: c.execute("DELETE FROM source_aliases WHERE source_key='k3'"))
        assert not raises_it(alias(two, "k2", surface="t3"))
        assert not raises_it(lambda: state.set_source_status("k2", "source_unavailable"))


def test_nothing_slow_happens_after_the_authorization(devices, monkeypatch):
    """Looking up the SSH configuration starts a process of its own: the last look at the consent comes after it."""
    a, _ = devices
    monkeypatch.delenv("GIT_SSH_COMMAND", raising=False)
    a.conversation("t", "PREFLIGHT")
    run, ssh, unchanged = plumbing.subprocess.run, plumbing._has_custom_ssh, TeamGitService._consent_unchanged
    events = []

    def running(cmd, *args, **kwargs):
        if cmd[0] == "git":
            events.append("push" if "push" in cmd else "other")
        return run(cmd, *args, **kwargs)

    def asking(self, epoch):
        may_send = unchanged(self, epoch)
        return lambda: (events.append("asked"), may_send())[1]

    def looking(*args):
        if inspect.currentframe().f_back.f_locals["args"][0] == "push" and "locked" not in events:
            events.append("locked")
            elsewhere(a, "lock_thread", "t")
        return ssh(*args)

    monkeypatch.setattr(plumbing.subprocess, "run", running)
    monkeypatch.setattr(TeamGitService, "_consent_unchanged", asking)
    with monkeypatch.context() as m:
        m.setattr(plumbing, "_has_custom_ssh", looking)
        push(a, "t")
    assert {"locked", "asked"} <= set(events) and "push" not in events and shared(a) == b""
    events.clear()
    assert push(a, "t").data["pushed"] and b"PREFLIGHT" in shared(a)
    assert events.count("push") == 1 and events[events.index("push") - 1] == "asked"


def test_consent_epoch_counts_every_decision(tmp_path):
    with StateDB(tmp_path / "state.sqlite") as state, StateDB(tmp_path / "state.sqlite") as other:
        cid = state.create_conversation(publish_mode="manual")
        state.bind_source_alias(cid, "k", adapter="t3", store_id="s", native_id="t")
        rid = state.enqueue_publish(cid, project_slug=None, trigger="manual", actor="user")["request_id"]

        def grant_it():
            kwargs = {"project_slug": "p", "t3_project_id": None, "binding_epoch": "", "baseline_at": stamp()}
            state.grant_thread("k", cid, via="unlock", **kwargs)

        def raises_it(act):
            before = other.consent_epoch()
            act()
            return other.consent_epoch() > before

        for act in (
            grant_it,
            grant_it,
            lambda: state.set_publish_mode(cid, "follow"),
            lambda: state.revoke_thread("k", cid),
            lambda: state.revoke_thread("k", cid),  # locking a locked thread stops what is running, too
            lambda: state.revoke_thread("never-seen", cid),
            lambda: state.set_binding(cid, "p"),
            lambda: state.clear_binding_for_project("p"),
            lambda: state.cancel_publish(rid),
            lambda: (grant_it(), state.revoke_project_grants("p")),
            lambda: state.mark_private(cid),
            lambda: state.clear_private(cid),
            lambda: state.set_publish_mode(cid, "paused"),
            state.consent_changed,
        ):
            assert raises_it(act)
        for act in (
            lambda: state.set_publish_mode(cid, "paused"),
            lambda: state.advance_grant_baseline("k", stamp(9)),
            lambda: state.update_metadata(cid, x=1),
            lambda: state.enqueue_publish(cid, project_slug=None, trigger="manual", actor="user"),
            lambda: state.cancel_publish(rid),
        ):
            assert not raises_it(act)
        # Triggers also count the writes of something that knows nothing of the counter.
        with sqlite3.connect(tmp_path / "state.sqlite") as old:
            assert raises_it(lambda: (old.execute("UPDATE conversations SET privacy_state='private'"), old.commit()))
        before = state.consent_epoch()
        with pytest.raises(RuntimeError), state.transaction():
            state.revoke_thread("k", cid)
            assert state.consent_epoch() > before and other.consent_epoch() == before
            raise RuntimeError
        assert state.consent_epoch() == before
        assert state._one("SELECT v FROM meta WHERE k='schema_version'")["v"] == str(STATE_SCHEMA_VERSION)


def as_v12(device):
    """What an older version left behind: request records, but no grants."""
    with device.service.state.transaction() as c:
        c.execute("DELETE FROM thread_grants")
        c.execute("DELETE FROM sync_status WHERE key='v13_thread_lock_migrated'")
        c.execute("UPDATE meta SET v='1' WHERE k='schema_version'")
        for key, value in c.execute(
            "SELECT key, value_json FROM sync_status WHERE key LIKE 'request_meta:%'"
        ).fetchall():
            old = {k: v for k, v in json.loads(value).items() if k in ("turn_range", "confirmed_binary_paths")}
            c.execute("UPDATE sync_status SET value_json=? WHERE key=?", (json.dumps(old), key))
    device.restart()


@pytest.mark.parametrize("unlocked_first", [False, True])
def test_revisions_an_older_version_saved_without_a_remote(devices, unlocked_first):
    a, _ = devices
    offline(a)
    for tid, trigger in (("by_user", "manual"), ("by_timer", "auto")):
        a.conversation(tid, tid.upper())
        unlock(a, tid)
        assert push(a, tid, trigger=trigger).status == "published"
    as_v12(a)
    s = a.service
    if unlocked_first:  # permission for what comes next, not for what an older version prepared
        assert s.unlock_thread("thread:by_timer", via="resume").status == "ok"
    online(a)
    for _ in range(3):
        s.sync()
        a.clock.tick(4 * 3600)
    assert shared(a) == b"" and b"BY_TIMER" not in reachable(s.bare)
    r = push(a, "by_user")
    assert r.status == "published" and b"BY_USER" in shared(a) and b"BY_TIMER" not in shared(a)


# ------------------------------------------------------------------------------------------------ merged threads, forks


def test_merged_threads_each_need_consent(devices):
    a, _ = devices
    s = a.service
    a.conversation("t1", "same question")
    a.conversation("t2", "same question")
    for tid in ("t1", "t2"):
        a.t3.qa(tid, 2, "second question", "second answer")
    cid = same_session(a, "t1", "t2")
    assert status(a, "t1")["locked_root_count"] == 1 and status(a, "t1")["share_state"] == "locked"
    r = push(a, "t1", unlock=True)
    assert (r.status, r.error_code, r.data["locked_root_count"]) == ("held", "merged_thread_locked", 1)
    r = s.stage(cid, now=True)  # no thread named: neither of them is approved
    assert (r.error_code, r.data["locked_root_count"]) == ("merged_thread_locked", 2)
    r = s.unlock_thread("thread:t1")
    data = r.data["thread_status"]
    assert r.status == "ok" and (data["share_state"], data["reason"]) == ("blocked", "merged_thread_locked")
    assert s.state.get_conversation(cid)["publish_mode"] == "manual"
    say(a, "t1", "new turn")
    assert auto(a, "t1").error_code == "merged_thread_locked"
    sync_all(a)
    assert shared(a) == b""
    named = push(a, "t2")  # t2 is named and t1 is unlocked: every root has consent for this one push
    assert named.status == "published", named
    assert named.data["thread_status"]["share_state"] == "locked" and not grant(a, "t2")
    s.unlock_thread("thread:t2")
    assert status(a, "t1")["share_state"] == status(a, "t2")["share_state"] == "unlocked"
    assert s.state.get_conversation(cid)["publish_mode"] == "follow"
    s.lock_thread("thread:t2")
    assert status(a, "t1")["reason"] == "merged_thread_locked" and status(a, "t2")["share_state"] == "locked"


def test_a_blocked_thread_tells_its_own_consent_and_can_be_locked(devices):
    a, _ = devices
    s = a.service
    a.conversation("t1", "same question")
    a.conversation("t2", "same question")
    same_session(a, "t1", "t2")
    assert not status(a, "t1")["root_unlocked"] and not status(a, "t2")["root_unlocked"]
    data = s.unlock_thread("thread:t1").data["thread_status"]
    assert (data["share_state"], data["reason"], data["root_unlocked"]) == ("blocked", "merged_thread_locked", True)
    other = status(a, "t2")
    assert other["share_state"] == "locked" and not other["root_unlocked"]
    r = s.lock_thread("thread:t1")
    assert r.status == "ok" and r.data["changed"]
    assert r.data["thread_status"]["share_state"] == "locked" and not r.data["thread_status"]["root_unlocked"]
    g = grant(a, "t1")
    assert not g["active"] and g["revoked_generation"] == g["generation"] == 2
    s.unlock_thread("thread:t2")
    assert status(a, "t1")["share_state"] == "locked" and not status(a, "t1")["root_unlocked"]
    s.unlock_thread("thread:t1")
    assert all(status(a, tid)["root_unlocked"] for tid in ("t1", "t2"))
    s.mark_private("thread:t1")
    assert not any(status(a, tid)["root_unlocked"] for tid in ("t1", "t2"))


def test_root_unlocked_without_a_usable_thread(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    unlock(a, "t")
    assert status(a, "t")["root_unlocked"]
    moved = a.t3.db.rename(a.t3.db.with_name("gone"))
    data = status(a, "t")  # T3 cannot be read, but the consent is ours and can still be withdrawn
    assert data["reason"] == "t3_unavailable" and data["root_unlocked"]
    moved.rename(a.t3.db)
    with database(a.t3.db) as db:
        db.execute("UPDATE orchestration_v2_projection_threads SET deleted_at=?", (stamp(1),))
    data = status(a, "t")
    assert data["reason"] == "thread_not_found" and not data["root_unlocked"]
    assert not status(a, "nope")["root_unlocked"]
    assert s.lock_thread("thread:t").status == "ok"


def test_thread_joining_a_shared_conversation_is_locked(devices):
    a, _ = devices
    s = a.service
    a.conversation("t1", "same question")
    a.t3.provider("t1", "native-1")
    unlock(a, "t1")
    a.conversation("t2", "same question")
    a.t3.provider("t2", "native-1")
    assert status(a, "t2")["locked_root_count"] == 0 and status(a, "t2")["share_state"] == "locked"
    cid = s.resolve_conversation("thread:t2")
    assert cid == s.resolve_conversation("thread:t1")
    assert s.state.get_conversation(cid)["publish_mode"] == "manual"
    assert auto(a, "t1").error_code == "merged_thread_locked"


def test_private_still_spreads_across_a_merge(devices):
    a, _ = devices
    s = a.service
    a.conversation("t1", "same question")
    a.conversation("t2", "same question")
    same_session(a, "t1", "t2")
    s.unlock_thread("thread:t1")
    s.unlock_thread("thread:t2")
    assert s.mark_private("thread:t1").status == "ok"
    for tid in ("t1", "t2"):
        assert status(a, tid)["share_state"] == "private" and not grant(a, tid)["active"]
        assert push(a, tid).error_code == "private"
        assert s.unlock_thread(f"thread:{tid}").error_code == "conversation_private"
    # A thread that would join the private conversation is private before anything was bound.
    a.conversation("t3", "other")
    a.t3.provider("t3", "native-1")
    assert status(a, "t3")["share_state"] == "private"


def test_independent_roots():
    info = {
        "main": {"is_child": False, "parent_thread_id": None},
        "fork": {"is_child": False, "parent_thread_id": "main"},
        "side": {"is_child": True, "parent_thread_id": "main"},
        "deep": {"is_child": True, "parent_thread_id": "side"},
        "x": {"is_child": True, "parent_thread_id": "y"},
        "y": {"is_child": True, "parent_thread_id": "x"},
    }
    assert independent_roots(["main", "side", "deep", "fork", "gone"], info.get) == ["main", "fork", "gone"]
    assert independent_roots(["main", "deep"], info.get) == ["main"]
    assert independent_roots(["side", "fork"], info.get) == ["side", "fork"]
    assert independent_roots(["x", "y", "main"], info.get) == ["x", "y", "main"]  # a cycle hides nobody


@pytest.mark.parametrize("pushed", ["auto", "parent", "child"])
def test_split_fork_does_not_inherit_consent(devices, monkeypatch, pushed):
    a, _ = devices
    s = a.service
    a.conversation("t1", "PARENT")
    unlock(a, "t1")
    first = auto(a, "t1")
    assert first.status == "published"
    a.conversation("t2", "CHILD-TEXT")
    cid = first.data["conversation_id"]
    s._bind_ref(s.adapter("t3").ref_for_thread("t2"), conversation_id=cid)
    unlock(a, "t2")
    say(a, "t1", "PARENT-NEXT")
    keys = {tid: s.adapter("t3").source_key_for(tid) for tid in ("t1", "t2")}
    collect = TeamGitService._collect

    def diverged(self, c):
        merged, batches = collect(self, c) if len(self.state.list_source_aliases(c)) == 1 else ({}, None)
        if batches is None:
            batches = [self.adapter("t3").read_delta(r, None) for r in self._source_refs(c)]
            origin = {"child_source_key": keys["t2"], "parent_source_key": keys["t1"]}
            merged = {"status": "fork_detected", "reason": "diverged", "forked_from_native": origin}
        return merged, batches

    monkeypatch.setattr(TeamGitService, "_collect", diverged)
    r = auto(a, "t1") if pushed == "auto" else push(a, "t2" if pushed == "child" else "t1")
    if pushed == "child":
        # The user agreed to the thread before it split: nothing goes out until they push the child again.
        assert (r.status, r.error_code) == ("held", "conversation_split"), r
        assert b"CHILD-TEXT" not in shared(a)
        assert s.state.get_publish_request(r.request_id.removesuffix(":fork"))["status"] == "held"
        child = r.data["conversation_id"]
        monkeypatch.setattr(TeamGitService, "_collect", collect)
        r = push(a, "t2")
        assert r.status == "published", r
        assert r.data["conversation_id"] == child
    else:
        assert r.status == "published", r
        child = r.data["fork_child_conversation_id"]
    assert child != cid and s.state.get_conversation_for_source(keys["t2"]) == child
    assert s.state.get_conversation(child)["publish_mode"] == "manual"
    assert status(a, "t2")["share_state"] == "locked" and not grant(a, "t2")["active"]
    assert (b"CHILD-TEXT" in shared(a)) == (pushed == "child")
    assert (b"PARENT-NEXT" in shared(a)) == (pushed != "child")
    say(a, "t2", "CHILD-NEXT")
    assert auto(a, "t2").error_code == "thread_locked"
    assert b"CHILD-NEXT" not in shared(a)


def test_fork_of_a_locked_thread(devices):
    a, _ = devices
    a.conversation("parent", "PARENT-TEXT")
    a.conversation("fork", "own text", parent="parent", forkedFrom={"threadId": "parent", "type": "run"})
    data = status(a, "fork")
    assert data["has_inherited_history"] and data["share_state"] == "locked"
    assert not status(a, "parent")["has_inherited_history"]
    sync_all(a)
    assert shared(a) == b""
    assert a.service.unlock_thread("thread:fork").status == "ok"
    assert status(a, "parent")["share_state"] == "locked"


def test_unprivate_returns_to_locked(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    unlock(a, "t")
    queued = s.stage("thread:t", trigger="turn", actor="t3x")
    r = s.mark_private("thread:t")
    assert r.data["thread_status"]["share_state"] == "private" and r.data["cancelled_queue_items"] == 1
    assert r.data["thread_status"]["reason"] == "conversation_private"
    g = grant(a, "t")
    assert not g["active"] and g["revoked_generation"] == g["generation"] == 2
    assert s.lock_thread("thread:t").data["thread_status"]["share_state"] == "private"
    assert s.unprivate("thread:t").error_code == "confirmation_required"
    r = s.unprivate("thread:t", confirm=True)
    assert r.data["changed"] and r.data["thread_status"]["share_state"] == "locked"
    assert s.state.get_conversation(g["conversation_id"])["publish_mode"] == "manual"
    assert s.state.get_publish_request(queued.request_id)["status"] == "cancelled"
    say(a, "t", "more")
    assert auto(a, "t").error_code == "thread_locked"


# ------------------------------------------------------------------------------------------------------------ migration


def test_upgrade_locks_everything_and_offers_to_resume(devices, invoke, monkeypatch):
    a, _ = devices
    monkeypatch.setenv("T3_DATA_DIR", str(a.t3.root))
    s = a.service
    for tid in ("by_hand", "by_timer", "withdrawn", "hidden", "never"):
        a.conversation(tid, f"title {tid}")
    for tid in ("by_hand", "withdrawn", "hidden"):
        publish(a, tid)
    unlock(a, "by_timer")
    assert auto(a, "by_timer").status == "published"
    s.unshare(s.state.get_conversation(s.resolve_conversation("withdrawn"))["share_id"])
    s.mark_private("thread:hidden")
    cids = {tid: s.resolve_conversation(f"thread:{tid}") for tid in ("by_hand", "by_timer", "never")}
    native = s.state.create_conversation()
    with s.state.transaction() as c:  # the state v1.2 would have left
        c.execute("DROP TABLE thread_grants")
        c.execute("DELETE FROM sync_status WHERE key='v13_thread_lock_migrated'")
        c.execute("UPDATE meta SET v='1' WHERE k='schema_version'")
        c.execute("UPDATE conversations SET publish_mode='auto' WHERE publish_mode<>'paused'")
    enqueue = s.state.enqueue_publish
    old = enqueue(cids["by_timer"], project_slug="bid", trigger="discover", actor="scheduler")
    kept = [
        enqueue(cids["by_hand"], project_slug="bid", trigger="manual", actor="t3x", execute_after=stamp(90_000)),
        enqueue(cids["never"], project_slug="bid", trigger="mcp", actor="mcp", status="held", held_reason=MCP_APPROVAL),
        enqueue(native, project_slug="bid", trigger="follow", actor="scheduler", execute_after=stamp(90_000)),
    ]
    before = thread_status.run_thread_status(s.config_path, previously_shared=True).data  # works before the upgrade too
    s = a.restart()
    assert s.state.list_thread_grants() == []
    modes = {tid: s.state.get_conversation(cid)["publish_mode"] for tid, cid in cids.items()}
    assert set(modes.values()) == {"manual"} and s.state.get_conversation(native)["publish_mode"] == "auto"
    assert s.state.get_publish_request(old["request_id"])["status"] == "cancelled"
    assert [s.state.get_publish_request(k["request_id"])["status"] for k in kept] == ["queued", "held", "queued"]
    assert s.state.run_v13_thread_lock_migration() is None  # once
    with s.state.transaction() as c:
        assert (
            c.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()[0] == str(STATE_SCHEMA_VERSION) == "2"
        )
    items = invoke("--config", s.config_path, "thread-status", "--previously-shared")["data"]["items"]
    assert items == before["items"]
    assert {i["thread_id"]: i["had_manual_publish"] for i in items} == {"by_hand": True, "by_timer": False}
    for i in items:
        assert set(i) == {
            "thread_id",
            "conversation_id",
            "share_id",
            "project_slug",
            "title",
            "last_published_at",
            "had_manual_publish",
        }
        assert i["project_slug"] == "bid" and i["title"] == f"title {i['thread_id']}" and i["last_published_at"]
        assert status(a, i["thread_id"])["previously_shared"]
    say(a, "by_timer", "AFTER-UPGRADE")
    s.sync()
    assert b"AFTER-UPGRADE" not in shared(a)
    assert s.unlock_thread("thread:by_timer", via="resume").status == "ok"
    reader = thread_status.run_thread_status(s.config_path, previously_shared=True)
    assert [i["thread_id"] for i in reader.data["items"]] == ["by_hand"]
    assert s.unlock_thread("thread:by_timer", via="push").error_code == "invalid_argument"


# ------------------------------------------------------------------------------------------- strictly read-only status


def files_of(*roots):
    return {str(p): p.read_bytes() for root in roots for p in Path(root).rglob("*") if p.is_file()}


@pytest.fixture
def home(sandbox, team_home, workspace, t3_store):
    """An initialized device whose service has never run: no state.sqlite."""
    cfg = LocalConfig("alice", "mac", team_home, t3_data_dir=t3_store.root)
    register_project(cfg, "bid", allowed_roots=[str(workspace)], t3_project_ids=["proj"], enabled_at=stamp())
    save_config(cfg, team_home / "config.toml")
    t3_store.thread("t", title="visible title")
    t3_store.qa("t", 1, "BODY-TEXT", "BODY-ANSWER")
    return team_home


def test_status_creates_nothing(home, t3_store, invoke):
    before = files_of(home, t3_store.root)
    data = invoke("thread-status", "--thread", "t")["data"]
    assert set(data) == PAYLOAD and data["share_state"] == "locked" and data["registered"]
    assert invoke("thread-status", "--previously-shared")["data"] == {"items": []}
    assert invoke("thread-status", "--thread", "nope")["data"]["reason"] == "thread_not_found"
    assert files_of(home, t3_store.root) == before and not (home / "state.sqlite").exists()
    assert "BODY" not in json.dumps(data) and "visible title" not in json.dumps(data)


def test_status_arguments_and_configuration(home, invoke, tmp_path):
    for args in ([], ["--thread", "t", "--previously-shared"]):
        assert invoke("thread-status", *args, status="error")["error_code"] == "invalid_argument"
    missing = invoke("--config", tmp_path / "none.toml", "thread-status", "--thread", "t", status="error")
    assert missing["error_code"] == "not_initialized" and not (tmp_path / "none.toml").exists()


def test_status_without_t3_or_grants_table(home, t3_store, invoke):
    with sqlite3.connect(home / "state.sqlite") as db:
        db.execute("CREATE TABLE meta(k TEXT, v TEXT)")
    db.close()
    assert invoke("thread-status", "--thread", "t")["data"]["share_state"] == "locked"
    assert invoke("thread-status", "--previously-shared")["data"] == {"items": []}
    t3_store.db.unlink()
    data = invoke("thread-status", "--thread", "t")["data"]
    assert (data["share_state"], data["reason"]) == ("blocked", "t3_unavailable") and not t3_store.db.exists()
    t3_store.db.write_bytes(b"not a database, long enough to look like a header" * 40)
    assert invoke("thread-status", "--thread", "t")["data"]["reason"] == "t3_unavailable"


@pytest.mark.parametrize("live", [False, True], ids=["closed", "open_wal"])
@pytest.mark.parametrize("readonly_dir", [False, True])
def test_status_is_read_only(devices, monkeypatch, live, readonly_dir):
    a, _ = devices
    monkeypatch.setenv("T3_DATA_DIR", str(a.t3.root))
    s = a.service
    a.conversation("t", "BODY-TEXT")
    publish(a, "t")
    unlock(a, "t")
    config_path = s.config_path
    if not live:
        s.close()  # no -wal / -shm left: exactly where a plain mode=ro connection would create them
        assert not list(s.data_dir.glob("state.sqlite-*"))
    statements, urls = [], []
    connect = sqlite3.connect

    def guarded(url, *args, **kwargs):
        urls.append(str(url))
        conn = connect(url, *args, **kwargs)

        def authorize(action, first, second, *_):
            allowed = (sqlite3.SQLITE_READ, sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_FUNCTION)
            if action in allowed and not (action == sqlite3.SQLITE_READ and "message" in str(first)):
                return sqlite3.SQLITE_OK
            if action == sqlite3.SQLITE_PRAGMA and str(first) == "query_only":
                return sqlite3.SQLITE_OK
            if url == ":memory:" and action == sqlite3.SQLITE_ATTACH and first == "x":
                return sqlite3.SQLITE_OK  # how sqlite3_deserialize() itself fills a private in-memory copy
            statements.append((action, first, second))
            return sqlite3.SQLITE_DENY

        conn.set_authorizer(authorize)
        return conn

    monkeypatch.setattr(TeamGitService, "__init__", lambda *_a, **_k: pytest.fail("service instantiated"))
    monkeypatch.setattr(StateDB, "__init__", lambda *_a, **_k: pytest.fail("StateDB instantiated"))
    watched = [p for root in (s.data_dir, a.t3.root) for p in Path(root).rglob("*") if p.is_file()]
    content = {p: p.read_bytes() for p in watched if not p.name.endswith("-shm")}  # readers register in a live -shm
    if readonly_dir:
        os.chmod(s.data_dir, 0o555)
    try:
        with monkeypatch.context() as m:
            m.setattr(sqlite3, "connect", guarded)
            data = thread_status.run_thread_status(config_path, thread_id="t").data
            items = thread_status.run_thread_status(config_path, previously_shared=True)
    finally:
        os.chmod(s.data_dir, 0o755)
    assert data["share_state"] == "unlocked" and data["has_published"], data
    assert items.status == "ok" and items.data == {"items": []}
    assert statements == [] and urls
    assert all(u == ":memory:" or u.endswith("?mode=ro") for u in urls)
    assert sorted(watched) == sorted(p for r in (s.data_dir, a.t3.root) for p in Path(r).rglob("*") if p.is_file())
    assert {p: p.read_bytes() for p in content} == content
    assert "BODY-TEXT" not in json.dumps(data)


@pytest.fixture
def closed_wal(devices, monkeypatch):
    """Both databases in WAL format and cleanly closed: exactly where ``mode=ro`` would create side files."""
    a, _ = devices
    monkeypatch.setenv("T3_DATA_DIR", str(a.t3.root))
    a.conversation("t", "text")
    unlock(a, "t")
    a.service.close()
    for path in (a.t3.db, a.service.data_dir / "state.sqlite"):
        with sqlite3.connect(path) as db:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
        db.close()
        assert path.read_bytes()[18:20] == b"\x02\x02" and not list(path.parent.glob(path.name + "-*"))
    return a


def test_a_database_too_large_to_copy_is_reported_not_touched(closed_wal, monkeypatch):
    a = closed_wal
    state, t3 = a.service.data_dir / "state.sqlite", a.t3.db
    config_path = a.service.config_path
    before = files_of(a.service.data_dir, a.t3.root)

    def run(**kwargs):
        env = thread_status.run_thread_status(config_path, **kwargs)
        assert files_of(a.service.data_dir, a.t3.root) == before
        return env

    assert run(thread_id="t").data["share_state"] == "unlocked"
    sizes = sorted((p.stat().st_size, p) for p in (state, t3))
    monkeypatch.setattr(thread_status, "MAX_SNAPSHOT_BYTES", sizes[0][0] - 1)  # neither can be copied
    for kwargs in ({"thread_id": "t"}, {"previously_shared": True}):
        env = run(**kwargs)
        assert (env.status, env.error_code, env.retryable) == ("error", "state_unavailable", True)
    original = thread_status._snapshot
    monkeypatch.setattr(thread_status, "MAX_SNAPSHOT_BYTES", 1 << 30)
    monkeypatch.setattr(thread_status, "_snapshot", lambda p: None if p.name == t3.name else original(p))
    env = run(thread_id="t")  # only T3 is out of reach: a status like any other
    assert env.status == "ok" and (env.data["share_state"], env.data["reason"]) == ("blocked", "t3_unavailable")


@pytest.mark.parametrize("left", ["-wal", "-shm"])
def test_half_of_the_side_files_is_not_completed(closed_wal, left):
    """E.g. after a crash, or copied from a backup: opening it would create the other half."""
    a = closed_wal
    a.t3.db.with_name(a.t3.db.name + left).write_bytes(b"")
    before = files_of(a.service.data_dir, a.t3.root)
    env = thread_status.run_thread_status(a.service.config_path, thread_id="t")
    assert env.status == "ok" and env.data["reason"] == "t3_unavailable"
    assert files_of(a.service.data_dir, a.t3.root) == before


def test_a_large_database_without_wal_is_read_in_place(home, t3_store, invoke, monkeypatch):
    with sqlite3.connect(t3_store.db) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    db.close()
    before = files_of(home, t3_store.root)
    monkeypatch.setattr(thread_status, "MAX_SNAPSHOT_BYTES", 10)
    assert invoke("thread-status", "--thread", "t")["data"]["share_state"] == "locked"
    assert files_of(home, t3_store.root) == before


def schema_version(path):
    with sqlite3.connect(path) as db:
        (value,) = db.execute("SELECT v FROM meta WHERE k='schema_version'").fetchone()
    db.close()
    return value


def opened_by_v11(path):
    """What version 1.1 does when it opens the database (``StateDB.__init__`` of d8a34dc)."""
    with sqlite3.connect(path) as db:
        db.execute("INSERT INTO meta(k, v) VALUES('schema_version', '1') ON CONFLICT(k) DO NOTHING")
    db.close()
    if (found := schema_version(path)) != "1":
        raise StateError(f"unsupported state schema_version {found!r}")


def state_of_v11(path):
    """A database as version 1.1 left it: no grants, no triggers, schema version 1."""
    with StateDB(path) as state:
        cid = state.create_conversation()
        state.bind_source_alias(cid, "k", adapter="t3", store_id="s", native_id="t")
        rid = state.enqueue_publish(cid, project_slug=None, trigger="manual", actor="user")["request_id"]
    with sqlite3.connect(path) as db:
        for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'").fetchall():
            db.execute(f"DROP TRIGGER {name}")
        db.execute("DROP TABLE thread_grants")
        db.execute("DELETE FROM sync_status")
        db.execute("UPDATE meta SET v='1' WHERE k='schema_version'")
    db.close()
    return cid, rid


def dump(path):
    with sqlite3.connect(path) as db:
        lines = list(db.iterdump())
    db.close()
    return lines


def test_an_older_version_refuses_the_upgraded_state(tmp_path):
    """It would send what was locked since: it knows neither grants nor revoked revisions."""
    path = tmp_path / "state.sqlite"
    StateDB(path).close()
    assert schema_version(path) == str(STATE_SCHEMA_VERSION) == "2"
    with pytest.raises(StateError, match="unsupported state schema_version '2'"):
        opened_by_v11(path)
    old = tmp_path / "old.sqlite"
    state_of_v11(old)
    opened_by_v11(old)  # its own state is fine, until this version has opened it once
    StateDB(old).close()
    with pytest.raises(StateError):
        opened_by_v11(old)


def test_state_of_an_older_version_is_upgraded_in_place(tmp_path):
    path, fresh = tmp_path / "state.sqlite", tmp_path / "fresh.sqlite"
    cid, rid = state_of_v11(path)
    StateDB(fresh).close()

    def objects(p):
        with sqlite3.connect(p) as db:
            found = set(db.execute("SELECT type, name, sql FROM sqlite_master"))
        db.close()
        return found

    with StateDB(path) as state:
        assert state.get_conversation_for_source("k") == cid and state.get_publish_request(rid)["status"] == "queued"
    assert schema_version(path) == "2" and objects(path) == objects(fresh)
    after = dump(path)
    StateDB(path).close()
    assert dump(path) == after  # once


def test_an_interrupted_upgrade_changes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "state.sqlite"
    state_of_v11(path)
    before = dump(path)
    with monkeypatch.context() as m:
        m.setattr("team_git.state._SCHEMA", _SCHEMA + "INSERT INTO no_such_table VALUES(1);\n")
        with pytest.raises(sqlite3.OperationalError):
            StateDB(path)
    assert dump(path) == before and schema_version(path) == "1"
    StateDB(path).close()
    assert schema_version(path) == "2"


def test_processes_upgrading_at_the_same_time(tmp_path):
    path = tmp_path / "state.sqlite"
    state_of_v11(path)
    with ThreadPoolExecutor(8) as pool:
        for state in pool.map(lambda _: StateDB(path), range(8)):
            state.close()
    assert schema_version(path) == "2"


@pytest.mark.parametrize("version", ["3", "0", "x"])
def test_unknown_state_is_refused_untouched(home, invoke, version):
    path = home / "state.sqlite"
    state_of_v11(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET v=?", (version,))
        db.commit()
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    db.close()
    before = path.read_bytes()
    assert before[18:20] == b"\x01\x01"  # the journal mode is part of the file: switching to WAL would be a change
    with pytest.raises(StateError, match="unsupported state schema_version"):
        StateDB(path)
    assert path.read_bytes() == before and not path.with_name("state.sqlite-wal").exists()
    # Read-only status: what the tables of another version mean is unknown, so it claims nothing.
    assert invoke("thread-status", "--thread", "t", status="error")["error_code"] == "state_unavailable"


def test_status_reads_state_before_and_after_the_upgrade(home, t3_store, invoke):
    path = home / "state.sqlite"
    with StateDB(path) as state:
        cid = state.create_conversation(binding_slug="bid")
        key = T3ProjectionAdapter(t3_store.root).source_key_for("t")
        state.bind_source_alias(cid, key, adapter="t3", store_id="s", native_id="t")
        state.enqueue_publish(
            cid, project_slug="bid", trigger="manual", actor="user", execute_after="2999-01-01T00:00:00Z"
        )
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE thread_grants")
        db.execute("UPDATE meta SET v='1' WHERE k='schema_version'")
    db.close()
    before = files_of(home)
    old = invoke("thread-status", "--thread", "t")["data"]
    assert files_of(home) == before and schema_version(path) == "1"
    assert old["share_state"] == "locked" and old["pending"]["kind"] == "cooldown"
    StateDB(path).close()
    before = files_of(home)
    assert invoke("thread-status", "--thread", "t")["data"] == old
    assert files_of(home) == before and schema_version(path) == "2"


@pytest.mark.parametrize("kind", [StateDB, TeamSearchIndex])
def test_many_processes_create_the_database_at_once(tmp_path, kind):
    for n in range(15):
        start = threading.Barrier(8)

        def first(_, path=tmp_path / f"{n}.sqlite", start=start):
            start.wait()
            kind(path).close()

        with ThreadPoolExecutor(8) as pool:
            list(pool.map(first, range(8)))


def test_waiting_for_the_database_has_an_end(tmp_path):
    path = tmp_path / "state.sqlite"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE x(y)")
        db.commit()
        db.execute("BEGIN EXCLUSIVE")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            StateDB(path, timeout=0.3)
        db.execute("ROLLBACK")
        StateDB(path, timeout=0.3).close()
    db.close()


def test_an_unsupported_database_keeps_its_journal_mode(tmp_path):
    path = tmp_path / "state.sqlite"
    state_of_v11(path)
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET v='3'")
        db.commit()
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone()[0] == "delete"
    db.close()
    before = path.read_bytes()
    assert before[18:20] == b"\x01\x01"
    with pytest.raises(StateError, match="unsupported state schema_version"):
        StateDB(path)
    assert path.read_bytes() == before and {p.name for p in tmp_path.glob("state*")} == {path.name}
    with sqlite3.connect(path) as db:
        db.execute("UPDATE meta SET v='1'")
    db.close()
    StateDB(path).close()
    assert schema_version(path) == "2" and path.read_bytes()[18:20] == b"\x02\x02"


def test_the_version_is_checked_again_inside_the_upgrade(tmp_path, monkeypatch):
    """A newer version may upgrade the file between the first look and the transaction."""
    path = tmp_path / "state.sqlite"
    state_of_v11(path)
    prepare_schema = StateDB._prepare_schema

    def upgraded_meanwhile(self):
        with sqlite3.connect(path) as db:
            db.execute("UPDATE meta SET v='3'")
        db.close()
        prepare_schema(self)

    monkeypatch.setattr(StateDB, "_prepare_schema", upgraded_meanwhile)
    with pytest.raises(StateError, match="unsupported state schema_version '3'"):
        StateDB(path)
    assert schema_version(path) == "3"


def test_crashed_publish_is_not_pending_forever(devices):
    a, _ = devices
    s = a.service
    a.conversation("t", "text")
    cid = s.resolve_conversation("thread:t")
    s.state.enqueue_publish(cid, project_slug="bid", trigger="manual", actor="t3x", status="pending", request_id="r")
    assert status(a, "t")["pending"]["kind"] == "publishing"
    with s.state.transaction() as c:
        c.execute("UPDATE publish_queue SET updated_at='2020-01-01T00:00:00Z'")
    assert status(a, "t")["pending"] is None


# ------------------------------------------------------------------------------------------------------------------ MCP


def test_mcp_surface_is_unchanged(devices):
    import asyncio

    a, _ = devices
    s = a.service
    six = {"team_feed", "team_search", "team_read", "team_fork", "team_stage", "team_sync"}
    tools = asyncio.run(mcp_server.build_server().list_tools())
    assert {t.name for t in tools} == set(mcp_server.TOOL_NAMES) == six and len(tools) == 6
    (stage,) = [t for t in tools if t.name == "team_stage"]
    assert set(stage.inputSchema["properties"]) == {"conversation_ref", "trigger", "request_id", "turns"}
    a.conversation("t", "text")
    s.register("bid", enabled_at=stamp(500), replace=True)  # also for a thread older than the registration
    r = mcp_server.TeamTools(service=s).team_stage("thread:t", trigger="manual")
    assert (r["status"], r["error_code"]) == ("held", MCP_APPROVAL)
    assert "thread_status" not in r["data"] and "project_candidate" not in r["data"]
    assert grant(a, "t") is None and status(a, "t")["pending"] is None
    approved = push(a, "t", request_id=r["request_id"], unlock=True)  # approving a model's request is a one-time push
    assert approved.status == "published" and approved.data["thread_status"]["share_state"] == "locked"


def test_native_follow_approval_does_not_unlock_the_t3_thread(devices):
    a, _ = devices
    a.enable("claude_code")
    s = a.service
    store = ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app")
    store.session("native-1", a.cwd, [Turn(1, "question", "answer")])
    s.discover_and_triage()
    (item,) = s.triage_list().data["items"]
    cid = item["conversation_id"]
    assert s.approve_triage(cid, project_slug="bid", follow=True).status == "published"
    assert s.state.get_conversation(cid)["publish_mode"] == "follow"
    a.t3.thread("t", driver="claudeAgent")
    a.t3.provider("t", "native-1", driver="claudeAgent")
    assert s.resolve_conversation("thread:t") == cid
    assert s.state.get_conversation(cid)["publish_mode"] == "manual"
    assert status(a, "t")["share_state"] == "locked" and status(a, "t")["previously_shared"]
