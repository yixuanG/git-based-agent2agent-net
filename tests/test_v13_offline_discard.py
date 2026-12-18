"""v1.3: what was saved while there was no remote is never delivered later.

A push sends the whole branch, and nobody judged those revisions by the rules of the day the remote appears. They are
discarded, the user is told once per conversation, and a new push goes through every check like any other.
"""

import sqlite3

import pytest
from fixtures import ClaudeStore, Turn, from_t3, git, stamp
from test_e2e_service_and_10priv1pub import devices as devices
from test_e2e_service_and_10priv1pub import pull, reachable, unlock
from test_v13_thread_lock import (
    another,
    auto,
    elsewhere,
    offline,
    online,
    picture,
    push,
    reregister,
    same_session,
    say,
    shared,
)

from team_git.git_sync import plumbing
from team_git.service import OFFLINE_DISCARDED, TeamGitService

DISCARDED = [OFFLINE_DISCARDED]


def waiting(device, tid, status="held"):
    with from_t3(device.service) as s:
        cid = s.resolve_conversation(f"thread:{tid}")
    return [i["held_reason"] for i in s.state.list_publish_queue(conversation_id=cid, status=status)]


def settle(device, rounds=3):
    """Everything the scheduler does by itself, for hours."""
    for _ in range(rounds):
        device.clock.tick(4 * 3600)
        device.service.sync()


def never_sent(device, secret):
    settle(device)
    return secret not in shared(device) and secret not in reachable(device.service.bare)


def saved_offline(device, tid, text, **kwargs):
    device.conversation(tid, text)
    r = push(device, tid, **kwargs)
    assert r.status == "published" and not r.data["pushed"] and not r.data["has_remote"], r
    return r


def tip(device):
    return plumbing.resolve_ref(device.service.bare, f"refs/heads/{device.service.branch}")


# ---------------------------------------------------------------------------------------------------- the discard rule


@pytest.mark.parametrize("sender", ["sync", "neighbour"])
def test_saved_without_a_remote_is_discarded_and_pushed_again(devices, sender):
    a, b = devices
    s = a.service
    offline(a)
    saved_offline(a, "t", "SAVED-OFFLINE")
    saved_offline(a, "other", "OTHER-THREAD")
    say(a, "t", "WRITTEN-LATER")
    online(a)
    if sender == "sync":
        r = s.sync()
        assert r.data["push"]["offline_discarded"] == 2 and shared(a) == b"", r
    else:
        a.conversation("neighbour", "TEXT-OF-NEIGHBOUR")
        r = push(a, "neighbour")
        assert r.status == "published" and r.data["pushed"] and r.data["offline_discarded"] == 2, r
        assert b"TEXT-OF-NEIGHBOUR" in shared(a)
    assert waiting(a, "t") == waiting(a, "other") == DISCARDED
    assert b"SAVED-OFFLINE" not in reachable(s.bare)
    assert not [c for c in s.state.list_catalog(branch=s.branch) if c["title"] in ("SAVED-OFFLINE", "OTHER-THREAD")]
    assert never_sent(a, b"SAVED-OFFLINE") and never_sent(a, b"OTHER-THREAD")
    assert s.sync_push().data["offline_discarded"] == 2  # told again until the user has decided

    r = push(a, "t")  # the conversation as it is now, under the rules of now
    assert r.status == "published" and r.data["pushed"] and r.data["offline_discarded"] == 1, r
    assert b"SAVED-OFFLINE" in shared(a) and b"WRITTEN-LATER" in shared(a) and b"OTHER-THREAD" not in shared(a)
    assert waiting(a, "t") == [] and waiting(a, "other") == DISCARDED
    assert all(x["ok"] for x in pull(b.service))


def test_a_discarded_revision_cannot_be_run_again(devices):
    """The held item tells the user what happened. It is no request: neither time nor a retry turns it into a push."""
    a, _ = devices
    s = a.service
    offline(a)
    saved_offline(a, "t", "SAVED-OFFLINE", unlock=True)
    online(a)
    s.sync_push()
    (item,) = s.state.list_publish_queue(status="held")
    assert (item["held_reason"], item["actor"], item["trigger"]) == (OFFLINE_DISCARDED, "user", "manual")
    assert s.state.get_sync_status(f"request_meta:{item['request_id']}") is None
    a.clock.tick(9999)
    assert s.process_due().data["processed"] == []
    assert never_sent(a, b"SAVED-OFFLINE")  # the thread is unlocked, but nothing in it is new
    r = push(a, "t", request_id=item["request_id"])
    assert (r.status, r.error_code) == ("held", OFFLINE_DISCARDED)
    r = push(a, "t", request_id=item["request_id"], confirmed_binary_paths=["x.png"])
    assert (r.status, r.error_code) == ("held", "request_meta_missing") and shared(a) == b""
    say(a, "t", "NEW-TURN")  # automatic publishing goes on with what is new, and takes the rest along
    settle(a)
    assert b"NEW-TURN" in shared(a) and b"SAVED-OFFLINE" in shared(a) and waiting(a, "t") == []


def test_a_crash_between_telling_and_discarding(devices, monkeypatch):
    a, _ = devices
    s = a.service
    offline(a)
    saved_offline(a, "t", "SAVED-OFFLINE")
    online(a)
    with monkeypatch.context() as m:
        m.setattr(plumbing, "set_ref", lambda *x, **k: (_ for _ in ()).throw(RuntimeError("crash")))
        with pytest.raises(RuntimeError):
            s.sync_push()
    a.restart().sync_push()
    assert waiting(a, "t") == DISCARDED and shared(a) == b"" and tip(a) is None


# ------------------------------------------------------------------------------------------------------- the three guards


@pytest.mark.parametrize("parent", ["discarded", "delivered"])
def test_a_fork_never_names_a_discarded_origin(devices, parent):
    """Receivers refuse a whole branch that names an origin they cannot find."""
    a, b = devices
    s = a.service
    if parent == "discarded":
        offline(a)
    a.conversation("parent", "PARENT")
    origin = push(a, "parent").data
    if parent == "delivered":
        offline(a)
    a.conversation("child", "CHILD")
    forked = {"author": s.config.author, "device_id": s.config.device_id, "git_commit": origin["commit"]}
    forked |= {"share_id": origin["share_id"], "revision_id": origin["revision_id"]}
    s.state.update_metadata(s.resolve_conversation("thread:child"), forked_from=forked)
    assert push(a, "child").status == "published"
    online(a)
    s.sync_push()
    assert b"CHILD" not in shared(a)
    r = push(a, "child")
    assert r.status == "published" and r.data["pushed"], r
    (child,) = [x for x in plumbing.list_branch_revisions(a.remote, f"refs/heads/{s.branch}") if x["title"] == "CHILD"]
    assert child["forked_from"] == (None if parent == "discarded" else forked)
    assert all(x["ok"] for x in pull(b.service))


def test_whether_there_is_a_remote_is_asked_once_per_publish(devices, monkeypatch):
    """A remote that appears while a publish runs must not turn what was saved before into a delivery."""
    a, _ = devices
    offline(a)
    saved_offline(a, "old", "SAVED-OFFLINE")
    online(a)
    a.conversation("new", "NEW-THREAD")
    has_remote, asked = TeamGitService._has_remote, []

    def appears_meanwhile(self):
        asked.append(True)
        return len(asked) > 1 and has_remote(self)

    monkeypatch.setattr(TeamGitService, "_has_remote", appears_meanwhile)
    r = push(a, "new")
    assert len(asked) > 1 and r.status == "published" and not r.data["pushed"] and shared(a) == b"", r
    assert never_sent(a, b"SAVED-OFFLINE") and waiting(a, "old") == waiting(a, "new") == DISCARDED


def test_nothing_unsent_travels_below_a_push(devices, monkeypatch):
    a, _ = devices
    s = a.service
    offline(a)
    saved_offline(a, "old", "SAVED-OFFLINE")
    online(a)
    a.conversation("new", "NEW-THREAD")
    before = tip(a)
    with monkeypatch.context() as m:  # whatever made the cleanup miss it
        m.setattr(TeamGitService, "_reconcile_own_branch", lambda self, has_remote=None: True)
        r = push(a, "new")
        assert (r.status, r.error_code, r.retryable) == ("held", "unsent_revisions", True), r
        p = s.sync_push().data["push"]
        assert (p["ok"], p["error_code"]) == (False, "unsent_revisions")
    assert shared(a) == b"" and tip(a) == before
    r = push(a, "new")
    assert r.status == "published" and r.data["pushed"] and b"SAVED-OFFLINE" not in shared(a)


@pytest.mark.parametrize("sender", ["push", "sync"])
def test_a_remote_that_lost_what_it_confirmed(devices, sender):
    """Unsent is what the remote never confirmed, not what it lacks today: neither sent again nor wiped."""
    a, _ = devices
    s = a.service
    a.conversation("t", "CONFIRMED")
    assert push(a, "t").data["pushed"]
    confirmed = tip(a)
    git(a.remote, "update-ref", "-d", f"refs/heads/{s.branch}")
    say(a, "t", "WRITTEN-LATER")
    r = push(a, "t") if sender == "push" else s.sync_push()
    assert r.error_code == "branch_diverged" and r.retryable, r
    assert shared(a) == b"" and tip(a) == confirmed and s.state.list_catalog()
    assert OFFLINE_DISCARDED not in [i["held_reason"] for i in s.state.list_publish_queue(status="held")]
    git(a.remote, "update-ref", f"refs/heads/{s.branch}", confirmed)  # restored by whoever removed it
    assert push(a, "t").data["pushed"] and b"WRITTEN-LATER" in shared(a)


# --------------------------------------------------------------- privacy: nothing saved offline reaches the team later


@pytest.mark.parametrize("sender", ["sync", "neighbour"])
def test_a_thread_that_joined_since_needs_consent(devices, sender):
    a, _ = devices
    offline(a)
    saved_offline(a, "t", "ORIGINAL")
    a.conversation("t2", "ORIGINAL")
    same_session(a, "t", "t2")
    online(a)
    assert push(a, "t").error_code == "merged_thread_locked"
    if sender == "sync":
        a.service.sync_push()
    else:
        a.conversation("neighbour", "TEXT-OF-NEIGHBOUR")
        assert push(a, "neighbour").data["pushed"]
    assert DISCARDED[0] in waiting(a, "t") and never_sent(a, b"ORIGINAL")
    assert push(a, "t").error_code == "merged_thread_locked" and b"ORIGINAL" not in shared(a)
    assert a.service.unlock_thread("thread:t2").status == "ok"
    r = push(a, "t")  # now every thread has consent: the locked one is unlocked, the other one is named
    assert r.status == "published" and b"ORIGINAL" in shared(a), r


@pytest.mark.parametrize("stop", ["lock_thread", "mark_private", "paused", "unshare"])
def test_what_the_user_stopped_stays_stopped(devices, stop):
    a, _ = devices
    s = a.service
    offline(a)
    sid = saved_offline(a, "t", "STOPPED", unlock=True).data["share_id"]
    saved_offline(a, "keep", "KEEP-ME")
    if stop == "paused":
        with another(a) as other:
            other.state.set_publish_mode(other.resolve_conversation("thread:t"), "paused")
    elif stop == "unshare":
        assert s.unshare(sid).status == "ok"
    else:
        elsewhere(a, stop, "t")
    online(a)
    assert never_sent(a, b"STOPPED") and b"KEEP-ME" not in shared(a)
    assert waiting(a, "t") == (DISCARDED if stop == "lock_thread" else []) and waiting(a, "keep") == DISCARDED
    if stop != "lock_thread":  # locking stops automation; a push by hand is a decision of its own
        r = push(a, "t")
        assert r.status == "held" and r.error_code in ("private", "publishing_paused") and b"STOPPED" not in shared(a)
    assert push(a, "keep").data["pushed"] and b"KEEP-ME" in shared(a) and b"STOPPED" not in shared(a)


def test_withdrawing_after_the_remote_appeared(devices):
    a, _ = devices
    s = a.service
    offline(a)
    sid = saved_offline(a, "t", "WITHDRAWN").data["share_id"]
    online(a)
    r = s.unshare(sid)
    assert r.status == "ok" and r.data["commit"] is None  # the team never got it: there is nothing to mark
    assert never_sent(a, b"WITHDRAWN") and waiting(a, "t") == []
    assert push(a, "t").error_code == "publishing_paused"


@pytest.mark.parametrize("back", [False, True])
def test_unregistering_covers_what_was_pushed_by_hand(devices, back):
    """Such a thread has no grant that could be revoked."""
    a, _ = devices
    offline(a)
    saved_offline(a, "t", "UNREGISTERED")
    reregister(a, gone=True)
    kwargs = {"allowed_roots": [str(a.cwd)], "t3_project_ids": ["proj"]}
    if back:
        with another(a) as other:
            assert other.register("bid", enabled_at="2020-01-01T00:00:00Z", **kwargs).status == "ok"
    online(a)
    a.service.sync_push()
    assert shared(a) == b"" and waiting(a, "t") == DISCARDED
    if not back:  # registering again later does not revive it either
        assert push(a, "t").error_code == "unregistered_t3_project"
        with another(a) as other:
            assert other.register("bid", enabled_at=stamp(-9), **kwargs).status == "ok"
    assert never_sent(a, b"UNREGISTERED")
    assert push(a, "t").status == "published" and b"UNREGISTERED" in shared(a)


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"t3_project_ids": ["another"]}, "unregistered_t3_project"),
        ({"enabled_sources": ["codex"]}, "source_not_enabled"),
        ("roots", "cwd_outside_allowed_roots"),
    ],
)
def test_the_scope_of_the_project_is_the_current_one(devices, change, reason):
    a, _ = devices
    offline(a)
    saved_offline(a, "t", "OUT-OF-SCOPE")
    if change == "roots":
        (a.cwd.parent / "elsewhere").mkdir()
        change = {"allowed_roots": [str(a.cwd.parent / "elsewhere")]}
    reregister(a, **change)
    online(a)
    a.service.sync_push()
    assert shared(a) == b"" and never_sent(a, b"OUT-OF-SCOPE")
    assert push(a, "t").error_code == reason and shared(a) == b""


@pytest.mark.parametrize("change", ["private", "deleted"])
@pytest.mark.parametrize("how", ["cited", "side_chat"])
def test_a_thread_inside_the_revision_was_hidden_since(devices, how, change):
    a, _ = devices
    offline(a)
    if how == "cited":
        a.conversation("inner", "QUOTED")
        a.t3.thread("t", forkedFrom={"threadId": "inner"})
    else:
        a.t3.thread("t")
        a.t3.thread("inner", parent="t", relation="side_chat", sidechat=True)
        a.t3.qa("inner", 1, "QUOTED", "reply")
    a.t3.qa("t", 1, "PARENT", "reply")
    r = push(a, "t")
    assert r.status == "published", r
    if how == "side_chat":
        assert b"QUOTED" in reachable(a.service.bare)
    if change == "private":
        elsewhere(a, "mark_private", "inner")
    else:
        with sqlite3.connect(a.t3.db) as db:
            db.execute(
                "UPDATE orchestration_v2_projection_threads SET deleted_at=? WHERE thread_id='inner'", (stamp(),)
            )
        db.close()
    online(a)
    a.service.sync_push()
    assert shared(a) == b"" and never_sent(a, b"QUOTED")
    push(a, "t")  # whatever becomes of it now is decided by the source as it is today
    assert b"QUOTED" not in shared(a)


@pytest.mark.parametrize("rule", ["forbidden_term", "ignore", "binary"])
def test_the_rules_of_today_apply_to_the_new_push(devices, rule):
    a, _ = devices
    offline(a)
    if rule == "binary":
        reregister(a, binary_policy="auto")
        picture(a, "t")
    else:
        a.t3.thread("t", title="about BLUEBIRD")
        a.t3.qa("t", 1, "LEFT-OUT", "x")
        a.t3.qa("t", 2, "CHOSEN and BLUEBIRD", "y")
        (a.cwd / "notes.txt").write_bytes(b"IGNORED-LATER")  # changed by the agent: can be left out by a rule
        a.change("t", 2, a.cwd / "notes.txt")
    assert push(a, "t", turn_range=None if rule == "binary" else "2").status == "published"
    if rule == "forbidden_term":
        reregister(a, forbidden_terms=["BLUEBIRD"])
    elif rule == "ignore":
        (a.cwd / ".teamshareignore").write_text("notes.txt\n", encoding="utf-8")
    else:
        reregister(a, binary_policy="confirm")
    online(a)
    settle(a)
    assert shared(a) == b"" and waiting(a, "t") == DISCARDED
    r = push(a, "t", turn_range=None if rule == "binary" else "2")
    if rule == "binary":
        assert r.error_code == "confirm_required" and shared(a) == b""
        return
    sent = shared(a)
    assert r.status == "published" and b"CHOSEN" in sent and b"LEFT-OUT" not in sent, r
    assert (b"BLUEBIRD" in sent, b"IGNORED-LATER" in sent) == (rule == "ignore", rule == "forbidden_term")


@pytest.mark.parametrize("disabled", [False, True])
def test_a_native_conversation_saved_offline(devices, disabled):
    a, _ = devices
    a.enable("claude_code")
    s = a.service
    offline(a)
    ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app").session("n", a.cwd, [Turn(1, "NATIVE", "answer")])
    s.discover_and_triage()
    (item,) = s.triage_list().data["items"]
    cid = item["conversation_id"]
    assert s.approve_triage(cid, project_slug="bid").status == "published"
    if disabled:
        reregister(a, enabled_sources=["t3"])
    online(a)
    assert never_sent(a, b"NATIVE")  # approved to follow, but nothing in it is new
    assert [i["held_reason"] for i in s.state.list_publish_queue(conversation_id=cid, status="held")] == DISCARDED
    a.clock.tick()
    r = a.service.stage(cid, now=True, actor="cli")
    if disabled:
        assert r.status == "held" and shared(a) == b"", r
    else:
        assert r.status == "published" and b"NATIVE" in shared(a), r


def test_automation_does_not_bring_back_what_was_discarded(devices):
    a, _ = devices
    offline(a)
    a.conversation("timer", "BY-TIMER")
    unlock(a, "timer")
    assert auto(a, "timer").status == "published"
    reregister(a, auto_publish=False)
    online(a)
    assert never_sent(a, b"BY-TIMER") and waiting(a, "timer") == DISCARDED
    say(a, "timer", "NEW-TURN")
    assert never_sent(a, b"BY-TIMER") and never_sent(a, b"NEW-TURN")
    assert push(a, "timer").data["pushed"] and b"BY-TIMER" in shared(a)
