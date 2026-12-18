"""v1.3: a crash or a race at the worst moment sends nothing the user did not ask for (round-7 review)."""

import pytest
from fixtures import git
from test_e2e_service_and_10priv1pub import devices as devices
from test_v13_offline_discard import saved_offline
from test_v13_thread_lock import elsewhere, offline, online, push, say, shared, status

from team_git.service import TeamGitService

CHANGED = ("held", "content_changed_since_request")


def crash(*args, **kwargs):
    raise RuntimeError("crash")


def selected_turn(device):
    device.t3.thread("t")
    device.t3.qa("t", 1, "NEVER-SELECTED", "reply")
    device.t3.qa("t", 2, "SELECTED-TURN", "reply")
    return device.service


def test_a_crash_while_queueing_leaves_no_request(devices, monkeypatch):
    """The queue row and what it selects are written together: a row alone would mean the whole thread."""
    a, _ = devices
    s = selected_turn(a)
    with monkeypatch.context() as m:
        m.setattr(TeamGitService, "_save_request_meta", crash)
        with pytest.raises(RuntimeError):
            s.stage("thread:t", actor="cli", turn_range="2", now=False)
    s = a.restart()
    a.clock.tick(500)
    assert s.process_due().data["processed"] == [] and not s.queue_status().data["items"]
    assert shared(a) == b""


def test_a_request_without_its_record_is_never_the_whole_thread(devices):
    a, _ = devices
    s = selected_turn(a)
    rid = s.stage("thread:t", actor="cli", turn_range="2", now=False).request_id
    s.state.set_sync_status(f"request_meta:{rid}", None)  # lost, or written by a version that crashed in between
    a.clock.tick(500)
    (done,) = s.process_due().data["processed"]
    assert (done["status"], done["error_code"]) == ("held", "request_meta_missing")
    a.clock.tick(9999)
    assert s.process_due().data["processed"] == [] and shared(a) == b""


def test_the_first_push_sends_what_the_user_saw(devices, monkeypatch):
    """A message written after the click and before the publish read the thread needs a push of its own."""
    a, _ = devices
    a.conversation("t", "REQUESTED")
    publish = TeamGitService._publish

    def late(self, *args, **kwargs):
        say(a, "t", "AFTER-REQUEST")
        return publish(self, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(TeamGitService, "_publish", late)
        r = push(a, "t")
    assert (r.status, r.error_code) == CHANGED and shared(a) == b""
    r = push(a, "t")
    assert r.status == "published" and b"AFTER-REQUEST" in shared(a)


def test_a_request_of_an_older_version_waits_for_a_new_push(devices):
    """v1.2 recorded only the selection. Nothing tells what the user saw then, so nothing is sent on its behalf."""
    a, _ = devices
    s = a.service
    a.conversation("t", "ORIGINAL")
    path = a.cwd / "notes.txt"
    path.write_text("FIRST-CONTENT")
    a.change("t", 1, path)
    cid = s.resolve_conversation("thread:t")
    item = s.state.enqueue_publish(cid, project_slug="bid", trigger="manual", actor="cli")
    s.state.set_sync_status(f"request_meta:{item['request_id']}", {"turn_range": None, "confirmed_binary_paths": []})
    path.write_text("AFTER-REQUEST")
    s = a.restart()
    a.clock.tick(500)
    (done,) = s.process_due().data["processed"]
    assert (done["status"], done["error_code"]) == CHANGED and shared(a) == b""
    assert s.thread_status("t")["share_state"] == "locked"
    assert push(a, "t").status == "published" and b"AFTER-REQUEST" in shared(a)


@pytest.mark.parametrize("sender", ["sync", "push"])
def test_a_remote_that_lost_the_branch_is_not_sent_it_again(devices, monkeypatch, sender):
    """The remote must still have what it confirmed in the very moment it takes more: git checks that itself."""
    a, _ = devices
    s = a.service
    a.conversation("t", "PREVIOUSLY-SENT")
    assert push(a, "t").data["pushed"]
    assert s.mark_private("thread:t").status == "ok"
    a.conversation("next", "NEXT")
    unsent = TeamGitService._unsent_revisions

    def reset(self, tip):  # the last look at the remote is over
        result = unsent(self, tip)
        if git(a.remote, "for-each-ref", f"refs/heads/{s.branch}"):
            git(a.remote, "update-ref", "-d", f"refs/heads/{s.branch}")
        return result

    monkeypatch.setattr(TeamGitService, "_unsent_revisions", reset)
    if sender == "sync":
        r = s.sync_push()
        assert not r.data["push"]["ok"], r
    else:
        r = push(a, "next")
        assert (r.status, r.error_code) == ("queued", "push_failed"), r
    assert shared(a) == b""
    assert s.sync_push().error_code == "branch_diverged" and shared(a) == b""


def test_a_crash_while_forgetting_a_discarded_revision(devices, monkeypatch):
    """Catalog and share state forget it together: one without the other reports a push that sent nothing."""
    a, _ = devices
    s = a.service
    offline(a)
    saved_offline(a, "t", "SAVED")
    online(a)
    forget = type(s.state).delete_catalog

    def forget_and_crash(self, *args):
        forget(self, *args)
        raise RuntimeError("crash")

    with monkeypatch.context() as m:
        m.setattr(type(s.state), "delete_catalog", forget_and_crash)
        with pytest.raises(RuntimeError):
            s.sync_push()
    a.restart()
    r = push(a, "t", unlock=True)
    assert r.status == "published" and r.data["pushed"] and not r.data["unchanged"], r
    say(a, "t", "NEW")
    assert push(a, "t").data["pushed"] and b"SAVED" in shared(a) and b"NEW" in shared(a)


def test_a_lock_during_a_fork_split_is_not_lost(devices, monkeypatch):
    """Round 8: a push that splits a T3 fork publishes nothing; a lock that lands meanwhile stays in force."""
    a, _ = devices
    s = a.service
    a.conversation("t1", "PARENT")
    a.t3.provider("t1", "native-1")
    first = push(a, "t1", unlock=True)
    assert first.status == "published", first
    cid = first.data["conversation_id"]
    a.conversation("t2", "CHILD-TEXT", forkedFrom={"threadId": "t1", "type": "run"})
    a.t3.provider("t2", "native-1")
    assert s.resolve_conversation("thread:t2") == cid
    split = TeamGitService._split_fork

    def lock_meanwhile(self, *args, **kwargs):
        elsewhere(a, "lock_thread", "t2")
        say(a, "t2", "AFTER-LOCK")
        return split(self, *args, **kwargs)

    monkeypatch.setattr(TeamGitService, "_split_fork", lock_meanwhile)
    r = push(a, "t2", unlock=True, expect_generation=status(a, "t2")["generation"])
    assert (r.status, r.error_code) == ("held", "conversation_split"), r
    assert b"AFTER-LOCK" not in shared(a) and b"CHILD-TEXT" not in shared(a)
    assert status(a, "t2")["share_state"] == "locked"
    parent = r.request_id.removesuffix(":fork")
    # Settled, not left pending/queued (the lock elsewhere already cancelled it; that must stand).
    assert s.state.get_publish_request(parent)["status"] in ("held", "cancelled")
    assert s.process_due().status != "published" and b"AFTER-LOCK" not in shared(a)
