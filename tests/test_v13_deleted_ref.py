"""A deleted thread that is only cited as a context pointer no longer blocks sharing (same project, not private)."""

from __future__ import annotations

import sqlite3

import pytest
from fixtures import stamp
from test_e2e_service_and_10priv1pub import devices as devices
from test_v13_thread_lock import elsewhere, push, shared


def delete(device, tid):
    with sqlite3.connect(device.t3.db) as db:
        db.execute("UPDATE orchestration_v2_projection_threads SET deleted_at=? WHERE thread_id=?", (stamp(), tid))
    db.close()


def cite(device, tid, cited):
    device.t3.message(
        tid,
        13,
        "user",
        f"[gone](t3-context://v1/thread/thread_{cited}) CITING-TEXT",
        context={"records": [{"kind": "thread", "threadId": cited, "title": "gone"}]},
    )


def test_a_deleted_thread_of_the_same_project_cited_as_context_does_not_block(devices):
    a, _ = devices
    a.conversation("gone", "GONE-BODY")
    delete(a, "gone")
    a.conversation("t", "PARENT")
    cite(a, "t", "gone")
    r = push(a, "t")
    assert r.status == "published", r
    assert b"CITING-TEXT" in shared(a)
    assert b"GONE-BODY" not in shared(a)


@pytest.mark.parametrize("how", ["cross_project", "private", "forked_from"])
def test_other_deleted_citations_still_block(devices, how):
    a, _ = devices
    if how == "cross_project":
        a.t3.project(a.cwd.parent / "personal", "personal")
        a.conversation("gone", "GONE-BODY", project="personal")
    else:
        a.conversation("gone", "GONE-BODY")
    if how == "private":
        elsewhere(a, "mark_private", "gone")
    delete(a, "gone")
    if how == "forked_from":
        a.conversation("t", "PARENT", forkedFrom={"threadId": "gone"})
    else:
        a.conversation("t", "PARENT")
    cite(a, "t", "gone")
    r = push(a, "t")
    assert r.status == "held" and r.error_code in ("restricted_cross_thread_ref", "unverified_origin"), r
    assert b"CITING-TEXT" not in shared(a) and b"GONE-BODY" not in shared(a)
