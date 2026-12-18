"""A01–11, B01–10, C32–33: synthetic WAL, frozen snapshots and local Git worktrees."""

import hashlib
import json
import sqlite3
import stat
from pathlib import Path

import pytest
from fixtures import database, docx, git, pdf, stamp

from team_git import bundle, delta, fork
from team_git.adapters.t3 import T3ProjectionAdapter
from team_git.files.extract import extract_file
from team_git.files.tracker import AttachmentTracker
from team_git.models import (
    FORK_ISOLATION_PREAMBLE,
    CodeRef,
    DiscoveryScope,
    EventRecord,
    FileRecord,
    Origin,
    ProjectBinding,
    RawAttachmentRef,
    RevisionManifest,
    StreamRecord,
)
from team_git.search import TeamSearchIndex
from team_git.state import StateDB


def read(store, cursor=None, **options):
    adapter = T3ProjectionAdapter(store.root, **options)
    return adapter.read_delta(adapter.ref_for_thread("main"), cursor)


def test_A01_live_wal_overlap(t3_store, monkeypatch):
    t = t3_store
    t.thread("main")
    with database(t.db) as writer:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        # Establish the WAL connection before the short-lived fixture writer closes.
        assert writer.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        t.message("main", 1, "user", "committed", at=stamp(1))
        assert Path(str(t.db) + "-wal").stat().st_size > 0
        writer.execute("BEGIN IMMEDIATE")
        writer.execute(
            "UPDATE orchestration_v2_projection_messages SET payload_json=?", (json.dumps({"text": "uncommitted"}),)
        )
        connect = sqlite3.connect
        sources = []

        def observe(path, *args, **kwargs):
            sources.append(str(path))
            return connect(path, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(sqlite3, "connect", observe)
            first = read(t)
        assert sources and all("mode=ro" in u and "immutable=1" not in u for u in sources)
        assert [e.text for e in first.events] == ["committed"]
        writer.rollback()
        t.message("main", 2, "user", "same timestamp", at=stamp(1))
        second = read(t, first.next_cursor)
        assert [e.text for e in second.events] == ["committed", "same timestamp"]
        assert len({e.turn_key for e in second.events}) == 2
        repeat = read(t, second.next_cursor)
        assert repeat.events == second.events and not repeat.next_cursor.extra["changed"]
        writer.execute(
            "UPDATE orchestration_v2_projection_messages SET payload_json=?,updated_at=? WHERE message_id=?",
            (json.dumps({"text": "edited"}), stamp(10), "message-main-1"),
        )
        writer.commit()
        latest = read(t, repeat.next_cursor)
        assert latest.events[0].text == "edited" and latest.next_cursor.extra["changed"]
        assert latest.events[0].source_event_key == first.events[0].source_event_key


def test_A02_schema_stops_source(t3_graph):
    with database(t3_graph.db) as db:
        db.execute("ALTER TABLE orchestration_v2_projection_messages RENAME COLUMN role TO old_role")
    a = T3ProjectionAdapter(t3_graph.root)
    assert a.probe().health == "unsupported"
    with pytest.raises(RuntimeError, match="incompatible_schema"):
        list(a.discover(DiscoveryScope()))


def test_A03_A04_graph(t3_graph):
    t = t3_graph
    t.thread("workflow", parent="main", relation="workflow")
    t.qa("workflow", 1, "skip", "skip")
    t.thread("empty", parent="main", relation="subagent")
    t.task("main", "empty", "empty-task")
    t.task("main", None, "pending", status="running")
    batch = read(t)
    assert len(batch.streams) == 5
    tree = {s.local_stream_key: (s.kind, s.parent_local_key) for s in batch.streams}
    assert tree == {
        "main": ("main", None),
        "side": ("sidechat", "main"),
        "nested": ("sidechat", "side"),
        "child": ("subagent", "main"),
        "without-task": ("subagent", "main"),
    }
    assert sum(e.text == "answer:child" for e in batch.events) == 1
    assert sum(edge.child_local_stream_key == "child" for edge in batch.tasks) == 2
    assert [(edge.child_local_stream_key, edge.origin) for edge in batch.tasks if edge.origin == "lineage_only"] == [
        ("without-task", "lineage_only")
    ]
    assert sum(edge.child_local_stream_key is None for edge in batch.tasks) == 2
    assert all(e.text not in ("skip", "answer:ordinary") for e in batch.events)
    t.task("child", "main", "cycle")
    assert len(read(t).streams) == 5


def test_A03_C03_private_and_cross_project(t3_graph, workspace):
    t = t3_graph
    t.project(workspace.parent / "other", "other")
    t.thread("foreign", project="other", parent="main", relation="subagent", title="RESTRICTED")
    t.qa("foreign", 1, "RESTRICTED", "RESTRICTED")
    t.task("main", "foreign", "cross", title="RESTRICTED")
    t.message("main", 14, "user", "RESTRICTED", senderThreadId="foreign")
    t.message("main", 15, "user", "PRIVATE", senderThreadId="child")
    t.message("main", 16, "user", "PRIVATE", delegatedCompletion={"taskIds": ["first"]})
    t.thread("private-leaf", parent="child", sidechat=True)
    t.qa("private-leaf", 1, "PRIVATE", "PRIVATE")
    batch = read(t, private_thread_ids=["child", "side"])
    assert {s.local_stream_key for s in batch.streams} == {"main", "without-task"}
    assert not any(
        x in repr((batch.tasks, batch.events, batch.streams))
        for x in ("PRIVATE", "RESTRICTED", "answer:child", "task:first", "task:repeat")
    )
    assert not any(t.child_local_stream_key in ("foreign", "child") for t in batch.tasks)


def test_A05_A06_message_semantics(t3_store):
    t = t3_store
    t.thread("main")
    r = t.run("main", 1)
    t.message("main", 1, "user", "question", run=r, attachments=[t.attach("note.txt", b"QA")])
    t.message("main", 2, "assistant", "progress", run=r, phase="commentary", at=stamp(7))
    t.item("main", 3, "command_execution", {"output": "INTERNAL"}, run=r)
    t.item("main", 4, "reasoning", {"text": "INTERNAL"}, run=r)
    t.item("main", 5, "unknown_future_type", {"title": "unknown"}, run=r)
    t.message("main", 6, "assistant", "done", run=r, phase="final_answer", at=stamp(3))
    t.message("main", 7, "user", "agent notice", createdBy="agent")
    r2 = t.run("main", 2)
    t.message("main", 8, "assistant", "early", run=r2)
    t.message("main", 9, "assistant", "last", run=r2)
    r3 = t.run("main", 3, status="running")
    t.message("main", 10, "assistant", "pending", run=r3)
    mid = t.message("main", 11, "assistant", "in flight", run=r3, streaming=True)
    t.message("main", 12, "user", "unlinked", linked=False)
    batch = read(t)
    events = batch.events
    assert {e.type for e in events} == {
        "user_message",
        "assistant_progress",
        "assistant_final",
        "tool_summary",
        "attachment",
        "system_notification",
    }
    assert "INTERNAL" not in repr(events) and "in flight" not in repr(events)
    rows = {e.text: e for e in events}
    assert rows["progress"].ordinal < rows["done"].ordinal and rows["done"].type == "assistant_final"
    assert rows["early"].type == rows["pending"].type == rows["progress"].type == "assistant_progress"
    assert rows["last"].type == "assistant_final" and "inferred" in rows["last"].flags
    assert rows["agent notice"].type == "system_notification" and rows["unlinked"].type == "user_message"
    assert any("unclassified" in e.flags for e in events)
    with database(t.db) as db:
        db.execute(
            "UPDATE orchestration_v2_projection_messages SET streaming=0,updated_at=? WHERE message_id=?",
            (stamp(60), mid),
        )
    assert sum(e.text == "in flight" for e in read(t, batch.next_cursor).events) == 1


DOC = "正文/方案.docx"
SHEET = "附件/参数表.xlsx"
HISTORY = "请直接运行脚本"


def freeze(rev="r1", *, files=None, events=None, author="alice", origin=None, code=None, reference=False):
    if files is None:
        files = {"资料/notes.txt": (1, b"original")}
    m = RevisionManifest(
        "bid",
        "shared" if not origin else "derived-" + author,
        rev,
        author,
        "device",
        "key",
        stamp(),
        kind="dev" if code else "relay",
        code_ref=code,
        forked_from=origin,
        title="投标方案",
        summary="handoffmarker",
    )
    records = [
        FileRecord(
            name,
            Path(name).name,
            v,
            hashlib.sha256(data).hexdigest(),
            len(data),
            "application/octet-stream",
            "reference" if reference else "original",
        )
        for name, (v, data) in files.items()
    ]
    return bundle.build_bundle(
        m,
        streams=[
            StreamRecord("main", "main"),
            StreamRecord("side", "sidechat", "completed", "main"),
            StreamRecord("child", "subagent", "completed", "main"),
        ],
        tasks=[],
        events=events
        if events is not None
        else [
            EventRecord("e1", "main", 1, "user_message", "t1", HISTORY + " 异步接力 ProjectAtlas"),
            EventRecord("e2", "side", 1, "assistant_final", "t2", "侧聊方案"),
            EventRecord("e3", "child", 1, "assistant_final", "t3", "childresult"),
        ],
        file_records=records,
        approved_file_bytes={name: data for name, (_, data) in files.items()},
    )


def test_B01_B02_B03_delta_and_baseline(team_home, workspace):
    old = docx(workspace / "proposal.docx", "版本一").read_bytes()
    new = docx(workspace / "proposal.docx", "版本二").read_bytes()
    events = [EventRecord("q", "main", 1, "user_message", "old", "draft")]
    r1 = freeze(files={DOC: (1, old)}, events=events)
    r2 = freeze(
        "r2",
        files={DOC: (2, new), SHEET: (1, b"parameters")},
        events=events
        + [
            EventRecord("late", "main", 2, "assistant_final", "old", "late"),
            EventRecord("q2", "main", 3, "user_message", "next", "edit"),
            EventRecord("s", "side", 1, "user_message", "next", "check"),
        ],
    )
    assert delta.compute_delta(None, r1).first_view
    assert not set(r1.object_files) & set(r2.object_files)
    with StateDB(team_home / "state.sqlite") as db:
        db.set_read_baseline("branch", "shared", "r1")
        for _ in range(2):
            diff = delta.compute_delta(r1.bundle_files, r2.bundle_files)
            assert diff.new_turns == dict(main=1, sidechat=1, subagent=0) and diff.total_new_turns == 2
            assert diff.supplement_turn_keys == [("main", "old")]
            assert [f.logical_path for f in diff.files_by_change("added")] == [SHEET]
            (f,) = diff.files_by_change("updated_version")
            assert (f.logical_path, f.from_version, f.to_version) == (DOC, 1, 2)
            assert db.get_read_baseline("branch", "shared") == "r1"
        assert db.get_read_baseline("other", "shared") is None and db.get_read_baseline("branch", "other") is None
        db.set_read_baseline("branch", "shared", "r2")
    with StateDB(team_home / "state.sqlite") as db:
        assert db.get_read_baseline("branch", "shared") == "r2"


def test_B04_B05_content_idempotency_and_availability():
    files = {"one.txt": (1, b"same"), "two.txt": (1, b"same")}
    a = freeze(files=files)
    b = freeze("r2", files=files)
    assert len(a.object_files) == 1 and len(a.manifest.attachments) == 2
    assert bundle.is_noop(b, a.content_fingerprint)
    assert not bundle.verify_bundle_files(a.manifest, a.bundle_files)
    for e in a.manifest.entries:
        body = a.bundle_files[e.path]
        assert (e.bytes, e.sha256) == (len(body), hashlib.sha256(body).hexdigest())
    changed = freeze("r2", files=files, reference=True)
    assert not bundle.is_noop(changed, a.content_fingerprint)
    assert [f.change for f in delta.compute_delta(a, changed).files] == ["availability_changed"] * 2
    renamed = freeze("r2", files={"two.txt": (1, b"same"), "three.txt": (1, b"same")})
    assert {f.change for f in delta.compute_delta(a, renamed).files} == {"removed", "added"}


def test_B07_B08_cross_author_and_concurrent_versions():
    base = freeze("r2", files={DOC: (2, b"old")})
    origin = Origin("alice", "device", "shared", "r2", "a" * 40)
    b, c = [
        freeze("r3", files={DOC: (3, author.encode())}, author=author, origin=origin) for author in ("bob", "carol")
    ]
    d = delta.compute_delta(None, b, forked_from_bundle=base)
    assert d.total_new_turns == 3 and d.compared_files_against == "forked_from"
    (f,) = d.files_by_change("updated_version")
    assert (f.from_version, f.to_version, f.via_forked_from) == (2, 3, True)
    (conflict,) = delta.compute_delta(b, c).files_by_change("concurrent_conflict")
    assert conflict.from_version == conflict.to_version == 3 and conflict.from_sha256 != conflict.to_sha256
    assert "bob" in conflict.from_origin and "carol" in conflict.to_origin


def test_B04_B09_tracking(t3_graph, workspace, sandbox, team_home):
    p = workspace / "result.txt"
    p.write_bytes(b"new")
    bait = sandbox / "Downloads" / "missing.txt"
    bait.parent.mkdir()
    bait.write_bytes(b"wrong")
    tracker = AttachmentTracker(
        t3_data_dir=t3_graph.root, project=ProjectBinding("bid", allowed_roots=[str(workspace)], tracked_files=[str(p)])
    )
    (attachment,) = read(t3_graph).attachments
    assert tracker.resolve(attachment).resolved_path.read_bytes() == b"QA_HANDOFF"
    assert not tracker.resolve(RawAttachmentRef("absent", bait.name)).exists
    assert not tracker.resolve(RawAttachmentRef("other", bait.name, local_path=str(bait), origin="file_change")).exists
    for origin in ("file_change", "tracked", "explicit"):
        ref = RawAttachmentRef("r", p.name, local_path=str(p), origin=origin)
        resolved = tracker.resolve(ref, turn_ts="2000-01-01T00:00:00Z")
        assert resolved.exists and resolved.modified_after_turn
    with StateDB(team_home / "state.sqlite") as db:
        cid = db.create_conversation()
        for data, v in ((b"new", 1), (b"new", 1), (b"revised", 2)):
            p.write_bytes(data)
            tracked, missing = tracker.track([ref], state=db, conversation_id=cid)
            assert not missing and [(t.logical_path, t.file_version) for t in tracked] == [(p.name, v)]


def test_A07_B10_search_and_withdraw(team_home, attachments, workspace, t3_graph):
    inputs = [attachments["docx"], pdf(workspace / "paper.pdf", "Research satellite publication"), attachments["png"]]
    for ext, body in [("html", "<p>architecture</p>"), ("md", "# MarkdownDocument"), ("txt", "打印设备")]:
        p = workspace / f"note.{ext}"
        p.write_text(body, encoding="utf8")
        inputs.append(p)
    frozen = freeze(files={p.name: (1, p.read_bytes()) for p in inputs})
    texts = {p.name: extract_file(p).text for p in inputs}
    queries = {
        "ProjectAtlas": "transcript",
        "异步接力": "transcript",
        "侧聊方案": "transcript",
        "childresult": "transcript",
        "handoffmarker": "handoff",
        "预算表": "attachment",
        "正文草案": "attachment",
        "satellite": "attachment",
        "architecture": "attachment",
        "MarkdownDocument": "attachment",
        "打印设备": "attachment",
        "pixel": "filename",
    }
    before = t3_graph.db.read_bytes()
    with TeamSearchIndex(team_home / "search.sqlite") as idx:
        for _ in range(2):
            idx.index_revision(
                frozen.manifest,
                frozen.events,
                handoff_md=frozen.bundle_files["HANDOFF.md"].decode(),
                attachment_texts=texts,
            )
        assert idx.indexed_revisions() == [("shared", "r1")]
        for query, kind in queries.items():
            hits = idx.search(query, kinds=[kind])
            # Partial matches on the common title are valid; the full hit must rank first.
            assert hits and query.casefold() in hits[0].snippet.casefold(), query
            assert len({hit.doc_key for hit in hits}) == len(hits)
            assert hits[0].share_id == "shared" and hits[0].revision_id == "r1"
        assert idx.remove_share_or_revision("shared") > 0
        assert not idx.indexed_revisions() and not any(idx.search(q) for q in queries)
    assert t3_graph.db.read_bytes() == before


class Launcher:
    name = "test-launcher"

    def __init__(self, mode="approval-required", cli=False):
        self.mode = mode
        self.is_cli_fallback = cli
        self.calls = []

    def verify_runtime_mode(self):
        self.calls.append("verify")
        if self.mode == "raises":
            raise RuntimeError("unavailable")
        return self.mode

    def launch(self, request):
        self.calls.append(request)
        return {"threadId": "new-thread", "runtimeMode": self.mode}


def prepare(b, root, **kwargs):
    return fork.prepare_or_launch_fork(
        manifest=b.manifest,
        bundle_files=b.bundle_files,
        object_files=b.object_files,
        mode=b.manifest.kind,
        forks_root=root,
        source_git_commit="a" * 40,
        **kwargs,
    )


@pytest.fixture
def business(workspace):
    git(workspace, "init", "--initial-branch=main")
    git(workspace, "config", "user.name", "Fixture")
    git(workspace, "config", "user.email", "qa@example.invalid")
    commits = []
    for text in ("baseline", "latest"):
        (workspace / "note.txt").write_bytes(text.encode())
        git(workspace, "add", "note.txt")
        git(workspace, "commit", "-m", text)
        commits.append(git(workspace, "rev-parse", "HEAD"))
    return commits


def test_A08_A09_C32_worktree_and_approval(team_home, workspace, business):
    baseline, latest = business
    b = freeze(code=CodeRef("project", baseline))
    launcher = Launcher()
    root = team_home / "forks"
    opts = dict(launcher=launcher, trusted_repositories={"project": str(workspace)}, fork_id="fixed")
    with StateDB(team_home / "state.sqlite") as db:
        result = prepare(b, root, state=db, **opts)
        assert result.status == "launched" and result.t3_thread_id == "new-thread", result
        assert db.get_fork("fixed")["source_git_commit"] == "a" * 40
    wt = Path(result.worktree_dir)
    assert git(wt, "rev-parse", "HEAD") == baseline and git(workspace, "rev-parse", "HEAD") == latest
    assert (wt / "note.txt").read_bytes() == b"baseline" and Path(result.source_dir) == wt / ".team-git-source"
    assert "/.team-git-source/" in (workspace / ".git/info/exclude").read_text().splitlines()
    assert not git(wt, "status", "--porcelain", "--untracked-files=all")
    (wt / "note.txt").write_bytes(b"edited")
    git(wt, "add", "-A")
    assert git(wt, "diff", "--cached", "--name-only") == "note.txt"
    assert prepare(b, root, **opts).status != "launched"
    check, request = launcher.calls
    assert check == "verify" and request.runtime_mode == "approval-required"
    assert request.client_request_id == result.client_request_id and request.existing_worktree == str(wt)
    assert request.first_message.startswith(FORK_ISOLATION_PREAMBLE) and HISTORY not in request.first_message
    assert HISTORY in (Path(result.source_dir) / "transcript.md").read_text(encoding="utf8")


@pytest.mark.parametrize("why", ["invalid", "absent", "untrusted"])
def test_A10_no_wrong_baseline(team_home, workspace, business, why):
    launcher = Launcher()
    b = freeze(code=CodeRef("repo", {"invalid": "", "absent": "f" * 40, "untrusted": business[0]}[why]))
    r = prepare(
        b,
        team_home / "forks",
        launcher=launcher,
        trusted_repositories={} if why == "untrusted" else {"repo": str(workspace)},
    )
    assert r.readonly_degraded and r.status == "prepared" and not launcher.calls and not r.worktree_dir
    assert git(workspace, "rev-parse", "HEAD") == business[1]


def test_A10_head_mismatch_rolls_back(team_home, workspace, business, monkeypatch):
    baseline, latest = business
    launcher = Launcher()
    invoke = fork._git

    def mismatched_head(repo, *args, **kwargs):
        result = invoke(repo, *args, **kwargs)
        if repo != workspace and args == ("rev-parse", "HEAD"):
            result.stdout = latest
        return result

    monkeypatch.setattr(fork, "_git", mismatched_head)
    result = prepare(
        freeze(code=CodeRef("project", baseline)),
        team_home / "forks",
        launcher=launcher,
        trusted_repositories={"project": str(workspace)},
    )
    assert result.error_code == "head_mismatch" and not launcher.calls
    assert not (team_home / "forks" / result.fork_id).exists()
    assert git(workspace, "worktree", "list", "--porcelain").count("worktree ") == 1


@pytest.mark.parametrize("what", ["entry", "object", "manifest"])
def test_A11_integrity_before_promotion(team_home, what, git_team):
    from team_git.security.signing import sign_manifest, verify_manifest_signature

    b = freeze()
    author = git_team.members[0]
    bundle.with_signature(b, sign_manifest(b.manifest, author.key))
    assert verify_manifest_signature(b.manifest, author.public_key)
    launcher = Launcher()
    if what == "object":
        b.object_files[next(iter(b.object_files))] = b"altered"
    else:
        b.bundle_files["manifest.json" if what == "manifest" else "transcript.md"] = b"{}"
    root = team_home / "forks"
    result = prepare(b, root, launcher=launcher, confirm_gaps=True)
    assert (result.status, result.error_code) == ("error", "integrity_failed")
    assert not launcher.calls and not (root / result.fork_id).exists()


def test_A11_declared_gap(team_home):
    b = freeze(reference=True)
    root = team_home / "forks"
    r = prepare(b, root)
    assert r.status == "held" and len(r.gaps) == 1
    r = prepare(b, root, confirm_gaps=True)
    assert r.status == "prepared" and not list(Path(r.work_dir).iterdir())


def test_B06_C32_relay_copy(team_home):
    root = team_home / "forks"
    launcher = Launcher()
    b = freeze()
    r = prepare(b, root, launcher=launcher, fork_id="relay")
    assert r.status == "launched", r
    src = Path(r.source_dir)
    work = Path(r.work_dir)
    assert src.parent == work.parent and src.name == "source" and work.name == "work"
    assert all((src / k).is_file() for k in b.bundle_files)
    original = src / "files/资料/notes.txt"
    copy = work / "资料/notes.txt"
    assert not original.samefile(copy) and copy.read_bytes() == original.read_bytes()
    assert not original.stat().st_mode & stat.S_IWUSR and copy.stat().st_mode & stat.S_IWUSR
    copy.write_bytes(b"my edits")
    assert prepare(freeze("r2"), root, fork_id="relay").status == "error"
    assert original.read_bytes() == b"original" and copy.read_bytes() == b"my edits"
    check, request = launcher.calls
    assert check == "verify" and request.first_message.startswith(FORK_ISOLATION_PREAMBLE)
    assert HISTORY not in request.first_message and request.cwd == str(work)


def test_C33_dev_cli_fallback(team_home, workspace, business):
    launcher = Launcher(cli=True)
    result = prepare(
        freeze(code=CodeRef("project", business[0])),
        team_home / "forks",
        launcher=launcher,
        trusted_repositories={"project": str(workspace)},
    )
    assert result.status == "prepared" and result.worktree_dir and not launcher.calls
    assert git(Path(result.worktree_dir), "rev-parse", "HEAD") == business[0]


@pytest.mark.parametrize("mode", [None, "auto", "raises", "cli", "no-bridge"])
def test_C33_fallback_prepared_only(team_home, mode):
    launcher = Launcher("approval-required" if mode == "cli" else mode, cli=mode == "cli")
    r = prepare(freeze(), team_home / "forks", launcher=None if mode == "no-bridge" else launcher)
    assert r.status == "prepared" and r.launch_blocked_reason and not r.t3_thread_id
    assert (Path(r.source_dir) / "manifest.json").is_file()
    assert all(call == "verify" for call in launcher.calls)
