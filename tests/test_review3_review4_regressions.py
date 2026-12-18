"""Review 3 and 4 acceptance checks. All input stores and device keys are disposable."""

import asyncio
import hashlib
import json
from uuid import uuid4

import pytest
from fixtures import PRIVATE_MARKERS, ClaudeStore, CodexStore, T3Store, Turn, database, git, png, stamp, write_jsonl
from test_cli_mcp_export_scheduler import envelope
from test_cli_mcp_export_scheduler import invoke as invoke
from test_e2e_service_and_10priv1pub import assert_clean, publish, pull, reachable
from test_e2e_service_and_10priv1pub import devices as devices

from team_git import mcp_server, scheduler, service
from team_git.adapters.claude_code import ClaudeCodeAdapter
from team_git.adapters.codex import CodexAdapter
from team_git.adapters.t3 import T3ProjectionAdapter
from team_git.config import load_config
from team_git.delta import BundleView
from team_git.export_static import export_revision
from team_git.files.tracker import AttachmentTracker
from team_git.models import DiscoveryScope, FileRecord, ProjectBinding, RevisionManifest
from team_git.reconcile import reconcile_batches
from team_git.state import StateDB


def test_R3_C03_generated_revision_id_is_not_a_phone(devices, monkeypatch):
    """Reproduce the intermittent C03 failure using a synthetic 16-hex revision suffix."""
    a, _ = devices
    a.conversation("main", "public release notes")
    allocate = service.new_opaque_id
    rid = "r_13800000000abcde"

    def fixed_revision(prefix, *args, **kwargs):
        return rid if prefix == "r" else allocate(prefix, *args, **kwargs)

    monkeypatch.setattr(service, "new_opaque_id", fixed_revision)
    result = a.service.stage("main", now=True)
    assert result.status == "published", result.data.get("issues")
    assert result.data["revision_id"] == rid and result.data["pushed"]


def native_store(a, kind):
    a.enable(kind)
    if kind == "codex":
        return CodexStore(a.service.config.codex_home)
    return ClaudeStore(a.service.config.claude_config_dir, a.cwd.parent / "app")


def fork_log(store, cwd, parent, child, body):
    """Write the provider's fork declaration and one new visible QA turn."""
    if isinstance(store, CodexStore):
        path = store.session(child, cwd, [Turn(2, body, "child reply")])
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        rows[0]["payload"]["forked_from_id"] = parent
        write_jsonl(path, rows)
    else:
        first = Turn(1, "parent prompt", "parent reply")
        store.session(child, cwd, [first], forked_from={"sessionId": parent, "messageUuid": first.uid(parent)})
        store.session(child, cwd, [Turn(2, body, "child reply")], append=True)


@pytest.mark.parametrize("kind", ["claude_code", "codex"])
@pytest.mark.parametrize("parent_state", ["private", "unknown"])
def test_R3_B01_native_fork_privacy(devices, kind, parent_state):
    a, _ = devices
    s = a.service
    store = native_store(a, kind)
    parent, child = str(uuid4()), str(uuid4())
    if parent_state == "private":
        store.session(parent, a.cwd, [Turn(1, "parent prompt", "parent reply")])
        s.discover_and_triage()
        (parent_cid,) = s.state.conversations_for_native_id(parent, adapter=kind)
        assert s.mark_private(parent_cid).status == "ok"
    fork_log(store, a.cwd, parent, child, PRIVATE_MARKERS[0])
    result = s.discover_and_triage()
    assert result.status == "ok"
    (cid,) = s.state.conversations_for_native_id(child, adapter=kind)
    assert not s.triage_list().data["items"] and not s.queue_status().data["items"]
    if parent_state == "private":
        assert s.state.is_private(cid)
    else:
        assert result.data["skipped_unverified_origin"] == 1
    # Request an immediate user publish to exercise the second check inside the lock.
    r = s.approve_triage(cid, project_slug="bid")
    assert_clean(reachable(a.remote))
    assert r.status == "held" and r.error_code == ("private" if parent_state == "private" else "unverified_origin"), r
    assert not git(a.remote, "for-each-ref", "refs/heads/members")


@pytest.mark.parametrize("state", ["published", "reviewed", "unpublished", "private", "withdrawn"])
def test_R3_H01_detected_fork(devices, state):
    a, b = devices
    s = a.service
    store = native_store(a, "claude_code")
    parent, child = str(uuid4()), str(uuid4())
    a.t3.thread("original", driver="claudeAgent")
    a.t3.provider("original", parent, driver="claudeAgent")
    a.t3.qa("original", 1, "parent prompt", "parent reply")
    cid = s.resolve_conversation("original")
    # The T3 provider changes to a forked native session while the original logical
    # conversation persists. No manual alias binding or mocked reconcile result.
    if state != "unpublished":
        if state == "reviewed":
            # First approve the native parent via the real triage entrypoint.
            store.session(parent, a.cwd, [Turn(1, "parent prompt", "parent reply")])
            s.discover_and_triage()
            assert cid in {row["conversation_id"] for row in s.triage_list().data["items"]}
            approved = s.approve_triage(cid, project_slug="bid", follow=True)  # v1.4: following is opt-in
            assert approved.status == "published", approved
            first = approved.data
        else:
            first = publish(a, cid)
        a.t3.qa("original", 2, "parent next", "second reply")
        latest = publish(a, cid)
        assert latest["revision_id"] != first["revision_id"]
        prior = s.read(latest["share_id"]).data
    if state == "withdrawn":
        # Simulate the persisted local withdrawal marker being applied before the split.
        s.state.record_withdrawal(latest["share_id"], revision_id=latest["revision_id"], branch=s.branch)
    if state == "private":
        assert s.mark_private(cid).status == "ok"
    before = git(a.remote, "show-ref")
    eligible = state in ("published", "reviewed")
    fork_log(store, a.cwd, parent, child, "child prompt" if eligible else PRIVATE_MARKERS[1])
    a.t3.provider("original", child, driver="claudeAgent", first=3, last=3)
    s.resolve_conversation("original")
    s.discover_and_triage()
    assert s.state.conversations_for_native_id(child, adapter="claude_code") == [cid]
    a.clock.tick()
    r = s.stage(cid, now=True, request_id="split")
    if not eligible:
        assert_clean(reachable(a.remote))
        assert git(a.remote, "show-ref") == before
        assert r.status == "held", r
        assert (
            r.error_code
            in {
                "unpublished": {"fork_parent_unpublished"},
                "withdrawn": {"fork_parent_unavailable"},
                "private": {"private", "fork_parent_unavailable"},
            }[state]
        )
        return
    if state == "published" and r.error_code == "pending_triage_approval":
        # A first native publication may require explicit consent. It must
        # expose the child to review, not silently leave a detached held job.
        child_cid = r.data["fork_child_conversation_id"]
        s.discover_and_triage()
        assert child_cid in {row["conversation_id"] for row in s.triage_list().data["items"]}
        completed = s.approve_triage(child_cid, project_slug="bid")
        assert completed.status == "published", completed
        result = completed.data
    else:
        assert r.status == "published", r
        result = r.data
    assert result["pushed"]
    assert r.data["split_from_conversation_id"] == cid and r.data["fork_child_conversation_id"] != cid
    assert result["share_id"] != latest["share_id"]
    pull(b.service)
    view = b.service.read(result["share_id"]).data
    assert view["manifest"]["parent_revision_id"] is None
    assert view["manifest"]["forked_from"] == dict(
        author="alice",
        device_id="mac",
        share_id=latest["share_id"],
        revision_id=latest["revision_id"],
        git_commit=latest["commit"],
    )
    assert "child prompt" in [e.get("text") for e in view["events"]]
    assert s.read(latest["share_id"]).data == prior
    assert s.state.conversations_for_native_id(child, adapter="claude_code") == [r.data["fork_child_conversation_id"]]
    assert s.state.get_conversation_by_share(latest["share_id"]) == cid


@pytest.mark.parametrize("missing_key", [False, True], ids=["H02", "M08"])
def test_R3_H02_M08_paused_withdrawal(devices, missing_key):
    a, _ = devices
    a.conversation("main", "draft")
    a.t3.qa("main", 2, "more", "reply")
    rev = publish(a, "main")
    s = a.service
    if missing_key:
        s.config.signing_key_path = a.cwd / "nonexistent-fixture-key"
    result = s.unshare(rev["share_id"])
    if missing_key:
        assert (result.status, result.error_code) == ("error", "signing_key_missing")
    else:
        assert result.status == "ok" and result.data["push"]["ok"]
    before = git(a.remote, "show-ref")
    r = s.stage("main", turn_range="1-2", now=True)
    assert (r.status, r.error_code) == ("held", "publishing_paused")
    assert s.state.get_conversation(rev["conversation_id"])["publish_mode"] == "paused"
    assert git(a.remote, "show-ref") == before


def reconcile(team_home, *batches):
    with StateDB(team_home / "state.sqlite") as db:
        return reconcile_batches(
            list(batches), state=db, conversation_id=db.create_conversation(), hmac_secret=b"synthetic-only"
        )


@pytest.mark.parametrize("different", [False, True])
def test_R3_H03_weak_real_attachments(tmp_path, team_home, workspace, different):
    # Both stores preserve the upload id and byte length. Only actual content
    # distinguishes them; independent message ids prevent strong alignment.
    samples = []
    digests = []
    for n in range(2):
        store = T3Store(tmp_path / f"store-{n}")
        store.project(workspace)
        tid = f"root-{n}"
        store.thread(tid)
        upload = {"id": "same-upload", "name": "note.txt", "sizeBytes": 4, "mimeType": "text/plain", "type": "file"}
        (store.attachments / "same-upload.txt").write_bytes(b"beta" if n and different else b"echo")
        store.qa(tid, 1, "first question", "first answer", attachments=[upload])
        store.qa(tid, 2, "next question", "next answer")
        adapter = T3ProjectionAdapter(store.root)
        batch = adapter.read_delta(adapter.ref_for_thread(tid), None)
        (att,) = batch.attachments
        resolved = adapter.resolve_file(att)
        assert resolved.exists and resolved.sha256
        digests.append(resolved.sha256)
        samples.append(batch)
    assert (digests[0] != digests[1]) == different
    result = reconcile(team_home, *samples)
    assert result["status"] == ("held" if different else "merged"), result["reason"]
    if different:
        assert not result["events"]


@pytest.mark.parametrize("conflict", [False, True])
def test_R3_H04_user_prompt(t3_store, codex_store, workspace, team_home, conflict):
    sid = str(uuid4())
    row = Turn(1, "Please summarize the March project updates in exactly two paragraphs.", "ready")
    codex_store.session(sid, workspace, [row])
    native = CodexAdapter(codex_store.root)
    (ref,) = native.discover(DiscoveryScope())
    t3_store.thread("main")
    pid = t3_store.provider("main", sid)
    prompt = "将花园里的植物按颜色分类" if conflict else "Please summarize the March project updates…"
    t3_store.qa(
        "main", 1, prompt, row.answer, provider_id=pid, turn=row.uid(sid, "turn"), item_id=row.uid(sid, "final_answer")
    )
    projection = T3ProjectionAdapter(t3_store.root)
    result = reconcile(
        team_home, projection.read_delta(projection.ref_for_thread("main"), None), native.read_delta(ref, None)
    )
    if conflict:
        assert result["status"] == "fork_detected" and not result["events"]
    else:
        assert result["status"] == "merged"
        assert [e.text for e in result["events"] if e.type == "user_message"] == [row.question]


def test_R3_M02_missing_attachment_partial(devices):
    a, b = devices
    t = a.t3
    t.thread("main")
    t.qa("main", 1, "file missing", "review", attachments=[{"id": "missing", "name": "file.txt", "type": "file"}])
    r = publish(a, "main")
    pull(b.service)
    view = b.service.read(r["share_id"]).data
    assert view["manifest"]["completeness"] == "partial"
    assert not any(f["available"] for f in view["files"])


def test_R3_M02_codex_root_policy(codex_store, workspace):
    sid = str(uuid4())
    codex_store.session(sid, workspace, [Turn(1, "draft", "ok")])
    legal = workspace / "allowed.txt"
    legal.write_bytes(b"content")
    foreign = workspace.parent / "other.txt"
    foreign.write_bytes(b"other")
    denied = workspace / ".env"
    denied.write_bytes(b"fixture")
    link = workspace / "link.txt"
    link.symlink_to(legal)
    for p in [legal, foreign, denied, link]:
        codex_store.attach(sid, p)
    adapter = CodexAdapter(codex_store.root)
    (ref,) = adapter.discover(DiscoveryScope())
    batch = adapter.read_delta(ref, None)
    assert len(batch.attachments) == 4 and all(x.origin == "attachment" for x in batch.attachments)
    tracker = AttachmentTracker(project=ProjectBinding("bid", allowed_roots=[str(workspace)]))
    tracked, issues = tracker.track(batch.attachments)
    assert [f.resolved.resolved_path for f in tracked] == [legal]
    assert {i.ref.display_name for i in issues if i.error} == {p.name for p in (foreign, denied, link)}


def test_R3_M03_only_media_ref_id(devices, monkeypatch):
    a, b = devices
    t = a.t3
    t.thread("main")
    t.qa("main", 1, "excluded", "first", attachments=[t.attach("omit.txt", PRIVATE_MARKERS[2].encode())])
    run = t.run("main", 2)
    t.message("main", 21, "user", "", run=run, attachments=[t.attach("keep.txt", b"kept bytes")])
    # Simulate an adapter that supplies only a media event, no companion user
    # message. Preserve the real attachment id and force the ref_id-only route.
    adapter = a.service.adapter("t3")
    read = adapter.read_delta

    def media_only(*args, **kwargs):
        batch = read(*args, **kwargs)
        batch.events = [e for e in batch.events if e.turn_key != run or e.type == "attachment"]
        (media,) = [e for e in batch.events if e.turn_key == run]
        media.file_ref = {"ref_id": media.file_ref["ref_id"]}
        assert all(a.message_key != media.source_event_key for a in batch.attachments)
        return batch

    monkeypatch.setattr(adapter, "read_delta", media_only)
    r = publish(a, "main", turn_range="2")
    pull(b.service)
    view = b.service.read(r["share_id"]).data
    assert [e["type"] for e in view["events"]] == ["attachment"]
    assert [(f["display_name"], f["available"]) for f in view["files"]] == [("keep.txt", True)]
    remote = reachable(a.remote)
    assert_clean(remote)
    assert b"kept bytes" in remote


def test_R3_L06_confirm_retry_preserves_selection(devices):
    a, b = devices
    t = a.t3
    t.thread("main")
    t.qa(
        "main",
        1,
        PRIVATE_MARKERS[3],
        "not selected",
        attachments=[t.attach("outside.txt", PRIVATE_MARKERS[4].encode())],
    )
    picture = png(a.cwd / "image.png").read_bytes()
    t.qa("main", 2, "included", "selected", attachments=[t.attach("image.png", picture, "image/png")])
    request = "confirm-same"
    result = a.service.stage("main", now=True, request_id=request, turn_range="2")
    assert (result.status, result.error_code, result.request_id) == ("held", "confirm_required", request)
    pending = result.data["pending_confirm_files"]
    assert len(pending) == 1
    assert not git(a.remote, "for-each-ref", "refs/heads/members")
    s = a.restart()
    retried = s.stage("main", now=True, request_id=request, confirmed_binary_paths=pending)
    assert (retried.status, retried.request_id) == ("published", request), retried
    remote = reachable(a.remote)
    assert picture in remote
    assert_clean(remote)
    pull(b.service)
    view = b.service.read(retried.data["share_id"]).data
    assert [f["display_name"] for f in view["files"]] == ["image.png"]
    assert [e["text"] for e in view["events"] if e.get("text")] == ["included", "selected"]


def test_R3_M05_custom_claude_transcript_refs(monkeypatch, tmp_path, workspace):
    store = ClaudeStore(tmp_path / "custom-root", tmp_path / "desktop")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(store.root))
    sid, other = str(uuid4()), str(uuid4())
    path = store.session(sid, workspace, [Turn(1, "question", "answer")])
    target = store.session(other, workspace, [Turn(1, "parent", "reply")])
    agent = store.session(other, workspace, [Turn(1, "task", "agent reply")], agent="helper")
    store.session(sid, workspace, [Turn(1, "task", "sub-result")], agent="mine")
    blocks = [
        {"type": "tool_use", "name": "Read", "id": f"call-{i}", "input": {"file_path": str(p)}}
        for i, p in enumerate((target, agent))
    ]
    write_jsonl(
        path,
        [
            {
                "uuid": str(uuid4()),
                "sessionId": sid,
                "type": "assistant",
                "cwd": str(workspace),
                "timestamp": stamp(30),
                "message": {"id": "msg_tool", "role": "assistant", "content": blocks, "stop_reason": "tool_use"},
            }
        ],
        append=True,
    )
    adapter = ClaudeCodeAdapter(desktop_dirs=[])
    assert adapter.config_dir == store.root
    refs = {r.native_id: r for r in adapter.discover(DiscoveryScope())}
    assert set(refs) == {sid, other}
    batch = adapter.read_delta(refs[sid], None)
    assert any(e.local_stream_key == "agent-mine" and e.text == "sub-result" for e in batch.events)
    assert [e.cited_thread_ids for e in batch.events if e.type == "tool_summary"] == [[other], [other]]


@pytest.mark.parametrize("empty", [True, False])
def test_R3_M06_derived_eof(claude_store, workspace, empty):
    other = str(uuid4())
    path = claude_store.session(str(uuid4()), workspace, [Turn(1, "question", "answer")])
    write_jsonl(path, [{"type": "derived-from", "sessions": [] if empty else [{"id": other}]}], append=True)
    adapter = ClaudeCodeAdapter(desktop_dirs=[])
    (ref,) = adapter.discover(DiscoveryScope())
    batch = adapter.read_delta(ref, None)
    assert batch.has_unverified_origin is empty
    if not empty:
        assert other in batch.events[-1].cited_thread_ids


@pytest.mark.parametrize("state", ["missing", "stale"])
def test_R3_M07_header_guardian(codex_store, workspace, state):
    sid = str(uuid4())
    normal = str(uuid4())
    codex_store.session(normal, workspace, [Turn(1, "visible", "reply")])
    path = codex_store.session(sid, workspace, [Turn(1, PRIVATE_MARKERS[5], "review")])
    adapter = CodexAdapter(codex_store.root)
    cached = next(r for r in adapter.discover(DiscoveryScope()) if r.native_id == sid)
    rows = [json.loads(line) for line in path.read_bytes().splitlines()]
    rows[0]["payload"]["source"] = {"subagent": "guardian"}
    write_jsonl(path, rows)
    if state == "missing":
        codex_store.db.unlink()
    assert [ref.native_id for ref in adapter.discover(DiscoveryScope())] == [normal]
    batch = adapter.read_delta(cached, None)
    assert not batch.events and not batch.streams and batch.source_unavailable


def test_R3_M07_missing_edges_partial(codex_store, workspace):
    codex_store.session(str(uuid4()), workspace, [Turn(1, "visible", "reply")])
    with database(codex_store.db) as db:
        db.execute("DROP TABLE thread_spawn_edges")
    adapter = CodexAdapter(codex_store.root)
    (ref,) = adapter.discover(DiscoveryScope())
    batch = adapter.read_delta(ref, None)
    assert batch.completeness == "partial" and batch.parse_warnings and len(batch.events) == 2


@pytest.mark.parametrize(
    ("platform", "binary"),
    [("darwin", "bin/team-git"), ("windows", r"bin\team-git.exe"), ("windows", "C:team-git.exe")],
)
def test_R4_M1_relative_program(platform, binary, sandbox):
    with pytest.raises(ValueError, match="absolute"):
        scheduler.plan(platform=platform, team_git_bin=binary, home=sandbox)


def test_R4_M2_no_mcp_gap_approval():
    server = mcp_server.build_server()
    (tool,) = [t for t in asyncio.run(server.list_tools()) if t.name == "team_fork"]
    assert "share_id" in tool.inputSchema["properties"]
    assert "confirm_gaps" not in tool.inputSchema["properties"]


@pytest.mark.parametrize("channel", ["M3_mcp", "M4_doctor"])
def test_R4_config_redacted(tmp_path, invoke, channel):
    bad = tmp_path / "private-fixture-name.toml"
    bad.write_text('author = "QA_PRIVATE_UNCLOSED', encoding="utf8")
    if channel == "M3_mcp":
        response = envelope(mcp_server.TeamTools(config_path=bad).team_feed(), "error")
    else:
        response = invoke("--config", bad, "doctor", status="error", suffix=True)
    assert response["error_code"] == "config_invalid"
    for token in [bad.name, str(tmp_path), "QA_PRIVATE_UNCLOSED"]:
        assert token not in json.dumps(response)


@pytest.mark.parametrize("global_first", [True, False])
def test_R4_M5_init_custom_config(tmp_path, team_home, invoke, global_first):
    custom = tmp_path / "settings" / "custom.toml"
    args = ["--config", custom, "init"] if global_first else ["init", "--config", custom]
    result = invoke(*args, "--author", "fixture", "--device-id", "mac")
    assert result["data"]["author"] == "fixture" and load_config(custom).author == "fixture"
    assert not custom.with_name("config.toml").exists() and not (team_home / "config.toml").exists()


@pytest.mark.parametrize("suffix", ["html", "svg", "js"])
def test_R4_M8_export_inert(tmp_path, suffix):
    raw = b"QA inert attachment"
    digest = hashlib.sha256(raw).hexdigest()
    name = "note." + suffix
    obj = f"objects/sha256/{digest[:2]}/{digest}.{suffix}"
    f = FileRecord("docs/" + name, name, 1, digest, len(raw), "application/octet-stream", "original", obj)
    m = RevisionManifest("bid", "shared", "rev", "alice", "mac", "key", stamp(), attachments=[f])
    written = export_revision(BundleView(m), {}, tmp_path, object_files={obj: raw})
    dest = tmp_path / "shared-rev/files/docs" / name
    inert = dest.with_name(name + ".inert.txt")
    assert not dest.exists() and inert in written and inert.read_bytes() == raw
    assert list(dest.parent.iterdir()) == [inert]
    assert inert.name in (tmp_path / "shared-rev/index.html").read_text(encoding="utf8")
