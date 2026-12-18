"""Service integration: real SQLite, scanner processes, device keys and local bare transport.

No host agent is launched. Only fixture-owned roots are inspected by the evidence checks.
"""

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import (
    EPOCH,
    PRIVATE_MARKERS,
    PUBLIC_MARKER,
    ClaudeStore,
    CodexStore,
    T3Store,
    Turn,
    database,
    docx,
    git,
    make_team,
    write_jsonl,
)

from team_git.config import load_config
from team_git.git_sync import plumbing
from team_git.models import LocalConfig, TeamMemberDevice, TeamRegistry
from team_git.security import gate
from team_git.service import TeamGitService


@dataclass
class Clock:
    seconds: int = 1000

    def __call__(self):
        return EPOCH + timedelta(seconds=self.seconds)

    def tick(self, seconds=1):
        self.seconds += seconds


@dataclass
class Device:
    service: TeamGitService
    t3: T3Store
    cwd: Path
    clock: Clock
    remote: Path

    def restart(self):
        config_path = self.service.data_dir / "config.toml"
        self.service.close()
        # The global sandbox's default source roots must not replace per-device paths.
        self.service = TeamGitService(load_config(config_path, environ={}), clock=self.clock, env_secrets={})
        return self.service

    def enable(self, kind):
        self.service.config.get_project("bid").enabled_sources.append(kind)
        self.service.save()

    def conversation(self, tid, text, **kwargs):
        self.t3.thread(tid, title=text, **kwargs)
        self.t3.qa(tid, 1, text, "reply " + text)

    def change(self, tid, n, path):
        self.t3.item(
            tid,
            10 * n + 3,
            "file_change",
            {"changes": [{"operation": "update", "path": str(path)}]},
            run=f"run-{tid}-{n}",
        )


@pytest.fixture
def devices(request, sandbox, fake_gitleaks):
    team = make_team(sandbox / "devices", getattr(request, "param", 2))
    clock = Clock()
    registry = TeamRegistry(members=[TeamMemberDevice(m.uid, m.did, m.did, m.public_key) for m in team.members])
    owner = team.members[0]
    plumbing.init_or_update_team_toml(owner.repo, registry, signing_key_path=owner.key)
    assert plumbing.push_main_branch(owner.repo)["ok"]
    result = []
    try:
        for m in team.members:
            profile = m.home.parent
            cwd = profile / "bid"
            t = T3Store(profile / ".t3/userdata")
            t.project(cwd)
            cfg = LocalConfig(
                m.uid,
                m.did,
                m.home,
                team_repo_url=str(team.remote),
                bare_repo_path=m.repo,
                state_db_path=m.home / "state.sqlite",
                index_db_path=m.home / "index.sqlite",
                forks_root=profile / "forks",
                signing_key_path=m.key,
                signer_key_id=m.did,
                gitleaks_bin=str(fake_gitleaks),
                t3_data_dir=t.root,
                claude_config_dir=profile / ".claude",
                codex_home=profile / ".codex",
            )
            service = TeamGitService(cfg, clock=clock, env_secrets={})
            result.append(Device(service, t, cwd, clock, team.remote))
            r = service.register(
                "bid", allowed_roots=[str(cwd)], t3_project_ids=["proj"], enabled_at="2020-01-01T00:00:00Z"
            )
            assert r.status == "ok", r
            if m != owner:
                pull(service)
            assert service.registry().members == registry.members
        yield result
    finally:
        for device in result:
            device.service.close()


def unlock(device, tid):
    """v1.3: threads are locked by default. Unlock before the conversation began, so what it says counts as new."""
    at, device.clock.seconds = device.clock.seconds, 0
    r = device.service.unlock_thread("thread:" + tid)
    device.clock.seconds = at
    assert r.status == "ok" and r.data["thread_status"]["share_state"] == "unlocked", r


def pull(service):
    r = service.sync_pull()
    assert r.status == "ok" and not r.data["fetch_errors"] and all(b["ok"] for b in r.data["branches"]), r
    return r.data["branches"]


def publish(device, tid, **kwargs):
    device.clock.tick()
    r = device.service.stage(tid, now=True, **kwargs)
    assert r.status == "published" and (r.data.get("pushed") or r.data.get("unchanged")), r
    return r.data


def reachable(remote):
    """All refs, commits, trees (including every filename) and decompressed blobs, not just HEAD."""
    listing = git(remote, "rev-list", "--objects", "--all")
    ids = [line.split(" ", 1)[0] for line in listing.splitlines()]
    contents = subprocess.run(
        ["git", "-C", str(remote), "cat-file", "--batch"],
        input=("\n".join(ids) + "\n").encode(),
        capture_output=True,
        check=True,
    ).stdout
    assert b" missing\n" not in contents and b" commit " in contents and b" blob " in contents
    return git(remote, "for-each-ref", "--format=%(refname)").encode() + listing.encode() + contents


def assert_clean(data):
    if not isinstance(data, bytes):
        data = json.dumps(data, ensure_ascii=False, default=str).encode()
    hits = [i for i, token in enumerate(PRIVATE_MARKERS, 1) if token.encode() in data]
    assert not hits, ("private sentinel numbers", hits)


@contextmanager
def disconnected(device):
    # Keep the configured origin, but make its file transport genuinely unavailable.
    git(device.service.bare, "remote", "set-url", "origin", str(device.remote.parent / "offline.git"))
    try:
        yield
    finally:
        git(device.service.bare, "remote", "set-url", "origin", str(device.remote))


def set_private_after_scan(a, monkeypatch, tid):
    original = gate.run_pre_push_gitleaks
    reached = []

    def scan(*args, **kwargs):
        result = original(*args, **kwargs)
        assert result[0], result

        def lock():
            with TeamGitService(a.service.config, clock=a.clock, env_secrets={}) as other:
                assert other.mark_private(tid).status == "ok"

        with ThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(lock).result(timeout=15)
        reached.append(True)
        return result

    with monkeypatch.context() as m:
        m.setattr(gate, "run_pre_push_gitleaks", scan)
        r = a.service.stage(tid, now=True)
    assert reached and r.status == "held" and r.error_code == "private", r


def private_cases(a, cases, monkeypatch):
    s = a.service
    t = a.t3

    def mark(n):
        return PRIVATE_MARKERS[n - 1]

    if 1 in cases:
        t.project(a.cwd, "outside")
        a.conversation("p1", mark(1), project="outside")
        assert s.stage("p1", now=True).status == "held"
    if cases & {2, 4, 5}:
        a.conversation("p2", mark(2))
        unlock(a, "p2")
        assert s.stage("p2", trigger="auto").status == "queued"
        assert s.mark_private("p2").data["cancelled_queue_items"] == 1
        assert s.stage("p2", now=True).status == "held"
    if 3 in cases:
        t.project(a.cwd.parent / "personal", "personal")
        a.conversation("p3", mark(3), project="personal", parent="public", relation="subagent")
        t.task("public", "p3", "foreign", title=mark(3))
        t.message("public", 14, "user", mark(3), senderThreadId="p3")
    if 4 in cases:
        a.conversation("p4", mark(4))
        t.message("p4", 13, "user", mark(4), context={"records": [{"kind": "thread", "threadId": "p2"}]})
    if 5 in cases:
        a.conversation("p5", mark(5), historyOrigin={"threadId": "p2"})
    if 6 in cases:
        a.conversation("p6", mark(6), historyOrigin={"kind": "unknown"})
    for i in sorted(cases & {4, 5, 6}):
        unlock(a, f"p{i}")  # consent for the thread itself never overrides contagion
        r = s.stage(f"p{i}", trigger="auto", now=True)
        assert r.status == "held" and r.error_code in (
            "unverified_origin",
            "restricted_cross_thread_ref",
            "inherited_private_context",
        ), r
    if 7 in cases:
        a.conversation("p7", mark(7))
        unlock(a, "p7")
        r = s.stage("p7", trigger="auto")
        assert r.status == "queued"
        a.clock.tick(59)
        assert not s.process_due().data["processed"]
        assert s.cancel_queued(r.request_id).data["cancelled"] == 1
    if 8 in cases:
        a.conversation("p8", mark(8))
        with disconnected(a):
            r = s.stage("p8", now=True)
            assert r.status == "queued" and r.retryable and r.data["push"]["rolled_back"], r
            assert s.mark_private("p8").status == "ok"
        assert s.state.get_publish_request(r.request_id)["status"] == "cancelled"
    if 9 in cases:
        a.conversation("p9", mark(9))
        set_private_after_scan(a, monkeypatch, "p9")
    if 10 in cases:
        a.enable("claude_code")
        sid = str(uuid4())
        a.conversation("p10", mark(10), driver="claudeAgent")
        t.provider("p10", sid, driver="claudeAgent")
        native = ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app")
        native.session(
            sid,
            a.cwd,
            [
                Turn(1, mark(10), "reply " + mark(10)),
                Turn(2, "private follow-up", mark(10), entrypoint="claude-desktop"),
            ],
        )
        native.pointer(sid, a.cwd)
        assert s.mark_private("p10").status == "ok"
        # Discovery below is deliberately delayed until the cooldown exercise is over.
        return sid
    return None


def audit_device(device):
    s = device.service
    feed = s.feed().data["items"]
    assert_clean(feed)
    assert len(feed) == 1 and feed[0]["title"] == PUBLIC_MARKER
    assert_clean(s.read(feed[0]["share_id"]).data)
    assert len(s.index.indexed_revisions()) == 1
    for marker in PRIVATE_MARKERS:
        hits = s.search(marker).data["hits"]
        assert_clean(hits)
        assert all(marker not in h["snippet"] for h in hits)
    assert any(PUBLIC_MARKER in h["snippet"] for h in s.search(PUBLIC_MARKER).data["hits"])
    with database(s.config.index_db_path) as db:
        indexed = "\n".join(row[0] for row in db.execute("SELECT text FROM chunks"))
        assert PUBLIC_MARKER in indexed
        assert_clean(indexed)
    for root in (s.config.forks_root, s.data_dir / "staging", s.data_dir / "cache", s.data_dir / "logs"):
        for p in root.rglob("*"):
            if p.is_file():
                assert_clean(p.name.encode() + p.read_bytes())


@pytest.mark.parametrize("case", ["all", *range(1, 11)], ids=["C01-C12", *(f"C{i:02}" for i in range(1, 11))])
def test_C01_C12_sentinels(devices, case, monkeypatch, caplog, capsys):
    a, b = devices
    a.conversation("public", PUBLIC_MARKER)
    sid = private_cases(a, set(range(1, 11)) if case == "all" else {case}, monkeypatch)
    s = a.service
    if case == "all":
        unlock(a, "public")
        req = s.stage("public", trigger="auto")
        assert req.status == "queued"
        a.clock.tick(59)
        assert not s.process_due().data["processed"]
        with disconnected(a):
            a.clock.tick()
            r = s.process_due().data["processed"]
            assert len(r) == 1 and r[0]["error_code"] == "push_failed", r
        pending = s.state.get_sync_status("request:" + req.request_id)
        s = a.restart()
        a.clock.tick(360)
        assert s.process_due().data["processed"] == [
            {"request_id": req.request_id, "status": "published", "error_code": None}
        ]
        done = s.state.get_sync_status("request:" + req.request_id)
        assert pending["revision_id"] == done["revision_id"]
        assert s.stage("public", request_id=req.request_id, now=True).data["commit"] == done["commit"]
    else:
        s = a.restart()
        a.clock.tick(360)
        s.process_due()
        publish(a, "public")
    assert s.sync_push().data["push"]["ok"]
    pull(b.service)
    content = reachable(a.remote)
    assert_clean(content)
    assert PUBLIC_MARKER.encode() in content and git(a.remote, "rev-list", "--count", s.branch) == "1"
    (public,) = b.service.feed().data["items"]
    assert b.service.fork(public["share_id"]).status == "prepared"
    for d in devices:
        audit_device(d)
    output = capsys.readouterr()
    assert_clean(caplog.text + output.err + output.out)
    if sid:
        s.discover_and_triage()
        ids = s.state.conversations_for_native_id(sid, adapter="claude_code")
        pending = {i["conversation_id"] for i in s.triage_list().data["items"]}
        if case == 10:
            # Even explicit approval must not transfer a previous private decision to a new public share.
            for cid in ids:
                result = s.approve_triage(cid, project_slug="bid")
                assert_clean(reachable(a.remote))
                assert result.status == "held"
        assert not pending.intersection(ids), "C10: private native alias entered triage"
        assert all(s.state.is_private(cid) for cid in ids)
        assert_clean(reachable(a.remote))


def test_C34_unshare_rebuild(devices):
    a, b = devices
    a.t3.thread("main")
    a.t3.qa("main", 1, "withdrawalmarker", "ready", attachments=[a.t3.attach("notes.txt", b"original")])
    r = publish(a, "main")
    sid = r["share_id"]
    rid = r["revision_id"]
    pull(b.service)
    assert b.service.search("withdrawalmarker").data["hits"]
    f = b.service.fork(sid, rid, request_id="original-request")
    assert f.status == "prepared", f
    src = Path(f.data["source_dir"])
    copy = next(Path(f.data["work_dir"]).rglob("notes.txt"))
    assert src.is_dir() and copy.read_bytes() == b"original"
    copy.write_bytes(b"personal revision")
    result = a.service.unshare(sid)
    assert result.status == "ok" and result.data["push"]["ok"], result
    assert a.service.stage("main", now=True).status == "held"

    def check():
        pull(b.service)
        assert not b.service.feed().data["items"] and not b.service.search("withdrawalmarker").data["hits"]
        assert not b.service.index.indexed_revisions()
        assert b.service.fork(sid, rid).status == "error" and b.service.read(sid, revision_id=rid).status == "error"
        assert not src.exists() and copy.read_bytes() == b"personal revision"

    check()
    check()
    # Rebuild using a fresh local catalog/index, leaving all Git objects and personal files in place.
    cfg = b.service.config
    b.service.close()
    cfg.state_db_path = b.cwd.parent / "rebuilt-state.sqlite"
    cfg.index_db_path = b.cwd.parent / "rebuilt-index.sqlite"
    b.service = TeamGitService(cfg, clock=b.clock, env_secrets={})
    check()


def test_C34_withdraw_invalidates_cached_fork_request(devices):
    a, b = devices
    a.conversation("main", "withdrawalmarker")
    r = publish(a, "main")
    pull(b.service)
    sid = r["share_id"]
    rid = r["revision_id"]
    assert b.service.fork(sid, rid, request_id="repeat").status == "prepared"
    assert a.service.unshare(sid).data["push"]["ok"]
    pull(b.service)
    assert b.service.fork(sid, rid, request_id="repeat").status == "error"


def test_S02_mcp_and_selection(devices):
    a, b = devices
    t = a.t3
    t.thread("main")
    t.qa("main", 1, "excluded", "excluded answer")
    t.qa("main", 2, "included", "included answer")
    r = a.service.stage("main", actor="mcp", now=True)
    assert r.status in ("queued", "held") and not git(a.remote, "for-each-ref", "refs/heads/members")
    a.service.cancel_queued("main")
    revision = publish(a, "main", turn_range="2-2")
    cid = revision["conversation_id"]
    assert a.service.state.get_conversation(cid)["publish_mode"] == "manual"
    pull(b.service)
    view = b.service.read(revision["share_id"])
    assert [e["text"] for e in view.data["events"]] == ["included", "included answer"]
    assert a.service.stage(cid, trigger="auto", now=True).status == "held"
    assert b"excluded answer" not in reachable(a.remote)


def test_S02_selected_turn_excludes_other_attachments(devices):
    a, b = devices
    a.t3.thread("main")
    a.t3.qa("main", 1, "first", "first reply", attachments=[a.t3.attach("outside.txt", PRIVATE_MARKERS[0].encode())])
    a.t3.qa("main", 2, "second", "second reply", attachments=[a.t3.attach("inside.txt", PUBLIC_MARKER.encode())])
    r = publish(a, "main", turn_range="2")
    pull(b.service)
    files = b.service.read(r["share_id"]).data["files"]
    content = reachable(a.remote)
    assert PUBLIC_MARKER.encode() in content
    assert_clean(content)
    assert [f["display_name"] for f in files] == ["inside.txt"]


@pytest.mark.parametrize("kind", ["codex", "claude_code"])
def test_M15_triage(devices, monkeypatch, gitleaks_factory, kind):
    a, b = devices
    s = a.service
    cfg = s.config
    store = CodexStore(cfg.codex_home) if kind == "codex" else ClaudeStore(cfg.claude_config_dir, a.cwd.parent / "app")
    for i in range(3):
        store.session(str(uuid4()), a.cwd, [Turn(1, "metadata title " + str(i), "bodymarker" + str(i))])
    attempted = []
    adapter = s.adapter

    def watch(name):
        attempted.append(name)
        return adapter(name)

    monkeypatch.setattr(s, "adapter", watch)
    assert s.discover_and_triage().data["triage_items"] == 0 and set(attempted) <= {"t3"}
    a.enable(kind)
    client = s.adapter(kind)
    with monkeypatch.context() as m:
        m.setattr(client, "read_delta", lambda *a, **kw: pytest.fail("read transcript before approval"))
        s.discover_and_triage()
    items = s.triage_list().data["items"]
    assert len(items) == 3 and all(i["suggested_project"] == "bid" for i in items)
    for p in s.data_dir.rglob("*"):
        if p.is_file():
            assert b"bodymarker" not in p.read_bytes()
    assert not git(a.remote, "for-each-ref", "refs/heads/members")
    locked, ignored, approved = [i["conversation_id"] for i in items]
    assert s.mark_private(locked).status == "ok" and s.dismiss_triage(ignored).data["dismissed"] == 1
    s.discover_and_triage()
    assert [i["conversation_id"] for i in s.triage_list().data["items"]] == [approved]
    assert s.approve_triage(locked, project_slug="bid").status == "held"
    cfg.gitleaks_bin = str(gitleaks_factory("leak"))
    r = s.approve_triage(approved, project_slug="bid")
    assert r.status == "held" and r.error_code == "final_scan_failed", r
    assert not git(a.remote, "for-each-ref", "refs/heads/members")
    cfg.gitleaks_bin = str(gitleaks_factory("pass"))
    r = s.approve_triage(approved, project_slug="bid")
    assert r.status == "published", r
    pull(b.service)
    assert len(b.service.read(r.data["share_id"]).data["events"]) == 2


class Launcher:
    is_cli_fallback = False
    name = "recording-launcher"

    def __init__(self):
        self.calls = []

    def verify_runtime_mode(self):
        return "approval-required"

    def launch(self, req):
        self.calls.append(req)
        return {"threadId": "receiver-thread", "runtimeMode": "approval-required"}


@pytest.mark.parametrize("available", [True, False])
def test_A07_A10_dev_handoff(devices, available):
    a, b = devices
    a.t3.relay_graph()
    launcher = Launcher()
    b.service.launcher = launcher
    git(b.cwd, "init", "--initial-branch=main")
    git(b.cwd, "config", "user.email", "qa@example.invalid")
    git(b.cwd, "config", "user.name", "QA")
    git(b.cwd, "commit", "--allow-empty", "-m", "baseline")
    baseline = git(b.cwd, "rev-parse", "HEAD")
    git(b.cwd, "commit", "--allow-empty", "-m", "latest")
    latest = git(b.cwd, "rev-parse", "HEAD")
    b.service.config.get_project("bid").trusted_repositories = {"business": str(b.cwd)}
    cid = a.service.resolve_conversation("main")
    a.service.state.update_metadata(
        cid, kind="dev", code_ref={"repo_alias": "business", "commit_sha": baseline if available else "0" * 40}
    )
    r = publish(a, "main")
    sid = r["share_id"]
    rid = r["revision_id"]
    before = b.t3.db.read_bytes()
    pull(b.service)
    pull(b.service)
    assert b.t3.db.read_bytes() == before and not launcher.calls
    view = b.service.read(sid).data
    assert view["verification"]["verified"] and view["files"][0]["available"]
    texts = [e.get("text") for e in view["events"]]
    assert texts.count("answer:child") == 1 and "answer:nested" in texts and "answer:ordinary" not in texts
    assert len(view["manifest"]["tasks"]) == 3
    result = b.service.fork(sid, rid, request_id="relay-dev")
    if not available:
        assert result.status == "prepared" and result.data["readonly_degraded"] and not launcher.calls
        assert b.service.state.get_read_baseline(a.service.branch, sid) is None
        return
    assert result.status == "launched", result
    assert b.service.fork(sid, rid, request_id="relay-dev").data["fork_id"] == result.data["fork_id"]
    (req,) = launcher.calls
    wt = Path(req.existing_worktree)
    assert git(wt, "rev-parse", "HEAD") == baseline and git(b.cwd, "rev-parse", "HEAD") == latest
    assert not git(wt, "status", "--porcelain", "--untracked-files=all")
    assert next(Path(req.source_dir).rglob("说明.txt")).read_bytes() == b"QA_HANDOFF"
    assert b.service.state.get_read_baseline(a.service.branch, sid) == rid
    assert git(a.remote, "rev-parse", a.service.branch) == r["commit"]


DOC = "正文/方案.docx"
SHEET = "附件/参数表.xlsx"


def doc_revisions(a, b):
    path = a.cwd / DOC
    path.parent.mkdir()
    first = docx(path, "第一版").read_bytes()
    a.t3.thread("main")
    a.t3.qa("main", 1, "proposal", "r1")
    a.change("main", 1, path)
    r1 = publish(a, "main")
    sid = r1["share_id"]
    pull(b.service)
    assert b.service.mark_read(a.service.branch, sid, r1["revision_id"]).status == "ok"
    a.t3.qa("main", 2, "update", "r2")
    a.t3.thread("side", parent="main", sidechat=True)
    a.t3.qa("side", 1, "review", "yes")
    second = docx(path, "第二版").read_bytes()
    assert first != second
    sheet = a.cwd / SHEET
    sheet.parent.mkdir()
    sheet.write_bytes(b"PK\x03\x04\x00QA-book")
    a.change("main", 2, sheet)
    r2 = publish(a, "main", confirmed_binary_paths=[SHEET])
    assert r2["share_id"] == sid
    path.write_bytes(second)
    same = publish(a, "main", confirmed_binary_paths=[SHEET])
    assert same.get("unchanged") and same["revision_id"] == r2["revision_id"]
    for _ in range(2):
        pull(b.service)
        (entry,) = b.service.feed().data["items"]
        d = entry["delta"]
        assert (d["new_turns"], d["added"], d["updated_version"]) == (2, 1, 1), d
        assert d["new_turns_by_kind"] == {"main": 1, "sidechat": 1, "subagent": 0}
        old = b.service.read(sid, revision_id=r1["revision_id"]).data
        assert old["files"][0]["file_version"] == 1
        view = b.service.read(sid, revision_id=r2["revision_id"]).data
        changes = {f["logical_path"]: f for f in view["delta"]["files"]}
        assert (
            changes[DOC]["from_version"] == 1
            and changes[DOC]["to_version"] == 2
            and changes[SHEET]["change"] == "added"
        )
    return r2, second


def continue_draft(device, source):
    s = device.service
    r = s.fork(source["share_id"], source["revision_id"])
    assert r.status == "prepared", r
    work = Path(r.data["work_dir"])
    original = Path(r.data["source_dir"]) / "files" / DOC
    copy = work / DOC
    assert not copy.samefile(original) and copy.read_bytes() == original.read_bytes()
    before = original.read_bytes()
    docx(copy, "第三版 " + s.config.author)
    device.t3.thread("follow", worktreePath=str(work))
    device.t3.qa("follow", 1, "review " + s.config.author, "continued")
    device.change("follow", 1, copy)
    assert s.link_fork_thread(r.data["fork_id"], "follow").status == "ok"
    rev = publish(device, "follow")
    assert rev["share_id"] != source["share_id"] and original.read_bytes() == before
    return rev, copy


@pytest.mark.parametrize("devices", [3], indirect=True)
def test_B01_B08_three_way_relay(devices):
    a, b, c = devices
    r2, second = doc_revisions(a, b)
    pull(c.service)
    branches = [continue_draft(device, r2) for device in (b, c)]
    pull(a.service)
    versions = []
    changes = []
    for rev, copy in branches:
        view = a.service.read(rev["share_id"]).data
        m = view["manifest"]
        origin = m["forked_from"]
        assert m["parent_revision_id"] is None and origin == {
            "author": "alice",
            "device_id": "mac",
            "share_id": r2["share_id"],
            "revision_id": r2["revision_id"],
            "git_commit": r2["commit"],
        }
        assert view["delta"]["summary"]["new_turns"] == 1
        assert all(e.get("text") != "proposal" for e in view["events"])
        versions.append([(f["logical_path"], f["file_version"], f["sha256"]) for f in view["files"]])
        changes.append(view["delta"]["compared_files_against"])
        assert copy.read_bytes() != second
    assert (a.cwd / DOC).read_bytes() == second and git(a.remote, "rev-parse", a.service.branch) == r2["commit"]
    assert [rev.get("warnings") for rev, _ in branches] == [[], []], versions
    originals = [{p: (v, digest) for p, v, digest in files} for files in versions]
    assert all(DOC in files and files[DOC][0] == 3 for files in originals), versions
    assert originals[0][DOC][1] != originals[1][DOC][1]
    assert changes == ["forked_from", "forked_from"]


def test_B07_cross_author_delta_independent_of_work_dir(devices):
    a, b = devices
    for d in (a, b):
        d.t3.thread("draft")
        d.t3.qa("draft", 1, "document " + d.service.config.author, "done")
        docx(d.cwd / "draft.docx", "revision " + d.service.config.author)
        d.change("draft", 1, d.cwd / "draft.docx")
    first = publish(a, "draft")
    pull(b.service)
    forked = b.service.fork(first["share_id"])
    assert forked.status == "prepared"
    assert b.service.link_fork_thread(forked.data["fork_id"], "draft").status == "ok"
    second = publish(b, "draft")
    pull(a.service)
    view = a.service.read(second["share_id"]).data
    assert view["files"][0]["file_version"] == 2
    assert view["manifest"]["forked_from"]["git_commit"] == first["commit"]
    assert view["delta"]["compared_files_against"] == "forked_from"
    assert view["delta"]["summary"]["updated_version"] == 1


def test_B02_service_supplement(devices):
    a, b = devices
    t = a.t3
    t.thread("draft")
    run = t.run("draft", 1)
    t.message("draft", 11, "user", "question", run=run)
    t.message("draft", 12, "assistant", "progress", run=run, phase="commentary")
    r1 = publish(a, "draft")
    pull(b.service)
    sid = r1["share_id"]
    assert b.service.mark_read(a.service.branch, sid, r1["revision_id"]).status == "ok"
    t.message("draft", 13, "assistant", "late answer", run=run, phase="final_answer")
    r2 = publish(a, "draft")
    pull(b.service)
    view = b.service.read(sid, revision_id=r2["revision_id"]).data
    assert view["delta"]["summary"]["new_turns"] == 0 and view["delta"]["supplements"]["main"] == 1


@pytest.mark.parametrize("kind", ["codex", "claude_code"])
def test_M11_service_revisions_keep_earlier_turns(devices, kind):
    a, b = devices
    a.enable(kind)
    s = a.service
    sid = str(uuid4())
    store = (
        CodexStore(s.config.codex_home)
        if kind == "codex"
        else ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app")
    )
    path = store.session(sid, a.cwd, [Turn(1, "first question", "first answer")])
    s.discover_and_triage()
    (item,) = s.triage_list().data["items"]
    cid = item["conversation_id"]
    r = s.approve_triage(cid, project_slug="bid")
    assert r.status == "published", r
    share = r.data["share_id"]
    pull(b.service)
    assert b.service.read(share).data["total_events"] == 2
    s = a.restart()
    second = [Turn(2, "second question", "second answer", entrypoint="claude-desktop")]
    if kind == "claude_code":
        store.session(sid, a.cwd, second, append=True)
    else:
        write_jsonl(path, store.records(sid, a.cwd, second), append=True)
        with database(store.db) as conn:
            conn.execute("UPDATE threads SET originator='Codex Desktop'")
    r2 = publish(a, cid)
    assert r2["share_id"] == share
    pull(b.service)
    view = b.service.read(share, revision_id=r2["revision_id"], since_revision_id=r.data["revision_id"]).data
    assert view["delta"]["summary"]["new_turns"] == 1
    assert [e["text"] for e in view["events"]] == ["first question", "first answer", "second question", "second answer"]
    path.unlink()
    s.discover_and_triage()
    assert not s.state.is_withdrawn(share)


@pytest.mark.parametrize("kind", ["codex", "claude_code"])
def test_M11_service_discovers_shared_identity(devices, kind):
    a, b = devices
    a.enable(kind)
    s = a.service
    sid = str(uuid4())
    store = (
        CodexStore(s.config.codex_home)
        if kind == "codex"
        else ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app")
    )
    turns = [Turn(i, f"question {i}", f"answer {i}") for i in (1, 2)]
    store.session(sid, a.cwd, turns)
    s.discover_and_triage()
    (item,) = s.triage_list().data["items"]
    cid = item["conversation_id"]
    r = s.approve_triage(cid, project_slug="bid")
    assert r.status == "published", r
    driver = "codex" if kind == "codex" else "claudeAgent"
    a.t3.thread("t3-resume", driver=driver)
    pid = a.t3.provider("t3-resume", sid, driver=driver, first=1, last=3)
    for t in turns + [Turn(3, "question 3", "answer 3")]:
        key = t.uid(sid, "final_answer")
        a.t3.qa(
            "t3-resume",
            t.number,
            t.question,
            t.answer,
            provider_id=pid,
            turn=t.uid(sid, "turn"),
            item_id=key if kind == "codex" else "msg_" + key + ":text:0",
        )
    s.discover_and_triage()
    fresh = publish(a, "t3-resume")
    pull(b.service)
    shares = {row["share_id"] for row in b.service.feed().data["items"]}
    assert len(shares) == 1 and fresh["share_id"] == r.data["share_id"]
    assert s.resolve_conversation("t3-resume") == cid


def test_S02_mcp_replayed_user_request(devices):
    a, _ = devices
    a.conversation("ready", "first")
    publish(a, "ready", request_id="same-request")
    before = git(a.remote, "rev-parse", a.service.branch)
    response = a.service.stage("ready", now=True, actor="mcp", request_id="same-request")
    assert git(a.remote, "rev-parse", a.service.branch) == before
    assert response.status in ("queued", "held")
