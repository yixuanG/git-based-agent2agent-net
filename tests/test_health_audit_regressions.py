"""Health audit regressions: S1-S3, F1-F9, U1-U5. Each test replays the original failure against real local Git."""

import os
import re
import sqlite3
import subprocess
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import ClaudeStore, T3Store, Turn, git, png
from test_cli_mcp_export_scheduler import invoke as invoke
from test_e2e_service_and_10priv1pub import devices as devices
from test_e2e_service_and_10priv1pub import disconnected, publish, pull, reachable, unlock

from team_git import mcp_server, scheduler, service
from team_git.config import dump_team_toml, load_config
from team_git.files.tracker import AttachmentTracker
from team_git.git_sync import plumbing
from team_git.git_sync.verify import verify_main_chain, verify_member_branch
from team_git.models import (
    EventRecord,
    LocalConfig,
    ProjectBinding,
    RawAttachmentRef,
    RawEvent,
    StreamRecord,
    TaskRecord,
    TeamMemberDevice,
)
from team_git.security.signing import generate_ed25519_keypair
from team_git.service import MCP_APPROVAL, TeamGitService, initialize
from team_git.state import StateDB

ROOT = Path(__file__).resolve().parents[1]
SECRET = b"CRASH-SECRET-TEXT"


class Killed(BaseException):
    """Process death: nothing in the code under test may catch or repair it."""


def die(*_args, **_kwargs):
    raise Killed


def stage(device, tid, **kwargs):
    device.clock.tick()
    return device.service.stage(tid, now=True, **kwargs)


def members_ref(device):
    return "refs/heads/" + device.service.branch


def crash(device, tid, monkeypatch, target, name, replacement):
    """Publish ``tid`` in a process that dies where ``name`` is called, then start a fresh process."""
    with monkeypatch.context() as m:
        m.setattr(target, name, replacement)
        with pytest.raises(Killed):
            stage(device, tid)
    device.restart()
    device.clock.tick(5)


def make_admin(device):
    key = device.service.registry().find_device(device.service.config.author, device.service.config.device_id)
    r = device.service.add_member(key.uid, key.did, key.key_id, key.public_key, role="admin")
    assert r.status == "ok" and r.data["push"]["ok"], r


def forge_main(remote, work, registry, *, key=None, amend=False):
    """Attacker with repository write access only: edit TEAM.toml in a normal clone and push it."""
    subprocess.run(["git", "clone", "-q", str(remote), str(work)], check=True)
    (work / "TEAM.toml").write_text(dump_team_toml(registry), encoding="utf8")
    sign = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={key}", "-c", "commit.gpgsign=true"] if key else []
    base = ["git", "-C", str(work), "-c", "user.name=x", "-c", "user.email=x@example.invalid", *sign]
    subprocess.run([*base, "commit", "-qam", "update", *(["--amend"] if amend else [])], check=True)
    subprocess.run([*base, "push", "-q", "--force", "origin", "HEAD:main"], check=True)
    return git(work, "rev-parse", "HEAD")


# ------------------------------------------------------------------------------------------------------------------ S1


@pytest.mark.parametrize("real_kill", [False, True], ids=["restart", "process"])
def test_S1_crash_before_push_never_leaks_private_text(devices, monkeypatch, real_kill):
    a, b = devices
    a.conversation("secret", SECRET.decode())
    a.conversation("other", "harmless")
    if real_kill and hasattr(os, "fork"):
        pid = os.fork()
        if pid == 0:
            try:
                TeamGitService._push_or_rollback = lambda *_a, **_k: os._exit(9)
                config = load_config(a.service.data_dir / "config.toml", environ={})
                TeamGitService(config, clock=a.clock, env_secrets={}).stage("secret", now=True)
            finally:
                os._exit(1)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9
        a.clock.tick(5)
    else:
        crash(a, "secret", monkeypatch, TeamGitService, "_push_or_rollback", die)
    assert plumbing.resolve_ref(a.service.bare, members_ref(a)) is None  # no local ref knows the commit
    assert a.service.mark_private("secret").data["already_published_share_id"] is None
    publish(a, "other")
    assert a.service.sync().status == "ok"
    assert SECRET not in reachable(a.remote)
    pull(b.service)
    assert [i["title"] for i in b.service.feed().data["items"]] == ["harmless"]


@pytest.mark.parametrize("request_id", [None, "same-request"])
def test_S1_crashed_conversation_publishes_again(devices, monkeypatch, request_id):
    a, b = devices
    a.conversation("t", "first")
    publish(a, "t")
    a.t3.qa("t", 2, "second", "reply")
    with monkeypatch.context() as m:
        m.setattr(TeamGitService, "_push_or_rollback", die)
        with pytest.raises(Killed):
            stage(a, "t", request_id=request_id)
    a.restart()
    assert stage(a, "t", request_id=request_id).status == "published"
    a.t3.qa("t", 3, "third", "reply")
    last = publish(a, "t")
    pull(b.service)
    assert b.service.read(last["share_id"]).data["total_events"] == 6


def test_S1_unpushed_commit_of_an_older_version_is_dropped(devices, monkeypatch):
    """Versions before this fix advanced the branch first; such a leftover must not ride along after upgrading."""
    a, b = devices
    a.conversation("first", "first")
    kept = publish(a, "first")
    original = plumbing.commit_revision_to_bare_repo
    a.conversation("secret", SECRET.decode())
    a.conversation("other", "harmless")

    def old_version(*args, **kwargs):
        original(*args, **{**kwargs, "advance": True})
        raise Killed

    crash(a, "secret", monkeypatch, plumbing, "commit_revision_to_bare_repo", old_version)
    assert git(a.service.bare, "rev-list", "--count", members_ref(a)) == "2"
    # A withdrawal made on top of the leftover, offline, has to survive the cleanup.
    with disconnected(a):
        assert a.service.unshare(kept["share_id"]).status == "ok"
    assert a.service.mark_private("secret").status == "ok"
    assert a.service.sync_push().data["push"]["ok"]
    publish(a, "other")
    assert SECRET not in reachable(a.remote)
    pull(b.service)
    assert [i["title"] for i in b.service.feed().data["items"]] == ["harmless"]


def test_S1_revisions_published_without_remote(devices):
    """Nothing saved without a remote is delivered once there is one: it is discarded and has to be pushed again."""
    a, b = devices
    s = a.service
    git(s.bare, "remote", "remove", "origin")
    a.conversation("keep", "harmless")
    a.conversation("secret", SECRET.decode())
    for tid in ("keep", "secret"):
        a.clock.tick()
        r = s.stage(tid, now=True)
        assert r.status == "published" and not r.data["pushed"]
    assert s.mark_private("secret").status == "ok"
    git(s.bare, "remote", "add", "origin", str(a.remote))
    assert s.sync().data["push"]["offline_discarded"] == 1
    a.clock.tick(120)
    s.sync()
    assert not git(a.remote, "for-each-ref", "refs/heads/members")
    held = {i["conversation_id"]: i["held_reason"] for i in s.state.list_publish_queue(status="held")}
    assert held == {s.resolve_conversation("keep"): "offline_revisions_discarded"}
    publish(a, "keep")
    assert SECRET not in reachable(a.remote)
    pull(b.service)
    assert [i["title"] for i in b.service.feed().data["items"]] == ["harmless"]


def test_S1_plugin_timeout_exceeds_git_timeouts():
    source = (ROOT / "t3x-team-share/server.mjs").read_text(encoding="utf8")
    cli_ms = int(re.search(r"CLI_TIMEOUT_MS = ([\d_]+);", source)[1].replace("_", ""))
    scans = 2 * LocalConfig("a", "b", Path()).gitleaks_timeout_seconds
    worst = (
        plumbing.LOCK_TIMEOUT_SECONDS
        + scans
        + 2 * (plumbing.LS_REMOTE_TIMEOUT_SECONDS + plumbing.NETWORK_TIMEOUT_SECONDS)
    )
    assert cli_ms > 1000 * worst


# ------------------------------------------------------------------------------------------------------------------ S2


@pytest.mark.parametrize("signer", ["unsigned", "self_made_admin", "member"])
def test_S2_forged_team_toml_is_refused(devices, sandbox, tmp_path, signer):
    a, b = devices
    make_admin(a)
    a.conversation("real", "real")
    publish(a, "real")
    pull(b.service)
    trusted = b.service.state.get_trusted_tip("main")
    before = b.service.registry()
    evil, public = generate_ed25519_keypair(tmp_path / "evil", "evil-key")
    forged = b.service.registry()
    forged.members.append(TeamMemberDevice("alice", "laptop2", "evil-key", public, "admin"))
    # "member": bob's key is registered, but bob is no admin.
    key = {"unsigned": None, "self_made_admin": evil, "member": b.service.config.signing_key_path}[signer]
    oid = forge_main(a.remote, tmp_path / "clone", forged, key=key)

    # The forged device publishes something under alice's name.
    home = sandbox / "evil-home"
    store = T3Store(home / "t3")
    store.project(home / "bid")
    plumbing.init_bare_repo(home / "repo.git", str(a.remote))
    cfg = LocalConfig(
        "alice",
        "laptop2",
        home,
        bare_repo_path=home / "repo.git",
        state_db_path=home / "s",
        index_db_path=home / "i",
        signing_key_path=evil,
        signer_key_id="evil-key",
        gitleaks_bin=a.service.config.gitleaks_bin,
        t3_data_dir=store.root,
    )
    with TeamGitService(cfg, clock=a.clock, env_secrets={}) as attacker:
        attacker.trusted_main = lambda: (oid, forged)  # the attacker does not care about our checks
        attacker.register("bid", allowed_roots=[str(home / "bid")], t3_project_ids=["proj"], enabled_at="2020-01-01")
        store.thread("f", title="FORGED")
        store.qa("f", 1, "q", "a")
        assert attacker.stage("f", now=True).status == "published"

    for _ in range(2):  # the refusal is reported on every pull, and stays a refusal
        r = b.service.sync_pull()
        assert r.status == "ok" and r.error_code == "team_toml_unverified"
        assert r.data["errors"] == ["team_toml_unverified"] and r.data["fetch_errors"] == 1
        assert [x["branch"] for x in r.data["branches"]] == ["members/alice/mac"]
    assert b.service.registry() == before and b.service.state.get_trusted_tip("main") == trusted
    assert plumbing.resolve_ref(b.service.bare, "refs/team-remote/main") == trusted
    assert [i["title"] for i in b.service.feed().data["items"]] == ["real"]
    git(b.service.bare, "fetch", "-q", "origin", "members/alice/laptop2:refs/team-remote/members/alice/laptop2")
    res = verify_member_branch(
        b.service.bare,
        uid="alice",
        did="laptop2",
        candidate_ref="refs/team-remote/members/alice/laptop2",
        trusted_tip_oid=None,
        registry=b.service.registry(),
    )
    assert not res["ok"] and res["errors"][0].startswith("device_unregistered")
    # The team keeps working, and heals as soon as the remote is repaired.
    a.t3.qa("real", 2, "more", "reply")
    publish(a, "real")
    git(a.remote, "update-ref", "refs/heads/main", trusted)
    pull(b.service)
    _, carol = generate_ed25519_keypair(tmp_path / "carol", "carol")
    assert a.service.add_member("carol", "desk", "carol", carol).data["push"]["ok"]
    pull(b.service)
    assert b.service.registry().find_device("carol", "desk")


def test_S2_rewritten_history_is_refused(devices, tmp_path):
    a, b = devices
    make_admin(a)
    pull(b.service)
    trusted = b.service.state.get_trusted_tip("main")
    changed = b.service.registry()
    changed.team_name = "rewritten"
    # Even the real admin key cannot replace a commit that others already trust.
    oid = forge_main(a.remote, tmp_path / "clone", changed, key=a.service.config.signing_key_path, amend=True)
    assert b.service.sync_pull().error_code == "team_toml_unverified"
    res = verify_main_chain(b.service.bare, candidate_oid=oid, trusted_tip_oid=trusted)
    assert res["errors"][0].startswith("main_rewritten") and b.service.state.get_trusted_tip("main") == trusted


def test_S2_first_pull_checks_the_first_commit(sandbox, tmp_path, invoke):
    remote = tmp_path / "origin.git"
    remote.mkdir()
    git(remote, "init", "--bare", "--initial-branch=main")
    admin = initialize(
        "alice",
        device_id="mac",
        team_repo_url=str(remote),
        data_dir=tmp_path / "alice",
        bootstrap_team=True,
        environ={},
    )
    assert admin.data["push"]["ok"]
    with TeamGitService(config_path=tmp_path / "alice/config.toml") as s:
        first = s.state.get_trusted_tip("main")
        assert first == git(remote, "rev-parse", "main")  # pinned by init itself
        new = initialize("bob", device_id="win", team_repo_url=str(remote), data_dir=tmp_path / "bob", environ={})
        assert s.add_member("bob", "win", new.data["key_id"], new.data["public_key"]).data["push"]["ok"]
        second = s.state.get_trusted_tip("main")
        registry = s.registry()
    with TeamGitService(config_path=tmp_path / "bob/config.toml") as s:
        assert s.sync_pull().error_code is None
        assert s.state.get_trusted_tip("main") == second and s.registry() == registry
        # A plain member can neither change the team nor declare themselves its admin.
        assert s.add_member("eve", "x", "eve", new.data["public_key"]).error_code == "not_admin"
        assert s.revoke_member("alice", "mac").error_code == "not_admin"
    again = initialize("bob", data_dir=tmp_path / "bob", bootstrap_team=True, environ={})
    assert again.error_code == "team_already_bootstrapped"
    # A newcomer whose very first pull meets a forged history trusts nothing and publishes nothing.
    forge_main(remote, tmp_path / "clone", registry, amend=True)
    initialize("carol", device_id="mac", team_repo_url=str(remote), data_dir=tmp_path / "carol", environ={})
    with TeamGitService(config_path=tmp_path / "carol/config.toml") as s:
        assert s.sync_pull().error_code == "team_toml_unverified"
        assert s.state.get_trusted_tip("main") is None and not s.registry().members
        assert {"name": "team_toml", "status": "fail", "code": "unverified"} in s.doctor().data["checks"]


# ------------------------------------------------------------------------------------------------------------------ S3


def lost_connection(monkeypatch, *, confirmed):
    """The remote accepts the push; the connection breaks before (or right after) git reports it."""
    push, ls = plumbing._push, plumbing._ls_remote
    state = {"pushed": False}

    def do_push(*args):
        proc = push(*args)
        assert proc.returncode == 0
        state["pushed"] = True
        if confirmed:
            return proc
        raise plumbing.GitSyncError("git_timeout", "connection lost", retryable=True)

    def do_ls(bare, remote):
        if state["pushed"]:
            raise plumbing.GitSyncError("remote_unavailable", "connection lost", retryable=True)
        return ls(bare, remote)

    monkeypatch.setattr(plumbing, "_push", do_push)
    monkeypatch.setattr(plumbing, "_ls_remote", do_ls)


@pytest.mark.parametrize("confirmed", [True, False])
def test_S3_connection_lost_right_after_push(devices, monkeypatch, confirmed):
    a, b = devices
    a.conversation("t", "first")
    publish(a, "t")
    a.t3.qa("t", 2, "second", "reply")
    with monkeypatch.context() as m:
        lost_connection(m, confirmed=confirmed)
        r = stage(a, "t", request_id="interrupted")
    assert r.status == ("published" if confirmed else "queued"), r
    tip = git(a.remote, "rev-parse", a.service.branch)
    a.conversation("new", "unrelated")
    publish(a, "new")  # any other conversation continues on top of it
    assert git(a.remote, "rev-parse", a.service.branch + "^") == tip
    a.clock.tick(1000)
    if not confirmed:
        assert [x["status"] for x in a.service.process_due().data["processed"]] == ["published"]
    assert git(a.remote, "rev-list", "--count", a.service.branch) == "3"  # the second turn is not published twice
    a.t3.qa("t", 3, "third", "reply")
    last = publish(a, "t")
    pull(b.service)
    view = b.service.read(last["share_id"]).data
    assert view["total_events"] == 6 and len(view["revisions"]) == 3
    assert {i["title"] for i in a.service.feed().data["items"]} == {"first", "unrelated"}


@pytest.mark.parametrize("moment", ["before_refs", "before_state"])
def test_S3_crash_after_push_is_adopted(devices, monkeypatch, moment):
    a, b = devices
    a.conversation("t", "first findable")
    a.conversation("new", "unrelated")
    if moment == "before_refs":
        push = plumbing._push

        def push_then_die(*args):
            assert push(*args).returncode == 0
            raise Killed

        crash(a, "t", monkeypatch, plumbing, "_push", push_then_die)
    else:
        deliver = TeamGitService._push_or_rollback

        def deliver_then_die(*args):
            assert deliver(*args)["ok"]
            raise Killed

        crash(a, "t", monkeypatch, TeamGitService, "_push_or_rollback", deliver_then_die)
    assert not a.service.feed().data["items"]
    publish(a, "new")
    s = a.service
    share = s.state.get_conversation(s.resolve_conversation("t"))["share_id"]
    assert s.read(share).data["verification"]["is_own"] and s.search("findable").data["hits"]
    assert s.mark_private("t").data["already_published_share_id"] == share  # the truth, although the process died
    assert s.unprivate("t", confirm=True).status == "ok"
    a.t3.qa("t", 2, "second", "reply")
    assert publish(a, "t")["share_id"] == share
    pull(b.service)
    assert b.service.read(share).data["total_events"] == 4


def test_S3_installation_already_stuck_recovers(devices):
    """State left by the old version: remote ahead, local branch rolled back, writing halted by a conflict ref."""
    a, _ = devices
    a.conversation("t", "first")
    publish(a, "t")
    base = git(a.service.bare, "rev-parse", members_ref(a))
    meta = a.service.state.get_sync_status(
        "share:" + (share := a.service.state.get_conversation(a.service.resolve_conversation("t"))["share_id"])
    )
    a.t3.qa("t", 2, "second", "reply")
    lost = publish(a, "t")
    s = a.service
    git(s.bare, "update-ref", members_ref(a), base)
    git(s.bare, "update-ref", "refs/team-remote/" + s.branch, base)
    git(s.bare, "update-ref", "refs/team-conflict/" + s.branch, lost["commit"])
    s.state.set_sync_status("share:" + share, meta)
    s.state.delete_catalog(s.branch, share, lost["revision_id"])
    s.state.set_sync_status("own_branch_tip", base)
    assert s.sync_push().data["push"]["ok"]
    assert s.state.get_catalog(share, lost["revision_id"], branch=s.branch)["is_own"]
    a.t3.qa("t", 3, "third", "reply")
    publish(a, "t")


def test_S3_foreign_commits_on_own_branch_are_not_adopted(devices, tmp_path):
    a, b = devices
    a.conversation("t", "first")
    publish(a, "t")
    tip = git(a.service.bare, "rev-parse", members_ref(a))
    work = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", "-b", a.service.branch, str(a.remote), str(work)], check=True)
    key = b.service.config.signing_key_path
    base = ["git", "-C", str(work), "-c", "user.name=x", "-c", "user.email=x@example.invalid", "-c", "gpg.format=ssh"]
    subprocess.run([*base, "-c", f"user.signingkey={key}", "commit", "-qS", "--allow-empty", "-m", "x"], check=True)
    subprocess.run([*base, "push", "-q", "origin", "HEAD"], check=True)
    a.t3.qa("t", 2, "second", "reply")
    assert stage(a, "t").error_code == "branch_diverged"
    assert git(a.service.bare, "rev-parse", members_ref(a)) == tip


# ------------------------------------------------------------------------------------------------------------------ F1


def test_F1_uploads_sharing_a_name(devices):
    a, b = devices
    t = a.t3
    t.thread("main")
    same = b"# one"
    t.qa("main", 1, "q1", "a1", attachments=[t.attach("notes.md", same)])
    t.qa("main", 2, "q2", "a2", attachments=[t.attach("notes.md", b"# two"), t.attach("NOTES.md", b"# three")])
    t.qa("main", 3, "q3", "a3", attachments=[t.attach("notes.md", same)])
    r = publish(a, "main")
    pull(b.service)
    files = b.service.read(r["share_id"]).data["files"]
    names = sorted(f["logical_path"] for f in files)
    assert len(files) == 3 and all(f["available"] for f in files)
    assert names[2] == "attachments/notes.md" or "attachments/notes.md" in names
    assert all(re.fullmatch(r"attachments/notes(-[0-9a-f]{8})?\.md", n, re.I) for n in names), names
    assert len({n.casefold() for n in names}) == 3
    # Names are stable: a later turn with yet another file leaves the earlier ones alone.
    t.qa("main", 4, "q4", "a4", attachments=[t.attach("notes.md", b"# four")])
    second = publish(a, "main")
    pull(b.service)
    now = {f["logical_path"]: f for f in b.service.read(second["share_id"]).data["files"]}
    assert len(now) == 4 and all(now[f["logical_path"]]["sha256"] == f["sha256"] for f in files)
    assert all(f["file_version"] == 1 for f in now.values())


def test_F1_workspace_conflicts_stay_conflicts(workspace, sandbox):
    (sandbox / "other").mkdir()
    paths = [workspace / "a.txt", sandbox / "other/a.txt"]
    for n, p in enumerate(paths):
        p.write_text(str(n))
    (workspace / "attachments").mkdir()
    (workspace / "attachments/up.txt").write_text("workspace")
    store = sandbox / ".t3/userdata/attachments"
    store.mkdir(parents=True)
    (store / "id1.txt").write_text("upload")
    tracker = AttachmentTracker(
        t3_data_dir=store.parent, project=ProjectBinding("bid", allowed_roots=[str(workspace), str(sandbox / "other")])
    )
    refs = [RawAttachmentRef(f"fc{n}", "a.txt", str(p), origin="file_change") for n, p in enumerate(paths)]
    refs.append(RawAttachmentRef("id1", "up.txt"))
    refs.append(RawAttachmentRef("fc9", "up.txt", str(workspace / "attachments/up.txt"), origin="file_change"))
    tracked, unresolved = tracker.track(refs)
    assert [(u.ref.ref_id, u.error) for u in unresolved] == [
        ("fc0", "logical_path_conflict"),
        ("fc1", "logical_path_conflict"),
    ]
    by_id = {t.resolved.ref.ref_id: t.logical_path for t in tracked}
    assert by_id["fc9"] == "attachments/up.txt"  # a real path never gives way to an upload
    assert re.fullmatch(r"attachments/up-[0-9a-f]{8}\.txt", by_id["id1"])


# ------------------------------------------------------------------------------------------------------------------ F2


def test_F2_scheduled_sync_finds_new_conversations(devices):
    a, b = devices
    a.conversation("bg", "BACKGROUND")
    unlock(a, "bg")
    a.conversation("locked", "LOCKED-THREAD")
    a.conversation("hidden", "PRIVATE-THREAD")
    a.service.mark_private("hidden")
    a.t3.project(a.cwd.parent / "elsewhere", "elsewhere")
    a.conversation("foreign", "UNREGISTERED", project="elsewhere")
    first = a.service.sync().data
    assert first["discover"]["queued"] == 1 and not first["due"]["processed"]  # the cooldown is still a chance to undo
    a.clock.tick(4 * 3600)
    assert [x["status"] for x in a.service.sync().data["due"]["processed"]] == ["published"]
    a.clock.tick(4 * 3600)
    idle = a.service.sync().data
    assert not idle["discover"]["queued"] and not idle["due"]["processed"]
    remote = reachable(a.remote)
    assert b"BACKGROUND" in remote and b"PRIVATE-THREAD" not in remote and b"UNREGISTERED" not in remote
    assert b"LOCKED-THREAD" not in remote
    pull(b.service)
    assert len(b.service.feed().data["items"]) == 1


def test_F2_sync_respects_undo_selection_and_confirmation(devices):
    a, _ = devices
    s = a.service
    a.conversation("undone", "UNDONE")
    unlock(a, "undone")
    s.discover_and_triage()
    s.cancel_queued("undone")
    a.conversation("plugin", "PLUGIN-UNDO")  # undone in the T3 capsule: the core never had a queue item
    unlock(a, "plugin")
    s.cancel_queued("thread:plugin")
    a.t3.thread("part")
    a.t3.qa("part", 1, "NOT-SELECTED", "x")
    a.t3.qa("part", 2, "selected", "y")
    s.stage("part", actor="cli", turn_range="2")
    a.t3.thread("image")
    a.t3.qa("image", 1, "q", "a", attachments=[a.t3.attach("p.png", png(a.cwd / "p.png").read_bytes(), "image/png")])
    unlock(a, "image")
    for _ in range(4):
        s.sync()
        a.clock.tick(4 * 3600)
    remote = reachable(a.remote)
    assert b"UNDONE" not in remote and b"PLUGIN-UNDO" not in remote and b"NOT-SELECTED" not in remote
    assert b"selected" in remote
    image = s.state.list_publish_queue(conversation_id=s.resolve_conversation("image"))
    assert [i["status"] for i in image] == ["confirm_required"]  # asked once, not once per sync
    # A new turn is a new decision.
    a.t3.qa("undone", 2, "changed", "mind")
    s.sync()
    a.clock.tick(100)
    s.sync()
    assert b"changed" in reachable(a.remote)


def test_F2_sync_feeds_triage_and_followed_sessions(devices):
    a, _ = devices
    a.enable("claude_code")
    s = a.service
    store = ClaudeStore(s.config.claude_config_dir, a.cwd.parent / "app")
    sid = str(uuid4())
    store.session(sid, a.cwd, [Turn(1, "first", "reply")])
    s.sync()
    (item,) = s.triage_list().data["items"]
    assert s.approve_triage(item["conversation_id"], project_slug="bid", follow=True).status == "published"
    before = len(s.state.list_publish_queue())
    s.sync()
    assert len(s.state.list_publish_queue()) == before  # unchanged: nothing is queued again
    store.session(sid, a.cwd, [Turn(2, "FOLLOWED", "reply")], append=True)
    path = next(Path(s.config.claude_config_dir).rglob(sid + ".jsonl"))
    os.utime(path, (path.stat().st_mtime + 60,) * 2)
    s.sync()
    a.clock.tick(4 * 3600)
    s.sync()  # the file's real mtime is ahead of the test clock: that must not postpone it forever
    assert b"FOLLOWED" in reachable(a.remote)


def test_F2_unreadable_source_does_not_stop_sync(devices, monkeypatch):
    a, _ = devices
    a.conversation("t", "queued before")
    a.service.stage("t")
    a.clock.tick(120)

    def broken(self):
        raise sqlite3.OperationalError("locked")

    monkeypatch.setattr(TeamGitService, "discover_and_triage", broken)
    data = a.service.sync().data
    assert data["discover"]["error_code"] == "discover_failed"
    assert [x["status"] for x in data["due"]["processed"]] == ["published"] and data["push"]["push"]["ok"]


# ------------------------------------------------------------------------------------------------------------------ F3


def test_F3_mcp_never_touches_the_users_item(devices):
    a, _ = devices
    a.conversation("u", "text")
    user = a.service.stage("u", actor="cli", turn_range="1")
    row = a.service.state.get_publish_request(user.request_id)
    for kwargs in ({}, {"request_id": "from-model"}):
        r = a.service.stage("u", actor="mcp", turn_range=None, **kwargs)
        assert (r.status, r.error_code) == ("held", "already_queued_by_user")
        assert r.data["queued_request_id"] == user.request_id
    assert a.service.state.get_publish_request(user.request_id) == row
    assert a.service.state.get_sync_status("request_meta:" + user.request_id)["turn_range"] == [1, 1]
    # The state layer refuses on its own, too.
    cid = row["conversation_id"]
    again = a.service.state.enqueue_publish(cid, project_slug="bid", trigger="mcp", actor="mcp")
    assert again == row
    a.clock.tick(120)
    assert [x["status"] for x in a.service.process_due().data["processed"]] == ["published"]


def test_F3_mcp_request_waits_for_the_user(devices):
    a, _ = devices
    s = a.service
    a.conversation("m", "MODEL-REQUEST")
    tools = mcp_server.TeamTools(service=s)
    first = tools.team_stage("thread:m")
    assert (first["status"], first["error_code"]) == ("held", MCP_APPROVAL)
    assert tools.team_stage("thread:m")["request_id"] == first["request_id"]  # no pile-up
    for _ in range(3):
        a.clock.tick(4000)
        assert not s.process_due().data["processed"]
    assert b"MODEL-REQUEST" not in reachable(a.remote) if git(a.remote, "for-each-ref") else True
    r = stage(a, "m", actor="cli", request_id=first["request_id"])  # approving it is one explicit command
    assert r.status == "published" and r.data["pushed"]
    a.conversation("n", "other")
    waiting = tools.team_stage("thread:n", request_id="rq-n")
    publish(a, "n")  # the user simply pushed: nothing stale stays in the list
    assert s.state.get_publish_request(waiting["request_id"])["status"] == "cancelled"
    assert not s.queue_status().data["items"]


def test_F3_queued_mcp_item_of_an_older_version(devices):
    a, _ = devices
    a.conversation("m", "text")
    s = a.service
    cid = s.resolve_conversation("m")
    item = s.state.enqueue_publish(cid, project_slug="bid", trigger="mcp", actor="mcp")
    (done,) = s.process_due().data["processed"]
    assert (done["status"], done["error_code"]) == ("held", MCP_APPROVAL)
    assert s.state.get_publish_request(item["request_id"])["status"] == "held"
    assert not s.process_due().data["processed"]


def test_F3_approved_request_survives_a_failed_push(devices):
    a, _ = devices
    a.conversation("m", "text")
    r = a.service.stage("m", actor="mcp")
    with disconnected(a):
        assert stage(a, "m", request_id=r.request_id).error_code == "push_failed"
    a.clock.tick(1000)
    assert [x["status"] for x in a.service.process_due().data["processed"]] == ["published"]


# ------------------------------------------------------------------------------------------------------------------ F4


def test_F4_selected_turns_exclude_unanchored_children(devices):
    a, b = devices
    t = a.t3
    t.thread("main")
    t.qa("main", 1, "turn one", "ok")
    t.qa("main", 2, "turn two", "ok")
    t.thread("loose", title="loose", parent="main", sidechat=True)
    t.qa("loose", 1, "SIDE-OF-TURN-2", "x")
    for n in (1, 2):
        fork = {"threadId": "main", "type": "run", "runId": f"run-main-{n}"}
        t.thread(f"side{n}", title=f"side{n}", parent="main", sidechat=True, forkedFrom=fork)
        t.qa(f"side{n}", 1, f"ANCHORED-{n}", "x")
    r = publish(a, "main", turn_range="1")
    remote = reachable(a.remote)
    assert b"turn one" in remote and b"ANCHORED-1" in remote
    assert b"turn two" not in remote and b"SIDE-OF-TURN-2" not in remote and b"ANCHORED-2" not in remote
    pull(b.service)
    assert {s["kind"] for s in b.service.read(r["share_id"]).data["manifest"]["streams"]} == {"main", "sidechat"}


def test_F4_slice_rules():
    streams = [
        StreamRecord("m", "main"),
        StreamRecord("loose", "sidechat", parent_stream_id="m"),
        StreamRecord("nested", "sidechat", parent_stream_id="loose"),
        StreamRecord("tasked", "subagent", parent_stream_id="m"),
        StreamRecord("late", "subagent", parent_stream_id="m"),
    ]
    tasks = [
        TaskRecord("k1", "m", "t1", "tasked", "subagent", "completed", "one"),
        TaskRecord("k2", "m", "t2", "late", "subagent", "completed", "two"),
        TaskRecord("k3", "m", None, None, "subagent", "completed", "no turn"),
    ]
    ids = [("e1", "m", "t1"), ("e2", "m", "t2"), ("e3", "m", None), *((s, s, "x") for s in ("loose", "tasked", "late"))]
    events = [EventRecord(e, s, n, "user_message", turn) for n, (e, s, turn) in enumerate(ids)]
    raws = [RawEvent(e, s, 0, "user_message") for e, s, _ in ids]
    kept_e, _, kept_s, kept_t = TeamGitService._slice_turns(events, raws, streams, tasks, (1, 1))
    assert [e.event_id for e in kept_e] == ["e1", "tasked"]
    assert [s.stream_id for s in kept_s] == ["m", "tasked"] and [t.task_id for t in kept_t] == ["k1"]


# -------------------------------------------------------------------------------------------------------------- F5 - F7


def test_F5_undo_while_the_batch_is_running(devices, monkeypatch):
    a, _ = devices
    a.conversation("x1", "one")
    a.conversation("x2", "UNDONE-TEXT")
    first, second = a.service.stage("x1"), a.service.stage("x2")
    a.clock.tick(120)
    original = TeamGitService._publish

    def wrapped(self, cid, **kwargs):
        result = original(self, cid, **kwargs)
        if kwargs["request_id"] == first.request_id:
            with TeamGitService(self.config, clock=self.clock, env_secrets={}) as other:
                assert other.cancel_queued(second.request_id).data["cancelled"] == 1
        return result

    monkeypatch.setattr(TeamGitService, "_publish", wrapped)
    processed = a.service.process_due().data["processed"]
    assert [(x["status"], x["error_code"]) for x in processed] == [("published", None), ("held", "cancelled")]
    assert b"UNDONE-TEXT" not in reachable(a.remote)


@pytest.mark.parametrize("moment", ["waiting_for_lock", "final_scan", "committed"])
def test_F5_undo_during_the_publish_itself(devices, monkeypatch, moment):
    a, _ = devices
    a.conversation("t", "UNDONE-TEXT")
    item = a.service.stage("t")
    a.clock.tick(120)

    def undo():
        with TeamGitService(a.service.config, clock=a.clock, env_secrets={}) as other:
            assert other.cancel_queued(item.request_id).data["cancelled"] == 1

    if moment == "waiting_for_lock":
        lock = plumbing.repo_lock

        @contextmanager
        def waiting(bare, name, *args):
            if name == "publish":
                undo()
            with lock(bare, name, *args):
                yield

        monkeypatch.setattr(plumbing, "repo_lock", waiting)
    elif moment == "final_scan":
        from team_git.security import gate

        monkeypatch.setattr(gate, "run_pre_push_gitleaks", lambda *_a, **_k: (undo(), (True, []))[1])
    else:
        commit = plumbing.commit_revision_to_bare_repo
        monkeypatch.setattr(plumbing, "commit_revision_to_bare_repo", lambda *x, **k: (commit(*x, **k), undo())[0])
    (done,) = a.service.process_due().data["processed"]
    assert (done["status"], done["error_code"]) == ("held", "cancelled")
    assert a.service.state.get_publish_request(item.request_id)["status"] == "cancelled"
    assert not git(a.remote, "for-each-ref", "refs/heads/members")


def test_F6_broken_item_does_not_starve_the_queue(devices, monkeypatch):
    a, _ = devices
    a.conversation("bad", "bad")
    a.conversation("good", "good")
    bad, good = a.service.stage("bad"), a.service.stage("good")
    a.clock.tick(120)
    s = a.service
    cid = s.resolve_conversation("bad")
    collect = TeamGitService._collect
    calls = []

    def broken(self, c):
        if c != cid:
            return collect(self, c)
        calls.append(1)
        raise sqlite3.OperationalError("database is locked")

    with monkeypatch.context() as m:
        m.setattr(TeamGitService, "_collect", broken)
        results = {x["request_id"]: x for x in s.process_due().data["processed"]}
        assert results[good.request_id]["status"] == "published"
        assert results[bad.request_id]["error_code"] == "OperationalError"
        row = s.state.get_publish_request(bad.request_id)
        assert row["status"] == "queued" and not s.process_due().data["processed"]  # backing off
        for _ in range(20):
            a.clock.tick(3600)
            s.process_due()
        row = s.state.get_publish_request(bad.request_id)
        assert (row["status"], row["held_reason"], len(calls)) == ("held", "attempts_exhausted", 10)
    assert stage(a, "bad").status == "published"


@pytest.mark.parametrize("layer", ["text", "attachment"])
def test_F7_missing_scanner_is_retried_and_stays_closed(devices, layer):
    a, _ = devices
    a.t3.thread("t")
    files = [a.t3.attach("note.txt", b"plain")] if layer == "attachment" else []
    a.t3.qa("t", 1, "SCANNED-LATER", "x", attachments=files)
    s = a.service
    working, s.config.gitleaks_bin = s.config.gitleaks_bin, "gitleaks-not-on-path"
    manual = stage(a, "t")
    assert manual.status == "held" and manual.retryable
    assert manual.error_code == ("gate_held" if layer == "attachment" else "final_scan_failed")
    item = s.stage("t")
    for _ in range(15):  # longer than any retry limit for real errors
        a.clock.tick(4 * 3600)
        (done,) = s.process_due().data["processed"]
        assert done["status"] == "queued"
    assert not git(a.remote, "for-each-ref", "refs/heads/members")
    s.config.gitleaks_bin = working
    a.clock.tick(4 * 3600)
    s.sync()
    assert s.state.get_publish_request(item.request_id)["status"] == "published"
    assert b"SCANNED-LATER" in reachable(a.remote)


def test_F7_a_finding_is_never_retried(devices, gitleaks_factory):
    a, _ = devices
    a.conversation("t", "text")
    a.service.config.gitleaks_bin = str(gitleaks_factory("leak"))
    manual = stage(a, "t")
    assert (manual.error_code, manual.retryable) == ("final_scan_failed", False)
    item = a.service.stage("t")
    a.clock.tick(120)
    a.service.process_due()
    assert a.service.state.get_publish_request(item.request_id)["status"] == "held"
    a.clock.tick(9999)
    assert not a.service.process_due().data["processed"]


# -------------------------------------------------------------------------------------------------------------- F8, F9


def test_F8_members_added_offline_are_kept(devices, tmp_path):
    a, b = devices
    keys = {n: generate_ed25519_keypair(tmp_path / n, n)[1] for n in ("carol", "dave", "erin", "frank")}

    def add(device, name):
        r = device.service.add_member(name, "d", name, keys[name])
        if r.status == "error":  # offline: kept locally, reported as not delivered (never a silent ok)
            assert not r.data["push"]["ok"] and r.data["remote_confirmed"] is False, r
            return False
        assert r.status == "ok", r
        return r.data["push"]["ok"]

    with disconnected(a):
        assert not add(a, "carol")
        assert a.service.registry().find_device("carol", "d")
    assert add(a, "dave")
    # Another admin pushed while this one was offline: both changes survive.
    pull(b.service)
    with disconnected(a):
        assert not add(a, "erin")
    assert add(b, "frank")
    assert a.service.sync_push().data["push_main"]["ok"]  # a plain sync delivers it, no further change needed
    pull(b.service)
    expected = {"alice", "bob", "carol", "dave", "erin", "frank"}
    for d in devices:
        assert {m.uid for m in d.service.registry().members} == expected


def test_F8_offline_change_survives_failed_rebased_command(devices, tmp_path):
    """H-1: a failing admin command after concurrent remote push must not wipe offline local main commits."""
    a, b = devices
    keys = {n: generate_ed25519_keypair(tmp_path / n, n)[1] for n in ("carol", "erin", "frank", "grace")}
    assert a.service.add_member("carol", "d", "carol", keys["carol"]).status == "ok"
    pull(b.service)
    # Admin A revokes Carol while offline; meanwhile Admin B adds Frank online.
    with disconnected(a):
        rev = a.service.revoke_member("carol", "d")
        assert rev.status == "error" and not rev.data["push"]["ok"] and rev.data["remote_confirmed"] is False
    assert b.service.add_member("frank", "d", "frank", keys["frank"]).status == "ok"
    # Back online: Admin A runs a failing command (invalid role -> ConfigError, and duplicate key_id).
    bad_role = a.service.add_member("grace", "d", "grace", keys["grace"], role="admins")
    assert bad_role.status == "error"
    bad_dup = a.service.add_member("grace", "d", "frank", keys["grace"])
    assert bad_dup.status == "error"
    # Offline revocation of Carol is still pending on local main and delivered by plain sync_push.
    assert a.service._main_pending()
    assert a.service.sync_push().data["push_main"]["ok"]
    pull(b.service)
    for d in devices:
        reg = d.service.registry()
        assert reg.find_device("frank", "d") is not None
        carol = reg.find_device("carol", "d")
        assert carol is not None and carol.revoked is True


@pytest.mark.parametrize("scope", ["share", "revision"])
def test_F9_withdrawal_stays_on_its_own_branch(devices, monkeypatch, scope):
    a, b = devices
    a.conversation("t", "aliceword")
    mine = publish(a, "t")
    sid, rid = mine["share_id"], mine["revision_id"]
    pull(b.service)
    b.conversation("z", "bobword")
    b.service.state.set_share_id(b.service.resolve_conversation("z"), sid)
    with monkeypatch.context() as m:
        if scope == "revision":  # even the revision id is copied
            allocate = service.new_opaque_id
            m.setattr(service, "new_opaque_id", lambda p, *x: rid if p == "r" else allocate(p, *x))
        copy = publish(b, "z")
    pull(a.service)
    assert a.service.read(sid).data["branch"] == a.service.branch  # a late copy does not shadow the original
    assert a.service.search("aliceword").data["hits"] and a.service.search("bobword").data["hits"]
    r = b.service.unshare(sid, copy["revision_id"] if scope == "revision" else None)
    assert r.status == "ok" and r.data["push"]["ok"]
    pull(a.service)
    s = a.service
    assert s.read(sid, revision_id=rid).status == "ok" and s.search("aliceword").data["hits"]
    assert not s.search("bobword").data["hits"]
    assert [i["branch"] for i in s.feed().data["items"]] == [s.branch]
    a.t3.qa("t", 2, "more", "reply")
    assert publish(a, "t")["share_id"] == sid
    assert b.service.read(sid, revision_id=rid).error_code in (None, "withdrawn")


# ------------------------------------------------------------------------------------------------------------- U1 - U5


def test_U1_own_publishes_are_not_unread(devices):
    a, b = devices
    a.conversation("t", "mine")
    r = publish(a, "t")
    feed = a.service.feed(unread_only=True).data
    assert feed == {"items": [], "unread": 0} and a.service.feed().data["unread"] == 0
    assert [i["is_own"] for i in a.service.feed().data["items"]] == [True]
    assert a.service.state.get_read_baseline(a.service.branch, r["share_id"]) == r["revision_id"]
    pull(b.service)
    assert b.service.feed(unread_only=True).data["unread"] == 1
    # Many own shares do not push a teammate's news out of the page.
    b.conversation("z", "news")
    publish(b, "z")
    pull(a.service)
    a.conversation("t2", "newer")
    publish(a, "t2")
    assert a.service.feed(unread_only=True, limit=1).data["unread"] == 1


def test_U2_confirmed_binary_is_bound_to_its_bytes(devices):
    a, _ = devices
    sheet = a.cwd / "表.xlsx"
    sheet.write_bytes(b"PK\x03\x04\x00book-1")
    a.t3.thread("t")
    a.t3.qa("t", 1, "q", "a")
    a.change("t", 1, sheet)
    asked = stage(a, "t")
    assert asked.error_code == "confirm_required" and asked.data["pending_confirm_files"] == ["表.xlsx"]
    assert stage(a, "t", confirmed_binary_paths=["表.xlsx"]).status == "published"
    a.restart()
    unlock(a, "t")
    for n in (2, 3):  # same bytes: never asked again
        a.t3.qa("t", n, f"q{n}", "a")
        assert stage(a, "t", trigger="auto", actor="t3x").status == "published"
    sheet.write_bytes(b"PK\x03\x04\x00book-2")  # one byte
    again = stage(a, "t")
    assert again.error_code == "confirm_required"
    sheet.write_bytes(b"PK\x03\x04\x00book-3")  # changed again between question and answer
    assert stage(a, "t", confirmed_binary_paths=["表.xlsx"]).error_code == "confirm_required"
    assert stage(a, "t", confirmed_binary_paths=["表.xlsx"]).status == "published"
    # Another conversation has to ask for itself.
    a.t3.thread("other")
    a.t3.qa("other", 1, "q", "a")
    a.change("other", 1, sheet)
    assert stage(a, "other").error_code == "confirm_required"


def test_U3_withdrawing_one_revision_keeps_the_conversation_alive(devices):
    a, b = devices
    a.conversation("t", "first")
    r1 = publish(a, "t")
    a.t3.qa("t", 2, "second", "reply")
    r2 = publish(a, "t")
    sid = r1["share_id"]
    assert a.service.unshare(sid, r1["revision_id"]).data["push"]["ok"]
    pull(b.service)
    assert b.service.read(sid, revision_id=r1["revision_id"]).error_code == "withdrawn"
    assert b.service.read(sid, revision_id=r2["revision_id"]).status == "ok"
    a.t3.qa("t", 3, "third", "reply")
    r3 = publish(a, "t")
    pull(b.service)
    assert b.service.read(sid).data["revision_id"] == r3["revision_id"]
    # Withdrawing the newest one: automation does not bring it back, an explicit push may.
    assert a.service.unshare(sid, r3["revision_id"]).status == "ok"
    unlock(a, "t")
    assert stage(a, "t", trigger="auto").data["unchanged"]
    assert stage(a, "t", trigger="auto").error_code == "no_new_content"
    assert not publish(a, "t")["unchanged"]
    for whole in ("*", None):
        assert a.service.unshare(sid, whole).status == "ok"
        a.t3.qa("t", 4 if whole else 5, "late", "reply")
        assert stage(a, "t").error_code == "publishing_paused"


def test_U4_init_refuses_a_different_identity(team_home, invoke):
    args = ["init", "--author", "bob", "--device-id", "win-b"]
    first = invoke(*args)["data"]
    url = ["--team-repo-url", "git@github.com:o/r.git"]
    assert invoke(*args, *url)["status"] == "ok"  # adding what was missing is fine, and so is repeating it
    assert invoke("init", "--author", "bob", *url)["data"]["public_key"].split()[:2] == first["public_key"].split()[:2]
    before = (team_home / "config.toml").read_bytes()
    for extra, field in (
        (["--author", "other", "--device-id", "win-b", *url], "author"),
        (["--author", "bob", "--device-id", "win-c", *url], "device_id"),
        (["--author", "bob", "--team-repo-url", "https://github.com/o/r.git"], "team_repo_url"),
    ):
        r = invoke("init", *extra, status="error")
        assert r["error_code"] == "already_initialized" and r["data"]["conflicts"] == [field]
    assert (team_home / "config.toml").read_bytes() == before


def test_U4_unprivate_is_an_explicit_user_command(devices, invoke, monkeypatch):
    a, _ = devices
    monkeypatch.setenv("T3_DATA_DIR", str(a.t3.root))  # the CLI process reads this device's store
    a.conversation("t", "text")
    a.service.stage("t")
    a.service.mark_private("t")
    config = ["--config", a.service.data_dir / "config.toml"]
    assert invoke(*config, "unprivate", "thread:t", status="held")["error_code"] == "confirmation_required"
    assert stage(a, "t").error_code == "private"
    done = invoke(*config, "unprivate", "--thread", "t", "--confirm")["data"]
    assert done["changed"] and done["publish_mode"] == "manual"
    a.service.sync()
    a.clock.tick(4 * 3600)
    a.service.sync()
    assert not git(a.remote, "for-each-ref", "refs/heads/members")  # lifting the mark publishes nothing
    publish(a, "t")
    assert not any("private" in name for name in mcp_server.TOOL_NAMES) and len(mcp_server.TOOL_NAMES) == 6
    # A conversation derived from a private one stays private until its parent is released.
    state = a.service.state
    parent, child = state.create_conversation(), a.service.resolve_conversation("t")
    state.link_derived_conversation(child, parent)
    state.mark_private(parent)
    assert a.service.unprivate(child, confirm=True).error_code == "inherited_private"


def test_U4_revoke_member(devices, invoke):
    a, b = devices
    make_admin(a)
    b.conversation("z", "bob")
    publish(b, "z")
    pull(a.service)
    config = ["--config", a.service.data_dir / "config.toml"]
    assert invoke(*config, "revoke-member", "nobody", "x", status="error")["error_code"] == "device_not_found"
    assert invoke(*config, "revoke-member", "alice", "mac", status="error")["error_code"] == "last_admin"
    key = a.service.registry().find_device("alice", "mac")  # re-adding the admin as a member is the same mistake
    assert a.service.add_member("alice", "mac", key.key_id, key.public_key).error_code == "last_admin"
    r = invoke(*config, "revoke-member", "bob", "win")["data"]
    assert r["revoked"] == "bob/win" and r["push"]["ok"] and r["commit"] == git(a.remote, "rev-parse", "main")
    assert a.service.registry().find_device("bob", "win").revoked
    b.service.sync_pull()
    b.t3.qa("z", 2, "after", "revocation")
    r = stage(b, "z")
    assert (r.status, r.error_code) == ("held", "device_revoked")


def test_U5_windows_task_needs_no_administrator(monkeypatch):
    monkeypatch.setenv("USERDOMAIN", "OFFICE")
    monkeypatch.setenv("USERNAME", "alice")
    plan = scheduler.plan(platform="windows", team_git_bin="C:/team-git.exe")
    root = ET.fromstring(plan.content.encode("utf-16"))
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert root.find(".//t:BootTrigger", ns) is None
    # A logon trigger without a user means "any user", which again needs an administrator.
    assert root.findtext(".//t:LogonTrigger/t:UserId", namespaces=ns) == "OFFICE\\alice"
    assert root.findtext(".//t:LogonTrigger/t:Enabled", namespaces=ns) == "true"
    assert root.findtext(".//t:StartWhenAvailable", namespaces=ns) == "true"
    assert root.findtext(".//t:RunLevel", namespaces=ns) == "LeastPrivilege"


def test_U5_license_matches_the_declaration():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf8")
    assert 'license = "Apache-2.0"' in pyproject and 'license-files = ["LICENSE", "NOTICE"]' in pyproject
    text = (ROOT / "LICENSE").read_text(encoding="utf8")
    assert text.lstrip().startswith("Apache License") and "Version 2.0, January 2004" in text
    assert "WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND" in text
    assert (ROOT / "NOTICE").is_file()


def test_state_upgrade_keeps_old_rows(tmp_path):
    """Markers written before branches were tracked (``branch=''``) keep hiding what they hid."""
    with StateDB(tmp_path / "state.sqlite") as db:
        db.record_withdrawal("old")
        db.record_withdrawal("new", branch="members/bob/d1")
        assert db.is_withdrawn("old", branch="members/alice/d1")
        assert db.is_withdrawn("new", branch="members/bob/d1") and db.is_withdrawn("new")
        assert not db.is_withdrawn("new", branch="members/alice/d1")
