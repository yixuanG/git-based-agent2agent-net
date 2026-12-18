"""Publication contracts over synthetic client stores and a local, signed Git team."""

import io
import json
import os
import subprocess
from contextlib import redirect_stdout
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import Turn, git, write_jsonl
from fixtures_antigravity import THINKING_CANARY, AntigravityStore, leaked, planner, uris, user

from team_git import cli
from team_git.config import ConfigError, upsert_member_device
from team_git.mcp_server import TeamTools
from team_git.models import TeamMemberDevice, TeamRegistry
from team_git.security.signing import generate_ed25519_keypair
from team_git.service import TeamGitService, initialize, join

PROJECT = "bid"
VISIBLE = "orchid handoff ready"
PHONE = "13800138000"
FIRST = Turn(1, f"contact number {PHONE}", VISIBLE)
LATER = Turn(2, "next milestone", "violet revision")


@pytest.fixture
def remote(tmp_path):
    repo = tmp_path / "team.git"
    repo.mkdir()
    git(repo, "init", "--bare", "--initial-branch=main")
    return repo


@pytest.fixture
def ag(sandbox, monkeypatch):
    monkeypatch.delenv("ANTIGRAVITY_ROOTS", raising=False)
    return AntigravityStore(sandbox / "ag-store")


@pytest.fixture
def alice(team_home, workspace, remote, fake_gitleaks, ag):
    config = team_home / "config.toml"
    result = initialize(
        "alice",
        device_id="laptop",
        team_repo_url=str(remote),
        bootstrap_team=True,
        data_dir=team_home,
        config_path=config,
    )
    assert result.status == "ok", result
    with TeamGitService(config_path=config, env_secrets={}) as svc:
        svc.config.antigravity_roots = [str(ag.root)]
        svc.config.gitleaks_bin = str(fake_gitleaks)
        svc.save()
        registered = svc.register(
            PROJECT,
            allowed_roots=[str(workspace)],
            enabled_sources=["claude_code", "codex", "antigravity"],
            enabled_at="2020-01-01T00:00:00Z",
            cooldown_seconds=0,
        )
        assert registered.status == "ok", registered
        yield svc


def reachable(repo):
    """Inspect all reachable revisions, including files no longer present at the tip."""
    objects = git(repo, "rev-list", "--objects", "--all", "--no-object-names")
    return subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        input=(objects + "\n").encode(),
        capture_output=True,
        check=True,
    ).stdout


def pending(svc, source="claude_code", *, history=False):
    result = svc.discover_and_triage(source=source, include_history=history)
    assert result.status == "ok", result
    (item,) = svc.triage_list().data["items"]
    assert item["origin"] == ("history" if history else "live")
    return item["conversation_id"]


def publish(svc, cid, **options):
    result = svc.approve_triage(cid, project_slug=PROJECT, **options)
    assert result.status == "published" and result.data["pushed"], result
    return result.data


def run_cli(svc, *args):
    with redirect_stdout(io.StringIO()) as output:
        code = cli.main(["--config", str(svc.config_path), "--json", *args])
    return code, json.loads(output.getvalue())


@pytest.mark.parametrize("source", ["claude_code", "codex", "antigravity"])
def test_only_visible_redacted_content_reaches_git(
    alice, workspace, remote, claude_store, codex_store, ag, source, fake_gitleaks
):
    sid = str(uuid4())
    if source == "antigravity":
        ag.conversation(sid, uris(workspace))
        parts = [
            {"thought": True, "text": THINKING_CANARY},
            {"type": "thinking", "text": THINKING_CANARY},
            {"type": "text", "isThinking": True, "text": THINKING_CANARY},
            {"channel": "analysis", "text": THINKING_CANARY},
            {"type": "text", "text": VISIBLE},
        ]
        ag.transcript(
            sid, [user(0, FIRST.question), planner(1, content=parts, metadata={"reasoning": THINKING_CANARY})]
        )
        ag.artifact(sid, "plan.md", b"# orchid deliverable\n")
    else:
        store = claude_store if source == "claude_code" else codex_store
        path = store.session(sid, workspace, [FIRST])
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        if source == "claude_code":
            rows[-1]["message"]["content"].insert(0, {"type": "thinking", "thinking": THINKING_CANARY})
        else:
            answer = next(i for i, row in enumerate(rows) if row["payload"].get("phase") == "final_answer")
            payload = {"type": "reasoning", "summary": [{"type": "summary_text", "text": THINKING_CANARY}]}
            rows.insert(answer, {"type": "response_item", "timestamp": rows[answer]["timestamp"], "payload": payload})
        write_jsonl(path, rows)

    cid = pending(alice, source)
    calls = fake_gitleaks.with_name("calls")
    before = calls.stat().st_size if calls.exists() else 0
    share = publish(alice, cid)
    assert calls.stat().st_size > before
    objects = reachable(remote)
    view = alice.read(share["share_id"])
    assert view.status == "ok" and view.data["verification"]["signed"]
    for content in (objects, json.dumps(view.data).encode()):
        assert VISIBLE.encode() in content and b"contact number" in content
        assert PHONE.encode() not in content and not leaked(content)
    if source == "antigravity":
        assert b"orchid deliverable" in objects
        assert any(f["logical_path"].endswith("plan.md") for f in view.data["files"])


@pytest.mark.parametrize("mode", ["leak", "crash"])
def test_failed_scan_cannot_enable_follow(alice, workspace, claude_store, remote, gitleaks_factory, mode):
    claude_store.session(str(uuid4()), workspace, [FIRST])
    cid = pending(alice)
    before = git(remote, "show-ref")
    scanner = gitleaks_factory(mode)
    alice.config.gitleaks_bin = str(scanner)
    denied = alice.approve_triage(cid, project_slug=PROJECT, follow=True)
    assert denied.status == "held" and scanner.with_name("calls").is_file(), denied
    assert alice.state.get_conversation(cid)["publish_mode"] != "follow"
    assert git(remote, "show-ref") == before
    assert VISIBLE.encode() not in reachable(remote)


@pytest.mark.parametrize(
    ("uid", "did"),
    [("ÉVA", "café"), ("e\u0301va", "café"), ("éva", "CAFÉ"), ("éva", "cafe\u0301")],
    ids=["uid-case", "uid-nfd", "did-case", "did-nfd"],
)
def test_registry_has_one_spelling_per_device(tmp_path, uid, did):
    original = TeamMemberDevice("éva", "café", "first", generate_ed25519_keypair(tmp_path / "first", "first")[1])
    registry = TeamRegistry(members=[original])
    other = generate_ed25519_keypair(tmp_path / "second", "second")[1]
    with pytest.raises(ConfigError, match="device_case_collision"):
        upsert_member_device(registry, TeamMemberDevice(uid, did, "second", other))
    with pytest.raises(ConfigError, match="device_key_conflict"):
        upsert_member_device(registry, TeamMemberDevice(original.uid, original.did, "second", other))
    assert registry.members == [original]


@pytest.fixture
def bob(alice, sandbox, remote):
    config = sandbox / "bob" / ".team-git" / "config.toml"
    fp = alice.invite_member().data["fingerprint_short"]
    request = join(str(remote), config_path=config, author="bob", device_id="desktop", trust_admin=fp)
    assert request.status == "ok" and request.data["state"] == "pending", request
    assert alice.registry().find_device("bob", "desktop") is None
    (item,) = alice.pending_members().data["requests"]
    assert item["valid"] and item["fingerprint_short"] == request.data["fingerprint_short"]
    result = alice.approve_member(
        "bob", "desktop", fingerprint=request.data["fingerprint_short"], expected_oid=item["oid"]
    )
    assert result.status == "ok" and result.data["remote_confirmed"], result
    with TeamGitService(config_path=config, env_secrets={}) as svc:
        assert svc.sync_pull().status == "ok"
        assert svc.state.get_trusted_tip("main") == git(remote, "rev-parse", "main")
        yield svc


def test_signed_read_and_local_relay(alice, bob, workspace, claude_store, remote, sandbox):
    claude_store.session(str(uuid4()), workspace, [FIRST])
    share = publish(alice, pending(alice))["share_id"]
    before = git(remote, "show-ref")
    tools = TeamTools(service=bob)
    assert tools.team_sync()["status"] == "ok"
    (item,) = tools.team_feed(author="alice")["data"]["items"]
    assert item["share_id"] == share
    assert tools.team_search("orchid")["data"]["hits"][0]["share_id"] == share
    view = tools.team_read(share)
    assert view["status"] == "ok" and view["data"]["verification"]["signed"]
    assert VISIBLE in str(view) and PHONE not in str(view)
    fork = tools.team_fork(share, mode="relay")
    assert fork["status"] == "prepared" and not fork["data"].get("t3_thread_id"), fork
    source = Path(fork["data"]["source_dir"]).resolve(strict=True)
    assert source.is_relative_to(Path(bob.config.forks_root).resolve())
    code, result = run_cli(bob, "feed", "--html")
    assert code == 0 and result["data"]["items"] == 1, result
    index = Path(result["data"]["index_path"]).resolve(strict=True)
    assert index == (sandbox / "TeamShare/exports/inbox/index.html").resolve()
    pages = list(index.parent.rglob("*.html"))
    assert len(pages) == 2
    for page in pages:
        assert page.resolve().is_relative_to(index.parent)
        html = page.read_text(encoding="utf-8").lower()
        assert "content-security-policy" in html and "<script" not in html and PHONE not in html
    assert git(remote, "show-ref") == before


def test_join_then_revoke_updates_signed_registry(alice, bob, remote):
    assert not bob.registry().find_device("bob", "desktop").revoked
    previous = bob.state.get_trusted_tip("main")
    result = alice.revoke_member("bob", "desktop")
    assert result.status == "ok" and result.data["push"]["ok"], result
    bob.sync_pull()
    assert previous != bob.state.get_trusted_tip("main") == git(remote, "rev-parse", "main")
    assert bob.registry().find_device("bob", "desktop").revoked


@pytest.mark.parametrize("command", ["push", "stage"])
def test_cli_and_mcp_wait_for_triage(alice, workspace, claude_store, remote, command):
    claude_store.session(str(uuid4()), workspace, [FIRST])
    cid = pending(alice)
    alice.state.set_binding(cid, PROJECT)
    before = git(remote, "show-ref")
    tools = TeamTools(service=alice)
    model = tools.team_stage(cid, trigger="manual")
    assert model["status"] == "held" and model["error_code"] in {
        "pending_triage_approval",
        "mcp_requires_user_approval",
    }
    args = ["--now"] if command == "stage" else []
    code, result = run_cli(alice, command, cid, *args)
    assert (code, result["error_code"]) == (2, "pending_triage_approval"), result
    assert tools.team_sync()["status"] == "ok"
    assert alice.process_due().status == "ok"
    assert git(remote, "show-ref") == before
    assert VISIBLE.encode() not in reachable(remote)


@pytest.mark.parametrize("follow", [False, True], ids=["one-shot", "follow"])
def test_consent_after_restart(alice, workspace, remote, claude_store, follow):
    sid = str(uuid4())
    claude_store.session(sid, workspace, [FIRST])
    share = publish(alice, pending(alice), follow=follow)
    assert share["follow_effective"] is follow
    before = git(remote, "show-ref")
    claude_store.session(sid, workspace, [LATER], append=True)
    with TeamGitService(config_path=alice.config_path, env_secrets={}) as resumed:
        assert resumed.sync().status == "ok"
        assert resumed.process_due().status == "ok"
    assert (git(remote, "show-ref") != before) is follow
    assert (LATER.answer.encode() in reachable(remote)) is follow


def test_history_requires_explicit_scope(alice, workspace, remote, claude_store):
    path = claude_store.session(str(uuid4()), workspace, [FIRST, LATER])
    os.utime(path, (1546300800, 1546300800))  # 2019, before registration
    before = git(remote, "show-ref")
    cid = pending(alice, history=True)
    assert not alice.state.list_publish_queue()
    assert alice.approve_triage(cid, project_slug=PROJECT, follow=True).error_code == "history_follow_refused"
    assert alice.approve_triage(cid, project_slug=PROJECT).error_code == "history_scope_required"
    assert git(remote, "show-ref") == before
    publish(alice, cid, turn_range="1")
    data = reachable(remote)
    assert VISIBLE.encode() in data and LATER.answer.encode() not in data


def test_private_parent_and_fork_stay_local(alice, workspace, remote, claude_store):
    parent, child = str(uuid4()), str(uuid4())
    claude_store.session(parent, workspace, [FIRST])
    cid = pending(alice)
    assert alice.mark_private(cid).status == "ok"
    claude_store.session(child, workspace, [LATER], forked_from={"sessionId": parent})
    assert alice.discover_and_triage(source="claude_code").status == "ok"
    (fork,) = alice.state.conversations_for_native_id(child)
    assert cid != fork
    for ref in (cid, fork):
        assert alice.state.is_private(ref)
        assert alice.stage(ref, now=True).error_code == "private"
    # Publish a control conversation through the same branch.
    claude_store.session(str(uuid4()), workspace, [Turn(1, "public question", "public answer")])
    publish(alice, pending(alice))
    objects = reachable(remote)
    assert b"public answer" in objects and VISIBLE.encode() not in objects and LATER.answer.encode() not in objects


def test_binary_retry_needs_same_snapshot(alice, workspace, remote, ag):
    sid = ag.conversation(str(uuid4()), uris(workspace))
    ag.transcript(sid, [user(0, FIRST.question), planner(1, VISIBLE)])
    ag.artifact(sid, "diagram.png", b"\x89PNG\r\n\x1a\n" + bytes(64))
    cid = pending(alice, "antigravity")
    before = git(remote, "show-ref")
    request = alice.approve_triage(cid, project_slug=PROJECT)
    assert (request.status, request.error_code) == ("held", "confirm_required")
    assert request.data["pending_confirm_files"] and request.request_id
    ag.transcript(sid, [user(2, LATER.question), planner(3, LATER.answer)], append=True)
    result = alice.stage(
        cid, now=True, request_id=request.request_id, confirmed_binary_paths=request.data["pending_confirm_files"]
    )
    assert (result.status, result.error_code) == ("held", "content_changed_since_request")
    assert git(remote, "show-ref") == before


def test_interrupted_publish_can_be_cancelled(alice, workspace, remote, claude_store, monkeypatch):
    claude_store.session(str(uuid4()), workspace, [FIRST])
    cid = pending(alice)
    before = git(remote, "show-ref")

    def interrupt(*args, **kwargs):
        raise SystemExit("interrupted before push")

    with monkeypatch.context() as patch:
        patch.setattr(TeamGitService, "_push_or_rollback", interrupt)
        with pytest.raises(SystemExit, match="interrupted before push"):
            alice.approve_triage(cid, project_slug=PROJECT)
    assert git(remote, "show-ref") == before
    with TeamGitService(config_path=alice.config_path, env_secrets={}) as resumed:
        assert resumed.mark_private(cid).status == "ok"
        assert resumed.sync().status == "ok"
        assert resumed.process_due().status == "ok"
    assert git(remote, "show-ref") == before
    assert VISIBLE.encode() not in reachable(remote)
