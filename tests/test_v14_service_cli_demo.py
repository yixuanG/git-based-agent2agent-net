"""v1.4 Wave 2 integration: service + CLI + demo contracts (zero-T3, register, discover/history, one-shot triage,
Antigravity chain, join/members, feed --html, doctor, --debug, human output, schedule, MCP and the live demo)."""

from __future__ import annotations

import io
import json
import os
import shutil
import stat
import subprocess
import sys
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import ClaudeStore, Turn, git, make_gitleaks
from fixtures_antigravity import AntigravityStore, planner, uris, user
from fixtures_antigravity import cid as ag_cid

from team_git import cli, demo, mcp_server
from team_git.git_sync import join as join_mod
from team_git.git_sync import plumbing
from team_git.models import ResponseEnvelope
from team_git.service import MCP_APPROVAL, TeamGitService, initialize, join, probe_gitleaks

ROOT = Path(__file__).resolve().parents[1]


# ----------------------------------------------------------------------------------------------------------- helpers


def iso(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def now() -> datetime:
    return datetime.now(UTC)


@pytest.fixture
def remote(tmp_path: Path) -> Path:
    r = tmp_path / "origin.git"
    r.mkdir()
    git(r, "init", "--bare", "--initial-branch=main")
    return r


def home_of(sandbox: Path, name: str) -> Path:
    return sandbox / "devices" / name / ".team-git"


def device(sandbox: Path, name: str, did: str, remote: Path | None = None, *, bootstrap: bool = False):
    home = home_of(sandbox, name)
    r = initialize(
        name,
        device_id=did,
        team_repo_url=str(remote) if remote else "",
        data_dir=home,
        config_path=home / "config.toml",
        bootstrap_team=bootstrap,
    )
    assert r.status == "ok", r
    return TeamGitService(config_path=home / "config.toml", env_secrets={}), r


def project(sandbox: Path, name: str) -> Path:
    root = sandbox / "projects" / name
    root.mkdir(parents=True, exist_ok=True)
    return root


def session(store: ClaudeStore, cwd: Path, sid: str, when: datetime, *, turn: int = 1, word: str = "draft") -> Path:
    path = store.session(sid, cwd, [Turn(turn, f"{word} question {turn}", f"{word} answer {turn}")], append=turn > 1)
    os.utime(path, (when.timestamp(), when.timestamp()))
    return path


def run_cli(*argv: str) -> tuple[int, dict]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(["--json", *argv])
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 1, lines
    env = json.loads(lines[0])
    assert set(env) == {"status", "data", "error_code", "retryable", "request_id"}
    return code, env


def remote_blob_text(remote: Path) -> bytes:
    listing = git(remote, "rev-list", "--objects", "--all")
    ids = [line.split(" ", 1)[0] for line in listing.splitlines()]
    if not ids:
        return b""
    return subprocess.run(
        ["git", "-C", str(remote), "cat-file", "--batch"],
        input=("\n".join(ids) + "\n").encode(),
        capture_output=True,
        check=True,
    ).stdout


@pytest.fixture
def solo(sandbox, remote, fake_gitleaks, claude_store):
    """Alice alone with a remote, a claude_code project ``alpha`` enabled ten days ago."""
    svc, _ = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    root = project(sandbox, "alpha")
    r = svc.register(
        "alpha", allowed_roots=[str(root)], enabled_sources=["claude_code"], enabled_at=iso(now() - timedelta(days=10))
    )
    assert r.status == "ok", r
    yield svc, root, claude_store
    svc.close()


def triaged(svc: TeamGitService) -> dict[str, dict]:
    return {i["conversation_id"]: i for i in svc.state.list_triage_items(status=None)}


# ------------------------------------------------------------------------------------------------- 1. zero T3 access

ZERO_T3_PROBE = r"""
import io, json, os, sys
from contextlib import redirect_stdout
hits = []
def is_t3(v):
    if isinstance(v, (str, bytes, os.PathLike)):
        try:
            s = os.fsdecode(v)
        except Exception:
            return False
        return ".t3" in [p.lower() for p in s.replace("\\", "/").split("/")]
    return False
def audit(event, args):
    if event in {"open", "os.scandir", "os.listdir", "os.mkdir", "glob.glob", "sqlite3.connect"}:
        for a in args[:2]:
            if is_t3(a):
                hits.append((event, os.fsdecode(a)))
for name in ("stat", "lstat", "scandir", "listdir", "access"):
    orig = getattr(os, name)
    def wrap(path=".", *a, _n=name, _o=orig, **k):
        if is_t3(path):
            hits.append((_n, os.fsdecode(path)))
        return _o(path, *a, **k)
    setattr(os, name, wrap)
sys.addaudithook(audit)
from team_git import cli
def run(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(["--json", *argv])
    return rc, json.loads(buf.getvalue().strip().splitlines()[-1])
root = sys.argv[1]
assert run("init", "--author", "alice", "--device-id", "a1")[1]["status"] == "ok"
assert run("register", "app", "--root", root, "--source", "claude_code")[1]["status"] == "ok"
for cmd in (["projects"], ["doctor"], ["discover"], ["triage", "list"], ["feed"], ["doctor", "--dump-schema"]):
    rc, env = run(*cmd)
    assert env["status"] == "ok", (cmd, env)
assert not hits, hits[:5]
print("ZERO_T3_OK")
"""


def test_zero_t3_filesystem_access_when_t3_is_not_enabled(sandbox, fake_gitleaks):
    (sandbox / ".t3" / "userdata" / "sentinel.txt").write_text("do not touch", encoding="utf-8")
    root = project(sandbox, "app")
    env = {**os.environ, "HOME": str(sandbox), "USERPROFILE": str(sandbox)}
    proc = subprocess.run(
        [sys.executable, "-c", ZERO_T3_PROBE, str(root)], env=env, cwd=sandbox, capture_output=True, text=True
    )
    assert proc.returncode == 0 and "ZERO_T3_OK" in proc.stdout, proc.stdout + proc.stderr


def test_enabled_sources_and_adapter_errors_follow_the_registry(solo):
    svc, *_ = solo
    assert svc.enabled_sources() == {"claude_code"}
    with pytest.raises(Exception) as exc:
        svc.adapter("codex")
    assert getattr(exc.value, "code", "") == "source_not_enabled"
    with pytest.raises(Exception) as exc:
        svc.adapter("nonsense")
    assert getattr(exc.value, "code", "") == "unknown_source"
    listed = svc.list_projects()
    assert listed.status == "ok" and [i["slug"] for i in listed.data["items"]] == ["alpha"]


# ---------------------------------------------------------------------------------------------------- 2. register


def test_register_requires_explicit_sources_unless_replacing(sandbox, fake_gitleaks):
    root = project(sandbox, "web")
    assert run_cli("init", "--author", "alice", "--device-id", "a1")[1]["status"] == "ok"
    code, env = run_cli("register", "web", "--root", str(root))
    assert code == 1 and env["error_code"] == "source_required"
    detected = env["data"]["detected"]
    assert set(detected) == {"claude_code", "codex", "antigravity", "t3"}
    assert detected["t3"] == {"installed": None, "checked": False, "roots": []}
    code, env = run_cli("register", "web", "--root", str(root), "--source", "codex", "--source", "antigravity")
    assert code == 0 and env["data"]["project"]["enabled_sources"] == ["codex", "antigravity"]
    code, env = run_cli("register", "web", "--replace", "--cooldown", "30")
    assert code == 0 and env["data"]["project"]["enabled_sources"] == ["codex", "antigravity"]
    assert env["data"]["project"]["cooldown_seconds"] == 30


# --------------------------------------------------------------------------- 5. discover: own enabled_at + history


def test_discover_judges_each_session_by_its_own_projects_enabled_at(solo, sandbox):
    svc, alpha, store = solo
    beta = project(sandbox, "beta")
    reg = svc.register(
        "beta", allowed_roots=[str(beta)], enabled_sources=["claude_code"], enabled_at=iso(now() - timedelta(hours=1))
    )
    assert reg.status == "ok", reg
    session(store, beta, str(uuid4()), now() - timedelta(days=2), word="beta-old")  # after alpha's, before beta's
    session(store, alpha, str(uuid4()), now() - timedelta(days=5), word="alpha-live")
    r = svc.discover_and_triage()
    assert r.status == "ok" and r.data["triage_items"] == 1, r
    (item,) = triaged(svc).values()
    assert Path(item["cwd"]).resolve().is_relative_to(alpha.resolve()) and item["origin"] == "live"
    again = svc.discover_and_triage()
    assert again.data["triage_items"] == 0 and again.data["queued"] == 0
    assert again.data["history_available"] == {"claude_code": 1} and again.data["history_available_total"] == 1


def test_include_history_is_metadata_only_and_never_moves_boundaries(solo, sandbox):
    svc, alpha, store = solo
    boundary = svc.config.get_project("alpha").enabled_at
    old = session(store, alpha, str(uuid4()), now() - timedelta(days=30), word="history")
    outside = project(sandbox, "unregistered")
    session(store, outside, str(uuid4()), now() - timedelta(days=30), word="stray")
    assert svc.discover_and_triage().data["triage_items"] == 0
    queue_before = len(svc.state.list_publish_queue())
    r = svc.discover_and_triage(include_history=True, source="claude_code", limit=20)
    assert r.status == "ok" and r.data["history_items"] == 1, r
    assert svc.config.get_project("alpha").enabled_at == boundary  # boundary untouched
    assert len(svc.state.list_publish_queue()) == queue_before  # nothing staged
    items = svc.triage_list(origin="history").data["items"]
    assert len(items) == 1 and items[0]["origin"] == "history"
    assert svc.triage_list(origin="live").data["items"] == []
    cid = items[0]["conversation_id"]
    refused = svc.approve_triage(cid, project_slug="alpha", follow=True)
    assert (refused.status, refused.error_code) == ("error", "history_follow_refused")
    scope = svc.approve_triage(cid, project_slug="alpha")
    assert (scope.status, scope.error_code) == ("held", "history_scope_required")
    assert scope.data["turn_count"] == 1 and scope.data["first_at"] and scope.data["last_at"]
    assert b"history question" not in remote_blob_text(Path(svc.config.team_repo_url))
    # A live sighting later never downgrades; a history import never downgrades a live item either.
    assert svc.dismiss_history_triage().data["dismissed"] == 1
    assert svc.triage_list().data["items"] == []
    assert old.exists()


def test_history_import_respects_private_and_since(solo):
    svc, alpha, store = solo
    sid = str(uuid4())
    session(store, alpha, sid, now() - timedelta(days=40), word="secret")
    svc.discover_and_triage(include_history=True)
    (cid,) = triaged(svc)
    assert svc.mark_private(cid).status == "ok"
    svc.state.set_triage_status(cid, "dismissed")
    svc.discover_and_triage(include_history=True)
    assert svc.state.is_private(cid)  # never cleared
    assert svc.triage_list().data["items"] == []
    session(store, alpha, str(uuid4()), now() - timedelta(days=60), word="ancient")
    r = svc.discover_and_triage(include_history=True, since=iso(now() - timedelta(days=50)))
    assert r.data["history_items"] == 0  # older than --since


# ------------------------------------------------------------------------------- 6. triage approve: one-shot


def test_triage_approve_defaults_to_one_shot(solo):
    svc, alpha, store = solo
    sid = str(uuid4())
    session(store, alpha, sid, now() - timedelta(minutes=5), word="first")
    svc.discover_and_triage()
    (cid,) = triaged(svc)
    r = svc.approve_triage(cid, project_slug="alpha")
    assert r.status == "published" and r.data["pushed"], r
    assert r.data["follow_effective"] is False and r.data["publish_mode"] == "manual"
    conv = svc.state.get_conversation(cid)
    assert conv["publish_mode"] == "manual" and not conv["metadata"].get("native_approved")
    remote = Path(svc.config.team_repo_url)
    assert b"first answer 1" in remote_blob_text(remote)
    session(store, alpha, sid, now(), turn=2, word="later")
    for _ in range(2):
        svc.sync()
        svc.process_due()
    assert b"later answer 2" not in remote_blob_text(remote)  # never auto-published after a one-shot approval
    # The user may explicitly push a conversation that was already shared.
    again = svc.stage(cid, now=True)
    assert again.status == "published" and b"later answer 2" in remote_blob_text(remote), again


def test_triage_follow_is_explicit_and_cannot_be_combined_with_turns(solo):
    svc, alpha, store = solo
    sid = str(uuid4())
    session(store, alpha, sid, now() - timedelta(minutes=5), word="followed")
    svc.discover_and_triage()
    (cid,) = triaged(svc)
    bad = svc.approve_triage(cid, project_slug="alpha", follow=True, turn_range="1")
    assert (bad.status, bad.error_code) == ("error", "invalid_argument")
    code, env = run_cli(
        "--config", str(svc.config_path), "triage", "approve", cid, "--project", "alpha", "--follow", "--turns", "1"
    )
    assert code == 1 and env["error_code"] == "invalid_argument"
    r = svc.approve_triage(cid, project_slug="alpha", follow=True)
    assert r.status == "published" and r.data["follow_effective"] is True
    assert svc.state.get_conversation(cid)["publish_mode"] == "follow"


def test_unapproved_conversations_stay_pending_even_when_staged_by_hand(solo):
    svc, alpha, store = solo
    a, b = str(uuid4()), str(uuid4())
    session(store, alpha, a, now() - timedelta(minutes=5), word="approved")
    session(store, alpha, b, now() - timedelta(minutes=5), word="untouched")
    svc.discover_and_triage()
    by_word = {
        svc.state.get_conversation(c)["metadata"]["source_refs"].popitem()[1]["native_id"]: c for c in triaged(svc)
    }
    ca, cb = by_word[a], by_word[b]
    assert svc.approve_triage(ca, project_slug="alpha").status == "published"
    manual = svc.stage(cb, now=True, project_slug="alpha")
    assert (manual.status, manual.error_code) == ("held", "pending_triage_approval")
    # A one-shot authorization is bound to its conversation: copied into another request it is worthless.
    meta = {**svc._request_meta(manual.request_id), "one_shot_approved": True, "one_shot_conversation_id": ca}
    svc._save_request_meta(manual.request_id, meta)
    forged = svc._publish(
        cb,
        request_id=manual.request_id,
        trigger="manual",
        actor="user",
        project_slug="alpha",
        turn_range=None,
        confirmed_binary_paths=set(),
        auto=False,
    )
    assert (forged.status, forged.error_code) == ("held", "pending_triage_approval")
    assert b"untouched answer" not in remote_blob_text(Path(svc.config.team_repo_url))


# --------------------------------------------------------------------------------------------- 2. Antigravity chain


@pytest.fixture
def ag(sandbox, remote, fake_gitleaks, monkeypatch):
    monkeypatch.delenv("ANTIGRAVITY_ROOTS", raising=False)
    svc, _ = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    root = project(sandbox, "agproj")
    store = AntigravityStore(sandbox / "ag-root")
    svc.config.antigravity_roots = [str(store.root)]
    svc.save()
    svc.register(
        "agproj", allowed_roots=[str(root)], enabled_sources=["antigravity"], enabled_at="2026-12-01T00:00:00Z"
    )
    yield svc, root, store
    svc.close()


def ag_conversation(store, n, root, *, transcript=True, compact=False, text="ag answer"):
    c = store.conversation(ag_cid(n), uris(root), title=f"conversation {n}")
    if transcript:
        store.transcript(
            c, [user(0, f"ag question {n}"), planner(1, f"{text} {n}")], variant="compact" if compact else "full"
        )
    return c


def ag_triage(svc):
    r = svc.discover_and_triage(source="antigravity")
    assert r.status == "ok", r
    return {i["conversation_id"]: i for i in svc.state.list_triage_items(status="pending")}


def test_antigravity_discover_approve_publish_with_artifact(ag):
    svc, root, store = ag
    c = ag_conversation(store, 1, root)
    store.artifact(c, "plan.md", b"# Plan\nship it\n")
    items = ag_triage(svc)
    (cid,) = items
    ref = next(iter(svc.state.get_conversation(cid)["metadata"]["source_refs"].values()))
    assert ref["metadata"]["attributed"] is True and ref["metadata"]["workspace_paths"]  # metadata round trip
    r = svc.approve_triage(cid, project_slug="agproj")
    assert r.status == "published", r
    read = svc.read(r.data["share_id"]).data
    assert any(f["logical_path"].endswith("plan.md") for f in read["files"])
    blob = remote_blob_text(Path(svc.config.team_repo_url))
    assert b"ag answer 1" in blob and b"CANARY-reasoning" not in blob


def test_antigravity_unverified_lineage_and_bad_workspaces_never_auto_attribute(ag):
    svc, root, store = ag
    ag_conversation(store, 2, root)
    child = store.conversation(ag_cid(3), uris(root), parent=ag_cid(99))  # parent unknown in this store
    store.transcript(child, [user(0, "child"), planner(1, "child answer")])
    mixed = store.conversation(ag_cid(4), json.dumps([root.as_uri(), "file://host/%ZZ"]), title="mixed")
    store.transcript(mixed, [user(0, "mixed"), planner(1, "mixed answer")])
    r = svc.discover_and_triage(source="antigravity")
    assert r.status == "ok"
    items = {i["conversation_id"]: i for i in svc.state.list_triage_items(status="pending")}
    natives = {
        svc.state.get_conversation(c)["metadata"]["source_refs"].popitem()[1]["native_id"]: i for c, i in items.items()
    }
    assert ag_cid(3) not in natives  # unverified origin is refused before triage
    if ag_cid(4) in natives:
        assert natives[ag_cid(4)]["suggested_project"] is None
        assert natives[ag_cid(4)]["reason"] in ("workspace_unverified", "unattributed")


def test_antigravity_source_gap_and_corrupt_transcripts_are_held(ag):
    svc, root, store = ag
    gap = ag_conversation(store, 5, root, transcript=False)
    corrupt = ag_conversation(store, 6, root, transcript=False)
    (store.logs(corrupt) / "transcript_full.jsonl").write_text("not json at all\n{broken\n", encoding="utf-8")
    items = ag_triage(svc)
    natives = {svc.state.get_conversation(c)["metadata"]["source_refs"].popitem()[1]["native_id"]: c for c in items}
    held_gap = svc.approve_triage(natives[gap], project_slug="agproj")
    assert (held_gap.status, held_gap.error_code) == ("held", "source_gap"), held_gap
    held_bad = svc.approve_triage(natives[corrupt], project_slug="agproj")
    assert held_bad.status == "held" and held_bad.error_code == "transcript_full_corrupt", held_bad


def test_antigravity_partial_transcript_is_never_published_automatically(ag):
    svc, root, store = ag
    c = ag_conversation(store, 7, root, compact=True)
    (cid,) = ag_triage(svc)
    first = svc.approve_triage(cid, project_slug="agproj", follow=True)  # the user's own decision: allowed
    assert first.status == "published" and first.data["follow_effective"], first
    store.transcript(c, [user(2, "more"), planner(3, "more answer")], variant="compact", append=True)
    with store.session() as db:
        db.execute(
            "UPDATE conversation_summaries SET last_modified_time=? WHERE conversation_id=?",
            ("2026-12-31 10:00:00+00:00", c),
        )
    svc.discover_and_triage()
    svc.clock = lambda: datetime.now(UTC) + timedelta(hours=1)
    svc.process_due()
    rows = svc.state.list_publish_queue(conversation_id=cid)
    assert any(i["held_reason"] == "partial_transcript_requires_manual" for i in rows), rows


def test_one_shot_binary_confirmation_is_bound_to_the_content_snapshot(ag):
    svc, root, store = ag
    c = ag_conversation(store, 8, root)
    store.artifact(c, "diagram.png", b"\x89PNG\r\n\x1a\n" + b"\x00" * 64)
    (cid,) = ag_triage(svc)
    asked = svc.approve_triage(cid, project_slug="agproj")
    assert asked.status == "held" and asked.error_code == "confirm_required", asked
    files = asked.data["pending_confirm_files"]
    store.transcript(c, [user(2, "added later"), planner(3, "LATE-ANSWER")], append=True)
    changed = svc.stage(cid, now=True, request_id=asked.request_id, confirmed_binary_paths=files)
    assert (changed.status, changed.error_code) == ("held", "content_changed_since_request"), changed
    assert b"LATE-ANSWER" not in remote_blob_text(Path(svc.config.team_repo_url))


def test_one_shot_binary_confirmation_continues_for_unchanged_content(ag):
    svc, root, store = ag
    c = ag_conversation(store, 9, root)
    store.artifact(c, "diagram.png", b"\x89PNG\r\n\x1a\n" + b"\x01" * 64)
    (cid,) = ag_triage(svc)
    asked = svc.approve_triage(cid, project_slug="agproj")
    assert asked.error_code == "confirm_required", asked
    done = svc.stage(
        cid, now=True, request_id=asked.request_id, confirmed_binary_paths=asked.data["pending_confirm_files"]
    )
    assert done.status == "published", done
    assert svc.state.get_conversation(cid)["publish_mode"] == "manual"


# ------------------------------------------------------------------------------------------- 3. join + members


@pytest.fixture
def team(sandbox, remote, fake_gitleaks):
    alice, init = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    yield alice, init.data["fingerprints"]["short"], remote
    alice.close()


def bob_join(sandbox, remote, **kwargs):
    home = home_of(sandbox, "bob")
    kwargs.setdefault("author", "bob")
    kwargs.setdefault("device_id", "laptop-b")
    return join(str(remote), config_path=home / "config.toml", **kwargs), home / "config.toml"


def test_bootstrap_reports_both_fingerprints_and_trust_origin(team):
    alice, short, _ = team
    assert len(short.replace("-", "")) == 20
    assert alice.state.get_sync_status("main_trust_origin") == "bootstrap"


def test_bootstrap_push_failure_is_an_error(sandbox, tmp_path, fake_gitleaks):
    home = home_of(sandbox, "lonely")
    r = initialize(
        "lonely",
        device_id="d1",
        team_repo_url=str(tmp_path / "missing.git"),
        data_dir=home,
        config_path=home / "config.toml",
        bootstrap_team=True,
    )
    assert r.status == "error" and r.error_code in ("push_failed", "remote_unavailable", "push_rejected"), r
    assert r.data["local_initialized"] is True and r.data["remote_confirmed"] is False


def test_join_requires_explicit_trust_and_never_pins_before(team, sandbox):
    alice, short, remote = team
    r, cfg = bob_join(sandbox, remote)
    assert (r.status, r.error_code) == ("error", "trust_admin_required"), r
    assert r.data["admin_signers"][0]["fingerprint_short"] == short and r.data["genesis_oid"]
    with TeamGitService(config_path=cfg) as bob:
        assert bob.state.get_trusted_tip("main") is None
    wrong = "0000-0000-0000-0000-0000"
    r, _ = bob_join(sandbox, remote, trust_admin=wrong)
    assert r.error_code == "trust_mismatch"
    with TeamGitService(config_path=cfg) as bob:
        assert bob.state.get_trusted_tip("main") is None
    assert "--role" not in json.dumps(
        [a.option_strings for a in cli.build_parser()._subparsers._group_actions[0].choices["join"]._actions]
    )


def test_join_approve_publish_pull_feed_html(team, sandbox, claude_store):
    alice, short, remote = team
    r, bob_cfg = bob_join(sandbox, remote, trust_admin=short)
    assert r.status == "ok" and r.data["state"] == "pending" and r.data["remote_confirmed"], r
    bob_fp = r.data["fingerprint_short"]
    with TeamGitService(config_path=bob_cfg) as bob:
        assert bob.state.get_sync_status("main_trust_origin") == "explicit_confirmed"
        assert bob.state.get_trusted_tip("main") == git(remote, "rev-parse", "main")
    status, _ = bob_join(sandbox, remote, status=True)
    assert status.data["state"] == "pending"
    again, _ = bob_join(sandbox, remote, trust_admin=short)
    assert again.status == "ok" and again.data["state"] == "already_pending"

    invite = alice.invite_member()
    assert invite.status == "ok" and invite.data["command"].endswith(f"--trust-admin {short}")
    pending = alice.pending_members()
    (req,) = pending.data["requests"]
    assert req["valid"] and req["fingerprint_short"] == bob_fp and pending.data["counts"]["valid"] == 1
    assert alice.approve_member("bob", "laptop-b").error_code == "fingerprint_required"
    assert (
        alice.approve_member("bob", "laptop-b", fingerprint="AAAA-AAAA-AAAA-AAAA-AAAA").error_code
        == "fingerprint_mismatch"
    )
    assert (
        alice.approve_member("bob", "laptop-b", fingerprint=bob_fp, expected_oid="0" * 40).error_code == "join_changed"
    )
    ok = alice.approve_member("bob", "laptop-b", fingerprint=bob_fp, expected_oid=req["oid"])
    assert (
        ok.status == "ok" and ok.data["approved"] and ok.data["cleanup"] == "deleted" and ok.data["remote_confirmed"]
    ), ok
    assert git(remote, "rev-parse", "main") == ok.data["commit"] == alice.state.get_trusted_tip("main")
    assert not git(remote, "for-each-ref", "refs/heads/join")
    listed = alice.list_members().data["members"]
    assert {m["uid"] for m in listed} == {"alice", "bob"} and all(m["fingerprint_short"] for m in listed)
    joined, _ = bob_join(sandbox, remote, status=True)
    assert joined.data["state"] == "joined"

    # Alice shares one Claude Code session; Bob pulls it and exports the static inbox.
    root = project(sandbox, "shared")
    alice.register(
        "shared", allowed_roots=[str(root)], enabled_sources=["claude_code"], enabled_at=iso(now() - timedelta(days=1))
    )
    session(claude_store, root, str(uuid4()), now() - timedelta(minutes=1), word="relay")
    alice.discover_and_triage()
    (cid,) = triaged(alice)
    assert alice.approve_triage(cid, project_slug="shared").status == "published"
    with TeamGitService(config_path=bob_cfg) as bob:
        assert bob.sync_pull().status == "ok"
        feed = bob.feed().data
        (item,) = [i for i in feed["items"] if i["author"] == "alice"]
        before = bob.state.get_read_baseline(item["branch"], item["share_id"])
        out = bob.export_feed_inbox()
        assert out.status == "ok" and Path(out.data["index_path"]).is_file() and out.data["items"] == 1, out
        assert bob.state.get_read_baseline(item["branch"], item["share_id"]) == before
        assert bob.feed().data["unread"] == feed["unread"]
        html = Path(out.data["index_path"]).read_text(encoding="utf-8")
        assert "<script" not in html.lower()


def test_approve_never_moves_local_main_when_the_cas_push_fails(team, sandbox, monkeypatch):
    alice, short, remote = team
    r, _ = bob_join(sandbox, remote, trust_admin=short)
    bob_fp = r.data["fingerprint_short"]
    before = (plumbing.resolve_ref(alice.bare, plumbing.MAIN_REF), alice.state.get_trusted_tip("main"))
    remote_before = git(remote, "rev-parse", "main")
    monkeypatch.setattr(
        join_mod,
        "push_main_cas",
        lambda *a, **k: {
            "ok": False,
            "status": "stale",
            "error_code": "main_changed",
            "retryable": True,
            "message": "",
        },
    )
    failed = alice.approve_member("bob", "laptop-b", fingerprint=bob_fp)
    assert failed.status == "error" and failed.error_code == "main_changed" and failed.data["remote_confirmed"] is False
    assert (plumbing.resolve_ref(alice.bare, plumbing.MAIN_REF), alice.state.get_trusted_tip("main")) == before
    assert git(remote, "rev-parse", "main") == remote_before
    assert plumbing.resolve_ref(alice.bare, plumbing.CANDIDATE_PREFIX + "main-approve") is None
    assert alice.registry().find_device("bob", "laptop-b") is None


def test_reject_offline_bundle_add_and_push_rejected_fallback(team, sandbox, monkeypatch, tmp_path):
    alice, short, remote = team
    r, _ = bob_join(sandbox, remote, trust_admin=short)
    rejected = alice.reject_member("bob", "laptop-b")
    assert rejected.status == "ok" and rejected.data["rejected"], rejected
    assert not git(remote, "for-each-ref", "refs/heads/join")

    out = tmp_path / "carol-join.json"
    home = home_of(sandbox, "carol")
    carol = join(
        str(remote),
        author="carol",
        device_id="c1",
        trust_admin=short,
        offline=True,
        out=out,
        config_path=home / "config.toml",
    )
    assert carol.status == "ok" and carol.data["state"] == "export_required" and out.is_file(), carol
    assert stat.S_IMODE(out.stat().st_mode) & 0o077 == 0
    added = alice.add_member_from_bundle(out.read_bytes(), fingerprint=carol.data["fingerprint"])
    assert added.status == "ok" and added.data["remote_confirmed"], added
    assert alice.registry().find_device("carol", "c1") is not None

    monkeypatch.setattr(
        "team_git.git_sync.join.push_join_request",
        lambda *a, **k: {"ok": False, "status": "error", "error_code": "push_rejected", "retryable": False},
    )
    monkeypatch.chdir(tmp_path)
    home = home_of(sandbox, "dave")
    dave = join(str(remote), author="dave", device_id="d1", trust_admin=short, config_path=home / "config.toml")
    assert (
        dave.status == "ok"
        and dave.data["state"] == "export_required"
        and dave.data["push_error_code"] == "push_rejected"
    )
    assert Path(dave.data["join_file"]) == tmp_path / ".team-git-join.json" and dave.data["remote_confirmed"] is False

    revoked = alice.revoke_member("carol", "c1")
    assert revoked.status == "ok" and alice.registry().find_device("carol", "c1").revoked


def test_legacy_member_commands_refuse_key_rotation_and_report_push_failure(team, sandbox, tmp_path):
    alice, _, remote = team
    from team_git.security.signing import generate_ed25519_keypair

    k1 = generate_ed25519_keypair(tmp_path / "k1", "erin-1")[1]
    k2 = generate_ed25519_keypair(tmp_path / "k2", "erin-2")[1]
    assert alice.add_member("erin", "e1", "erin-1", k1).status == "ok"
    rotated = alice.add_member("erin", "e1", "erin-2", k2)
    assert (rotated.status, rotated.error_code) == ("error", "device_key_conflict")
    git(alice.bare, "remote", "set-url", "origin", str(tmp_path / "gone.git"))
    k3 = generate_ed25519_keypair(tmp_path / "k3", "fay")[1]
    offline = alice.add_member("fay", "f1", "fay", k3)
    assert offline.status == "error" and offline.data["remote_confirmed"] is False and offline.data["local_committed"]
    assert alice.registry().find_device("fay", "f1") is not None  # kept locally for a later sync_push


def test_members_cli_surface(team, sandbox):
    alice, short, remote = team
    cfg = str(alice.config_path)
    code, env = run_cli("--config", cfg, "members", "list")
    assert code == 0 and env["data"]["members"][0]["fingerprint_short"] == short
    code, env = run_cli("--config", cfg, "members", "invite")
    assert code == 0 and short in env["data"]["command"]
    code, env = run_cli("--config", cfg, "members", "approve", "bob", "laptop-b", "--fingerprint", short)
    assert code == 1 and env["error_code"] == "join_not_found"
    code, env = run_cli("--config", cfg, "members", "pending", "--no-fetch")
    assert code == 0 and env["data"]["requests"] == []


# --------------------------------------------------------------------------------------------- 9. doctor


def test_doctor_splits_read_and_publish_capabilities(solo, gitleaks_factory):
    svc, *_ = solo
    d = svc.doctor().data
    assert d["can_read"] and d["can_publish"] and not d["blockers"]["publish"], d
    assert {"name": "gitleaks", "status": "ok"} in d["checks"]
    assert d["capabilities"]["gitleaks"] == {
        "available": True,
        "version": "8.30.1",
        "compatible": True,
        "min_version": "8.19.0",
    }
    svc.config.gitleaks_bin = str(gitleaks_factory("leak"))  # finds everything: cannot tell clean from dirty
    d = svc.doctor().data
    assert {"name": "gitleaks", "status": "fail", "code": "capability_missing"} in d["checks"]
    assert d["can_read"] and not d["can_publish"] and "gitleaks_capability_missing" in d["blockers"]["publish"]
    svc.config.gitleaks_bin = "gitleaks-not-installed-anywhere"
    d = svc.doctor().data
    assert {"name": "gitleaks", "status": "fail", "code": "missing_fail_closed"} in d["checks"] and d["can_read"]
    svc.state.set_sync_status("main_trust_origin", "tofu_silent")
    assert {"name": "team_trust", "status": "warn", "code": "tofu_silent"} in svc.doctor().data["checks"]


def test_probe_gitleaks_rejects_a_scanner_that_misses_the_canary(tmp_path):
    lazy = make_gitleaks(tmp_path / "lazy", "crash")
    assert probe_gitleaks(str(lazy))["compatible"] is False
    assert "BEGIN " + "RSA PRIVATE KEY" not in (ROOT / "src" / "team_git" / "service.py").read_text(encoding="utf-8")


def test_doctor_exit_code_flag_and_dump_schema_is_redacted(solo, monkeypatch):
    svc, alpha, store = solo
    session(store, alpha, str(uuid4()), now(), word="TOPSECRET-CONTENT")
    cfg = str(svc.config_path)
    code, env = run_cli("--config", cfg, "doctor", "--exit-code")
    assert code == 0 and env["data"]["can_publish"]
    svc.config.gitleaks_bin = "gitleaks-not-installed-anywhere"
    svc.save()
    code, env = run_cli("--config", cfg, "doctor", "--exit-code")
    assert code == 1 and env["status"] == "ok" and not env["data"]["can_publish"]
    code, env = run_cli("--config", cfg, "doctor")
    assert code == 0
    code, env = run_cli("--config", cfg, "doctor", "--dump-schema")
    text = json.dumps(env)
    assert code == 0 and set(env["data"]["sources"]) == {"claude_code"}
    assert "TOPSECRET" not in text and str(alpha) not in text and "draft" not in text
    assert env["data"]["sources"]["claude_code"]["transcripts"]["record_shapes"]


# ------------------------------------------------------------------------------- 8. --debug, output, schedule


def test_debug_log_is_private_and_holds_no_content(solo):
    svc, *_ = solo
    buf = io.StringIO()
    with redirect_stdout(buf):  # without --json the events go to the private log file (with --json: stderr)
        assert cli.main(["--config", str(svc.config_path), "doctor", "--debug"]) == 0
    assert buf.getvalue().strip()
    logs = list((svc.config_path.parent / "logs").glob("debug-*.log"))
    assert len(logs) == 1 and stat.S_IMODE(logs[0].stat().st_mode) == 0o600
    events = [json.loads(line) for line in logs[0].read_text(encoding="utf-8").splitlines()]
    assert [e["phase"] for e in events] == ["start", "end"] and events[1]["status"] == "ok"
    assert str(svc.config_path.parent) not in logs[0].read_text(encoding="utf-8")


def test_human_output_is_not_truncated(capsys):
    long = "x" * 2000
    cli._print_human(ResponseEnvelope(status="ok", data={"note": long, "nested": {"text": long}}))
    out = capsys.readouterr().out
    assert out.startswith("ok\n") and out.count(long) == 2 and "…" not in out
    cli._print_human(
        ResponseEnvelope(status="ok", data={"items": [{"conversation_id": "c_1", "title": long, "origin": "history"}]}),
        "triage",
        "list",
    )
    out = capsys.readouterr().out
    assert long in out and "history" in out and "\x1b[" not in out


def test_schedule_accepts_linux(tmp_path):
    code, env = run_cli("schedule", "--platform", "linux", "--bin", "/usr/local/bin/team-git")
    assert code == 0 and env["data"].get("dry_run"), env


def test_mcp_stage_is_always_a_model_request(solo):
    svc, alpha, store = solo
    session(store, alpha, str(uuid4()), now() - timedelta(minutes=1), word="model")
    svc.discover_and_triage()
    (cid,) = triaged(svc)
    svc.state.set_binding(cid, "alpha")
    r = mcp_server.TeamTools(service=svc).team_stage(cid, trigger="manual")
    assert r["status"] == "held"
    rows = svc.state.list_publish_queue(conversation_id=cid)
    assert rows and all(i["actor"] == "mcp" and i["trigger"] == "mcp" for i in rows)
    assert all(i["held_reason"] in (MCP_APPROVAL, "pending_triage_approval") for i in rows)


def test_public_tree_has_no_internal_markers():
    proc = subprocess.run([sys.executable, str(ROOT / "ci" / "verify_public_tree.py")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# --------------------------------------------------------------------------------------------- 10. demo


def test_demo_clean_only_removes_marked_sandboxes(sandbox):
    marked = sandbox / "team-git-demo-abc123"
    (marked / "forks" / "source").mkdir(parents=True)
    (marked / demo.MARKER).write_text("x", encoding="utf-8")
    (marked / "forks" / "source" / "f.txt").write_text("ro", encoding="utf-8")
    os.chmod(marked / "forks" / "source", 0o500)
    unmarked = sandbox / "team-git-demo-def456"
    unmarked.mkdir()
    r = demo.clean(home=sandbox)
    assert r.status == "ok" and r.data["removed"] == ["team-git-demo-abc123"] and r.data["skipped_unmarked"] == 1
    assert not marked.exists() and unmarked.exists()


def test_demo_refuses_temp_dirs_and_missing_prerequisites(sandbox, tmp_path, monkeypatch):
    r = demo.run_demo(directory=tmp_path / "under-tmp")
    assert (r.status, r.error_code) == ("error", "demo_dir_forbidden")
    monkeypatch.setenv("PATH", str(tmp_path / "nothing-here"))
    r = demo.run_demo()
    assert r.error_code == "demo_prerequisite_missing" and "gitleaks" in r.data["install"]
    assert not list(sandbox.glob("team-git-demo-*"))


@pytest.mark.skipif(
    shutil.which("gitleaks") is None or not probe_gitleaks("gitleaks")["compatible"],
    reason="the live demo needs a real, compatible gitleaks",
)
def test_demo_runs_end_to_end_and_leaves_nothing_behind():
    real_home = Path(os.path.expanduser("~"))

    def snapshot():
        """The user's own team-git identity and TeamShare tree: the demo must not change either."""
        cfg = real_home / ".team-git" / "config.toml"
        share = real_home / "TeamShare"
        return (
            cfg.read_bytes() if cfg.is_file() else None,
            sorted(p.name for p in share.iterdir()) if share.is_dir() else None,
            (real_home / ".team-git").is_dir(),
        )

    before_dirs = set(real_home.glob("team-git-demo-*"))
    before = snapshot()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TEAM_GIT_", "GIT_"))}
    env["HOME"] = str(real_home)
    proc = subprocess.run(
        [sys.executable, "-m", "team_git.cli", "--json", "demo"], env=env, capture_output=True, text=True, timeout=300
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    assert data["status"] == "ok" and data["data"]["cleaned"] and data["data"]["next_steps_path"]
    assert [s["step"] for s in data["data"]["steps"]][-1] == "bob: fork --relay"
    assert set(real_home.glob("team-git-demo-*")) == before_dirs
    assert snapshot() == before
