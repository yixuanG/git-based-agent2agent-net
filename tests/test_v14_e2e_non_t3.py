"""Two independent native clients, one local bare remote, no T3 installation."""

import builtins
import io
import json
import os
import shutil
import sqlite3
import subprocess
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import ClaudeStore, CodexStore, Turn, git, write_jsonl
from fixtures_antigravity import AntigravityStore, leaked, qa, uris

from team_git import cli
from team_git.mcp_server import TeamTools

BRANCH = "members/alice/laptop-a"


@pytest.fixture
def machines(sandbox, monkeypatch):
    hits = []

    def watch(module, name):
        original = getattr(module, name)

        def checked(*args, **kwargs):
            path = args[0] if args else kwargs.get("path")
            if isinstance(path, (str, bytes, os.PathLike)) and ".t3" in Path(os.fsdecode(path)).parts:
                hits.append((name, str(path)))
            return original(*args, **kwargs)

        monkeypatch.setattr(module, name, checked)

    for name in ("stat", "lstat", "listdir", "scandir", "access", "open"):
        watch(os, name)
    for module in (builtins, io):
        watch(module, "open")
    watch(sqlite3, "connect")
    monkeypatch.delenv("T3_DATA_DIR", raising=False)
    remote = sandbox / "team.git"
    remote.mkdir()
    git(remote, "init", "--bare", "--initial-branch=main")
    alice, bob = [Machine(sandbox / name, monkeypatch) for name in ("alice", "bob")]
    yield alice, bob, remote
    assert not hits


class Machine:
    def __init__(self, home, patch):
        self.home = home
        self.patch = patch
        self.root = home / "work/demo-app"
        self.root.mkdir(parents=True)
        git(self.root, "init", "--initial-branch=main")
        self.claude = ClaudeStore(home / ".claude", home / "Library/Application Support")

    def activate(self):
        self.patch.chdir(self.home)
        self.patch.setattr(Path, "home", classmethod(lambda cls: self.home))
        for key, rel in {
            "HOME": ".",
            "USERPROFILE": ".",
            "TEAM_GIT_HOME": ".team-git",
            "CLAUDE_CONFIG_DIR": ".claude",
            "CODEX_HOME": ".codex",
            "ANTIGRAVITY_ROOTS": ".gemini/antigravity",
            "XDG_CONFIG_HOME": ".config",
            "APPDATA": "AppData/Roaming",
            "LOCALAPPDATA": "AppData/Local",
        }.items():
            self.patch.setenv(key, str(self.home / rel))

    def __call__(self, *args, status="ok", error=None):
        self.activate()
        with redirect_stdout(io.StringIO()) as out:
            rc = cli.main(["--json", *map(str, args)])
        result = json.loads(out.getvalue())
        assert (rc, result["status"], result["error_code"]) == (
            {"held": 2, "error": 1}.get(status, 0),
            status,
            error,
        ), (args, result)
        return result["data"]

    def register(self, *sources, immediate=False):
        self(
            "register",
            "demo-app",
            "--root",
            self.root,
            "--repo",
            "app=~/work/demo-app",
            *(["--cooldown", "0"] if immediate else []),
            *(arg for source in sources for arg in ("--source", source)),
        )

    def discover(self, source):
        found = self("discover")
        assert found["triage_items"], found
        (item,) = self("triage", "list")["items"]
        assert item["adapter"] == source and item["origin"] == "live"
        return item["conversation_id"]

    def approve(self, cid, *flags, **kwargs):
        return self("triage", "approve", cid, "--project", "demo-app", *flags, **kwargs)


def connect(machines, role="member"):
    a, b, remote = machines
    init = a(
        "init",
        "--author",
        "alice",
        "--device-id",
        "laptop-a",
        "--team-repo-url",
        remote,
        "--team-name",
        "acme-eng",
        "--bootstrap",
    )
    fp = a("members", "invite")["fingerprint_short"]
    assert fp == init["fingerprints"]["short"]
    joined = b("join", remote, "--author", "bob", "--device-id", "desktop-b", "--trust-admin", fp)
    assert joined["state"] == "pending"
    assert git(remote, "rev-parse", "--verify", "refs/heads/join/bob/desktop-b")
    (pending,) = a("members", "pending")["requests"]
    assert pending["valid"] and pending["fingerprint_short"] == joined["fingerprint_short"]
    a("members", "approve", "bob/desktop-b", "--fingerprint", joined["fingerprint_short"], "--role", role)
    assert not b("sync", "--pull")["fetch_errors"]
    (me,) = [m for m in b("members", "list")["members"] if m["this_device"]]
    assert me["fingerprint_short"] == joined["fingerprint_short"] and not me["revoked"]
    return machines


@pytest.fixture
def team(machines, fake_gitleaks):
    return connect(machines)


def seed(a, source, sid, answer, *, later=False):
    turn = Turn(2 if later else 1, "Check the release", answer)
    if source == "antigravity":
        if not later:
            a.ag = AntigravityStore(a.home / ".gemini/antigravity")
            a.ag.conversation(sid, uris(a.root), modified=datetime.now(UTC).isoformat())
        else:
            with a.ag.session() as db:
                db.execute(
                    "UPDATE conversation_summaries SET last_modified_time=? WHERE conversation_id=?",
                    (datetime.now(UTC).isoformat(), sid),
                )
        a.ag.transcript(sid, qa(2 if later else 0, turn.question, answer), append=later)
    elif source == "codex":
        if not later:
            a.codex = CodexStore(a.home / ".codex")
            a.rollout = a.codex.session(sid, a.root, [turn])
        else:
            write_jsonl(a.rollout, a.codex.records(sid, a.root, [turn]), append=True)
    else:
        a.claude.session(sid, a.root, [turn], append=later)


@pytest.mark.parametrize("source", ["claude_code", "antigravity", "codex"])
def test_handoff(team, fake_gitleaks, source, monkeypatch):
    a, b, remote = team
    a.register(source)
    b.register("codex", "antigravity")
    sid = str(uuid4())
    word = "orchidrelease"
    seed(a, source, sid, word + " <script>alert(1)</script>")
    cid = a.discover(source)
    calls = fake_gitleaks.with_name("calls")
    before = calls.stat().st_size if calls.exists() else 0
    published = a.approve(cid, status="published")
    assert published["pushed"] and published["publish_mode"] == "manual"
    assert calls.stat().st_size > before
    tip = git(remote, "rev-parse", BRANCH)
    seed(a, source, sid, "laterprivate", later=True)
    assert not a("discover")["queued"]
    assert not a("sync")["discover"]["queued"]
    a("process-due")
    assert git(remote, "rev-parse", BRANCH) == tip
    assert b("sync", "--pull")["branches"][0]["ok"]
    share = published["share_id"]
    (item,) = b("feed", "--unread")["items"]
    assert item["share_id"] == share and item["author"] == "alice"
    index = Path(b("feed", "--html")["index_path"])
    assert index == b.home / "TeamShare/exports/inbox/index.html"
    pages = list(index.parent.rglob("*.html"))
    assert len(pages) == 2
    for page in pages:
        html = page.read_text(encoding="utf-8").lower()
        assert "<script" not in html and "content-security-policy" in html
    assert b("feed", "--unread")["items"] == [item]
    view = b("read", share)
    assert view["verification"]["signed"] and word in str(view) and "laterprivate" not in str(view)
    assert not leaked(view)
    assert b("search", word)["hits"][0]["share_id"] == share
    with monkeypatch.context() as patch:
        popen = subprocess.Popen

        def no_launch(cmd, *args, **kwargs):
            assert not kwargs.get("shell") and Path(cmd[0]).stem == "git", cmd
            return popen(cmd, *args, **kwargs)

        patch.setattr(subprocess, "Popen", no_launch)
        fork = b("fork", share, "--relay", status="prepared")
    root = Path(fork["target_dir"])
    assert (root / "source").is_dir() and (root / "work").is_dir()
    assert "Codex" in (root / "NEXT_STEPS.md").read_text(encoding="utf-8")
    assert a("unshare", share)["push"]["ok"]
    b("sync", "--pull")
    assert not b("feed")["items"] and not b("search", word)["hits"]


@pytest.mark.parametrize("case", ["private", "secret", "mcp"])
def test_no_publish(team, case):
    a, b, remote = team
    a.register("claude_code")
    # A plain PEM is redacted. Exercise the residual scanner with an invisible separator.
    canary = "-----BE" + chr(0x200B) + "GIN RSA PRIVATE KEY-----" if case == "secret" else "orchidprivate"
    seed(a, "claude_code", str(uuid4()), canary)
    cid = a.discover("claude_code")
    before = git(remote, "show-ref")
    if case == "private":
        a("private", cid)
        a.approve(cid, status="held", error="private")
    elif case == "secret":
        held = a.approve(cid, status="held", error="gate_held")
        assert held["issues"] and not held.get("scanner_unavailable")
    else:
        staged = TeamTools().team_stage(cid, trigger="manual")
        assert staged["status"] == "held" and staged["error_code"] in (
            "mcp_requires_user_approval",
            "pending_triage_approval",
        ), staged
    a("sync")
    a("process-due")
    assert git(remote, "show-ref") == before
    b("sync", "--pull")
    assert not b("feed")["items"]


def test_revoked_writer(machines, fake_gitleaks):
    # Bob is also an admin; Alice has not fetched the revocation and can still sign locally.
    a, b, remote = connect(machines, role="admin")
    a.register("claude_code")
    seed(a, "claude_code", str(uuid4()), "revokedorchid")
    cid = a.discover("claude_code")
    assert b("members", "revoke", "alice/laptop-a")["push"]["ok"]
    result = a.approve(cid, status="published")
    assert result["pushed"] and git(remote, "rev-parse", BRANCH)
    pull = b("sync", "--pull")
    (alice,) = [m for m in b("members", "list")["members"] if m["uid"] == "alice"]
    assert alice["revoked"]
    assert not pull["fetch_errors"] and not any(x["ok"] for x in pull["branches"])
    assert not b("feed")["items"] and not b("search", "revokedorchid")["hits"]


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="real gitleaks not on PATH")
def test_real_gitleaks(machines):
    a, b, _ = connect(machines)
    a.register("claude_code", immediate=True)
    assert a("doctor")["can_publish"]
    sid = str(uuid4())
    seed(a, "claude_code", sid, "orchidscan")
    result = a.approve(a.discover("claude_code"), "--follow", status="published")
    assert result["pushed"] and result["follow_effective"]
    b("sync", "--pull")
    assert b("search", "orchidscan")["hits"]
    seed(a, "claude_code", sid, "followorchid", later=True)
    assert a("sync")["discover"]["queued"] == 1
    b("sync", "--pull")
    assert b("search", "followorchid")["hits"][0]["share_id"] == result["share_id"]
