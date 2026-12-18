"""v1.4.0 pre-release regressions. Every test fails on the code before its fix (or pins an existing fail-closed rule).

A. explicit ``thread:<id>`` / T3 lookups need T3 enabled on a project or the per-command ``--include-t3`` opt-in
B. ``--debug --json``: structured events on stderr, stdout stays exactly one ResponseEnvelope, no log file
C. generated bundle / adapter text is English
D. receiving side (``sync`` and ``read``) refuses content of revoked, rotated-in-place and case-colliding devices and
   a rewritten ``main``
E. ``team_registry_from_dict`` refuses devices that differ only by letter case or Unicode form
F. Antigravity ``dump_schema()`` buckets and whitelists at the source; ``ProbeResult.metadata`` is additive
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import ClaudeStore, Turn, from_t3, git, write_jsonl
from fixtures_antigravity import AntigravityStore, planner, tool_turn, uris, user
from fixtures_antigravity import cid as ag_cid

from team_git import cli
from team_git.adapters.antigravity import AntigravityAdapter
from team_git.bundle import render_handoff, render_transcript
from team_git.config import ConfigError, dump_team_toml, team_registry_from_dict, team_registry_to_dict
from team_git.git_sync.plumbing import _create_commit, _write_tree
from team_git.mcp_server import TeamTools
from team_git.models import (
    EventRecord,
    FileRecord,
    ProbeResult,
    RevisionManifest,
    StreamRecord,
    TaskRecord,
    TeamMemberDevice,
)
from team_git.service import TeamGitService, initialize, join

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "bid"
CJK = re.compile(r"[\u3000-\u303f\u3400-\u4dbf\u4e00-\u9fff\uff00-\uffef]")


# ----------------------------------------------------------------------------------------------------------- helpers


@pytest.fixture
def remote(tmp_path: Path) -> Path:
    repo = tmp_path / "team.git"
    repo.mkdir()
    git(repo, "init", "--bare", "--initial-branch=main")
    return repo


def cli_json(*argv: str) -> tuple[int, dict]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(["--json", *argv])
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 1, lines
    return code, json.loads(lines[0])


def register_claude(svc: TeamGitService, workspace: Path, gitleaks: Path) -> None:
    svc.config.gitleaks_bin = str(gitleaks)
    svc.save()
    r = svc.register(
        PROJECT,
        allowed_roots=[str(workspace)],
        enabled_sources=["claude_code"],
        enabled_at="2020-01-01T00:00:00Z",
        cooldown_seconds=0,
    )
    assert r.status == "ok", r


def device(home: Path, uid: str, did: str, remote: Path, *, bootstrap: bool = False) -> TeamGitService:
    r = initialize(
        uid,
        device_id=did,
        team_repo_url=str(remote),
        bootstrap_team=bootstrap,
        data_dir=home,
        config_path=home / "config.toml",
    )
    assert r.status == "ok", r
    return TeamGitService(config_path=home / "config.toml", env_secrets={})


def admit(admin: TeamGitService, remote: Path, home: Path, uid: str, did: str) -> TeamGitService:
    """``join --trust-admin`` + ``members approve``: a verified member that pinned ``main``."""
    fp = admin.invite_member().data["fingerprint_short"]
    request = join(str(remote), config_path=home / "config.toml", author=uid, device_id=did, trust_admin=fp)
    assert request.status == "ok" and request.data["state"] == "pending", request
    (item,) = [i for i in admin.pending_members().data["requests"] if (i["uid"], i["did"]) == (uid, did)]
    approved = admin.approve_member(uid, did, fingerprint=request.data["fingerprint_short"], expected_oid=item["oid"])
    assert approved.status == "ok" and approved.data["remote_confirmed"], approved
    svc = TeamGitService(config_path=home / "config.toml", env_secrets={})
    assert svc.sync_pull().status == "ok"
    return svc


def publish(svc: TeamGitService, store: ClaudeStore, workspace: Path, marker: str) -> str:
    """One new Claude Code session, approved once from triage and pushed."""
    sid = str(uuid4())
    store.session(sid, workspace, [Turn(1, f"question {marker}", f"answer {marker}")])
    assert svc.discover_and_triage().status == "ok"
    (item,) = [i for i in svc.triage_list().data["items"] if sid in json.dumps(i)] or svc.triage_list().data["items"]
    r = svc.approve_triage(item["conversation_id"], project_slug=PROJECT)
    assert r.status == "published" and r.data["pushed"], r
    return r.data["share_id"]


def admin_signed_main(admin: TeamGitService, remote: Path, members: list[TeamMemberDevice]) -> str:
    """A ``main`` commit signed by a real admin key whose TEAM.toml names ``members`` (bypassing every client check),
    pushed to the remote as a fast-forward: what a buggy/older admin client or a stolen admin key could produce."""
    git(admin.bare, "fetch", str(remote), "+refs/heads/main:refs/heads/forged-base")
    parent = git(remote, "rev-parse", "main")
    data = dump_team_toml(replace(admin.registry(), members=members)).encode("utf-8")
    tree = _write_tree(admin.bare, parent, {"TEAM.toml": data})
    oid = _create_commit(
        admin.bare,
        tree,
        parent,
        "team: update TEAM.toml\n",
        name="alice",
        email="alice@local",
        when=None,
        signing_key_path=Path(admin.config.signing_key_path),
    )
    git(admin.bare, "push", str(remote), f"{oid}:refs/heads/main")
    return oid


def foreign_branch(sandbox: Path, store: ClaudeStore, workspace: Path, gitleaks: Path, uid: str, did: str, marker: str):
    """Fully consistent content for ``members/<uid>/<did>`` signed by ANOTHER key: an attacker who bootstraps their
    own team under that name (commits and manifests signed by the attacker's key). Returns ``(repo, public_key)``."""
    other = sandbox / f"forge-{uid}-{did}.git"
    other.mkdir()
    git(other, "init", "--bare", "--initial-branch=main")
    with device(sandbox / f"forge-{uid}-{did}" / ".team-git", uid, did, other, bootstrap=True) as forger:
        register_claude(forger, workspace, gitleaks)
        publish(forger, store, workspace, marker)
        key = forger.registry().find_device(uid, did).public_key
    return other, key


def copy_branch(source: Path, target: Path, uid: str, did: str) -> None:
    ref = f"refs/heads/members/{uid}/{did}"
    git(target, "fetch", str(source), f"+{ref}:{ref}")


def assert_not_received(bob: TeamGitService, share_id: str | None, marker: str) -> dict:
    """Both entry points (service, MCP and CLI): nothing indexed, nothing readable, nothing searchable."""
    pulled = bob.sync_pull()
    assert pulled.status == "ok", pulled
    tools = TeamTools(service=bob)
    assert tools.team_sync()["status"] in ("ok", "error")
    if share_id is not None:
        assert bob.state.get_catalog(share_id) is None
        assert bob.read(share_id).error_code == "revision_not_found"
        assert tools.team_read(share_id)["error_code"] == "revision_not_found"
        code, env = cli_json("--config", str(bob.config_path), "read", share_id)
        assert code == 1 and env["error_code"] == "revision_not_found"
    code, env = cli_json("--config", str(bob.config_path), "sync", "--pull")
    assert code == 0, env
    hits = tools.team_search(marker)
    assert hits["status"] == "ok" and hits["data"]["hits"] == [], hits
    assert marker not in json.dumps(bob.feed().data)
    return pulled.data


# --------------------------------------------------------------------------------------------- D: team fixtures


@pytest.fixture
def team(sandbox, remote, fake_gitleaks, workspace):
    """alice (admin) bootstraps; carol (author) and bob (reader) are admitted and pinned ``main``."""
    alice = device(sandbox / "alice" / ".team-git", "alice", "laptop", remote, bootstrap=True)
    carol = admit(alice, remote, sandbox / "carol" / ".team-git", "carol", "laptop")
    register_claude(carol, workspace, fake_gitleaks)
    bob = admit(alice, remote, sandbox / "bob" / ".team-git", "bob", "desktop")
    yield alice, carol, bob
    for s in (alice, carol, bob):
        s.close()


def test_D0_control_a_verified_teammate_is_received_by_sync_and_read(team, claude_store, workspace):
    """Sensitivity check for every D test: the same flow without an attack is indexed and readable (and English)."""
    alice, carol, bob = team
    share = publish(carol, claude_store, workspace, "CONTROL-OK")
    assert bob.sync_pull().status == "ok"
    view = bob.read(share)
    assert view.status == "ok" and "CONTROL-OK" in json.dumps(view.data), view
    assert TeamTools(service=bob).team_search("CONTROL-OK")["data"]["hits"]
    handoff = view.data["handoff"]
    assert handoff.startswith("# Handoff · ") and "| Field | Value |" in handoff and not CJK.search(handoff)


# ------------------------------------------------------------------------------------------ D1: revoked device


def test_D1_content_of_a_revoked_device_is_refused_by_sync_and_read(team, claude_store, workspace, remote):
    alice, carol, bob = team
    share = publish(carol, claude_store, workspace, "REVOKED-BEFORE-SEEN")
    assert alice.revoke_member("carol", "laptop").data["push"]["ok"]
    assert_not_received(bob, share, "REVOKED-BEFORE-SEEN")
    assert bob.registry().find_device("carol", "laptop").revoked


def test_D1_a_revoked_device_cannot_add_to_what_was_trusted_before(team, claude_store, workspace, remote, sandbox):
    alice, carol, bob = team
    first = publish(carol, claude_store, workspace, "TRUSTED-EARLIER")
    assert bob.sync_pull().status == "ok" and bob.read(first).status == "ok"  # proved authorship while active
    assert alice.revoke_member("carol", "laptop").data["push"]["ok"]
    # carol (or whoever holds her key) keeps writing with a client that never learned about the revocation.
    stale = TeamGitService(config_path=carol.config_path, env_secrets={})
    stale._accept_main = lambda candidate: stale.registry()  # type: ignore[method-assign]
    later = publish(stale, claude_store, workspace, "AFTER-REVOCATION")
    stale.close()
    assert git(remote, "rev-parse", "refs/heads/members/carol/laptop")
    pulled = assert_not_received(bob, later, "AFTER-REVOCATION")
    assert all(b["branch"] != "members/carol/laptop" for b in pulled["branches"])  # a revoked branch is not read


# ----------------------------------------------------------------------------- D2: key rotated in place on main


def test_D2_a_key_rotated_in_place_is_refused_by_sync_and_read(
    team, claude_store, workspace, remote, sandbox, fake_gitleaks
):
    alice, carol, bob = team
    forged, new_key = foreign_branch(sandbox, claude_store, workspace, fake_gitleaks, "carol", "laptop", "ROTATED")
    registry = alice.registry()
    members = [replace(m, public_key=new_key) if (m.uid, m.did) == ("carol", "laptop") else m for m in registry.members]
    pinned = bob.state.get_trusted_tip("main")
    admin_signed_main(alice, remote, members)
    copy_branch(forged, remote, "carol", "laptop")
    pulled = assert_not_received(bob, None, "ROTATED")
    assert pulled.get("errors") == ["team_toml_unverified"]  # the signed-but-illegal main is refused ...
    assert bob.state.get_trusted_tip("main") == pinned  # ... and the pinned registry stays in force
    (branch,) = [b for b in pulled["branches"] if b["branch"] == "members/carol/laptop"]
    assert not branch["ok"] and branch["errors"] == ["commit_signature_invalid"]


# --------------------------------------------------------------- D3: uid/did differing by case or Unicode form


@pytest.mark.parametrize(
    ("uid", "did"),
    [("CAROL", "laptop"), ("carol", "LAPTOP"), ("Carol", "Laptop")],
    ids=["uid-case", "did-case", "both-case"],
)
def test_D3_case_colliding_devices_are_refused_by_sync_and_read(
    team, claude_store, workspace, remote, sandbox, fake_gitleaks, uid, did
):
    alice, carol, bob = team
    forged, key = foreign_branch(sandbox, claude_store, workspace, fake_gitleaks, uid, did, "CASE-TWIN")
    twin = TeamMemberDevice(uid, did, f"{uid}-{did}-twin", key)
    pinned = bob.state.get_trusted_tip("main")
    admin_signed_main(alice, remote, [*alice.registry().members, twin])
    copy_branch(forged, remote, uid, did)
    pulled = assert_not_received(bob, None, "CASE-TWIN")
    assert pulled.get("errors") == ["team_toml_unverified"] and bob.state.get_trusted_tip("main") == pinned
    assert bob.registry().find_device(uid, did) is None
    assert {b["branch"] for b in pulled["branches"]} <= {"members/alice/laptop", "members/carol/laptop"}


def test_D3_unicode_variants_never_name_a_second_device(team, remote, sandbox):
    """TEAM.toml ids are ASCII: an NFD/NFC or fullwidth twin is refused before any branch could be named by it."""
    alice, _carol, bob = team
    pinned = bob.state.get_trusted_tip("main")
    key = alice.registry().find_device("alice", "laptop").public_key
    for uid in ("caro\u0301l", "carol\u0301", "\uff43arol"):
        twin = TeamMemberDevice(uid, "laptop", f"twin-{len(uid)}-{ord(uid[-1])}", key)
        admin_signed_main(alice, remote, [*alice.registry().members, twin])
        pulled = bob.sync_pull()
        assert pulled.error_code == "team_toml_unverified" and bob.state.get_trusted_tip("main") == pinned
        git(remote, "update-ref", "refs/heads/main", pinned)  # the host undoes it for the next variant


# ------------------------------------------------------------------- D4: main rewritten by the host after pinning


def test_D4_a_rewritten_main_cannot_revive_a_revoked_device(team, claude_store, workspace, remote):
    alice, carol, bob = team
    before = git(remote, "rev-parse", "main")
    assert alice.revoke_member("carol", "laptop").data["push"]["ok"]
    assert bob.sync_pull().status == "ok"
    pinned = bob.state.get_trusted_tip("main")
    assert pinned != before and bob.registry().find_device("carol", "laptop").revoked
    git(remote, "update-ref", "refs/heads/main", before)  # the host rolls main back to before the revocation
    # carol never pulled the revocation: to her client the rolled-back main is simply what it already trusts.
    share = publish(carol, claude_store, workspace, "AFTER-ROLLBACK")
    pulled = assert_not_received(bob, share, "AFTER-ROLLBACK")
    assert pulled.get("errors") == ["team_toml_unverified"]
    assert bob.state.get_trusted_tip("main") == pinned and bob.registry().find_device("carol", "laptop").revoked


def test_D4_a_divergent_main_cannot_add_a_device(team, claude_store, workspace, remote, sandbox, fake_gitleaks):
    """The host replaces main with another admin-signed history that forks off before Bob's pin and names a new device."""
    alice, _carol, bob = team
    pinned = bob.state.get_trusted_tip("main")
    forged, key = foreign_branch(sandbox, claude_store, workspace, fake_gitleaks, "mallory", "box", "DIVERGENT")
    git(remote, "update-ref", "refs/heads/main", git(remote, "rev-parse", f"{pinned}~1"))
    admin_signed_main(alice, remote, [*alice.registry().members, TeamMemberDevice("mallory", "box", "mallory", key)])
    assert git(remote, "merge-base", "main", pinned) != pinned  # pinned is no longer in main's history
    copy_branch(forged, remote, "mallory", "box")
    pulled = assert_not_received(bob, None, "DIVERGENT")
    assert pulled.get("errors") == ["team_toml_unverified"] and bob.state.get_trusted_tip("main") == pinned
    assert bob.registry().find_device("mallory", "box") is None


# ------------------------------------------------------------------------- A: explicit T3 lookups need the opt-in

ZERO_T3_THREAD_PROBE = r"""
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
from team_git.mcp_server import TeamTools
from team_git.models import SourceRef
from team_git.service import TeamGitService
def run(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(["--json", *argv])
    lines = buf.getvalue().strip().splitlines()
    assert len(lines) == 1, lines
    return rc, json.loads(lines[0])
root = sys.argv[1]
assert run("init", "--author", "alice", "--device-id", "a1")[1]["status"] == "ok"
assert run("register", "app", "--root", root, "--source", "claude_code")[1]["status"] == "ok"
# A conversation that carries a T3 thread (e.g. learned while T3 was still enabled).
ref = SourceRef(adapter="t3", environment="local", store_id="s1", native_id="thr-known")
with TeamGitService() as s:
    cid = s.state.get_or_create_conversation(
        ref.source_key, adapter="t3", store_id="s1", native_id="thr-known", surface="t3", publish_mode="manual"
    )
results = {}
for cmd in (
    ["stage", "--thread", "abc", "--now"],
    ["stage", "thread:abc"],
    ["push", "--thread", "abc"],
    ["thread-status", "--thread", "abc"],
    ["thread-status", "--previously-shared"],
    ["unlock", "--thread", "abc"],
    ["lock", "--thread", "abc"],
    ["private", "--thread", "abc"],
    ["unprivate", "--thread", "abc", "--confirm"],
    ["cancel", "thread:abc"],
    ["register", "t3app", "--t3-project-id", "p1", "--source", "claude_code", "--root", root],
    ["stage", cid, "--now"],
    ["unlock", cid],
    ["projects"],
):
    results[" ".join(cmd)] = run(*cmd)
tools = TeamTools()
results["mcp team_stage thread:abc"] = (None, tools.team_stage("thread:abc"))
results["mcp team_stage cid"] = (None, tools.team_stage(cid))
before = list(hits)
# Sensitivity: the same lookup WITH the explicit opt-in does reach ~/.t3 (so the hook would have seen it).
results["--include-t3 thread-status"] = run("--include-t3", "thread-status", "--thread", "abc")
results["thread-status --include-t3"] = run("thread-status", "--thread", "abc", "--include-t3")
print(json.dumps({"hits": before, "after": len(hits), "results": results, "cid": cid}))
"""


def test_A_explicit_t3_lookups_touch_nothing_under_t3_without_the_opt_in(sandbox, fake_gitleaks):
    (sandbox / ".t3" / "userdata" / "sentinel.txt").write_text("do not touch", encoding="utf-8")
    root = sandbox / "projects" / "app"
    root.mkdir(parents=True)
    env = {**os.environ, "HOME": str(sandbox), "USERPROFILE": str(sandbox)}
    proc = subprocess.run(
        [sys.executable, "-c", ZERO_T3_THREAD_PROBE, str(root)], env=env, cwd=sandbox, capture_output=True, text=True
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    assert out["hits"] == [], out["hits"][:5]
    res = out["results"]
    refused = {k: v for k, v in res.items() if k not in ("projects",) and "include-t3" not in k}
    for name, (rc, env_) in refused.items():
        assert env_["error_code"] == "t3_not_enabled", (name, env_)
        assert env_["status"] == ("held" if name.startswith("mcp") else "error"), (name, env_)  # MCP never errors
        assert rc in (None, 1), (name, rc)
    assert res["projects"][1]["status"] == "ok"
    # With the opt-in (before or after the subcommand) the T3 data directory is read: the probe can see it.
    assert out["after"] > 0
    for key in ("--include-t3 thread-status", "thread-status --include-t3"):
        assert res[key][1]["error_code"] != "t3_not_enabled", res[key]


def test_A_the_opt_in_reaches_t3_but_never_through_mcp(team_home, t3_store, workspace, fake_gitleaks):
    t3_store.thread("thr-1", title="Pushed before its project is registered")
    t3_store.qa("thr-1", 1, "hello", "world")
    assert initialize("alice", device_id="a1", data_dir=team_home, config_path=team_home / "config.toml").status == "ok"
    with TeamGitService(config_path=team_home / "config.toml", env_secrets={}) as plain:
        register_claude(plain, workspace, fake_gitleaks)
        assert plain.stage("thread:thr-1", trigger="manual", actor="t3x", now=True).error_code == "t3_not_enabled"
        assert plain.list_projects().data.get("total_count", 0) == plain.list_projects().data["registered_count"]
    with TeamGitService(config_path=team_home / "config.toml", env_secrets={}, include_t3=True) as t3x:
        held = t3x.stage("thread:thr-1", trigger="manual", actor="t3x", now=True)
        assert (held.status, held.error_code) == ("held", "unregistered_t3_project")
        assert held.data["project_candidate"]["t3_project_id"]
        # A shared service that carries the opt-in still never lends it to a model.
        out = TeamTools(service=t3x).team_stage("thread:thr-1")
        assert out["status"] in ("error", "held") and out["error_code"] == "t3_not_enabled", out
        assert t3x.include_t3 is True
    with TeamGitService(config_path=team_home / "config.toml", env_secrets={}) as plain, from_t3(plain) as s:
        assert s.list_projects(include_t3=True).data["total_count"] >= 1


def test_A_server_mjs_passes_the_opt_in_on_every_cli_call():
    text = (ROOT / "t3x-team-share" / "server.mjs").read_text(encoding="utf-8")
    assert '["--json", "--include-t3", ...args]' in text
    assert "include_t3=True" not in (ROOT / "src" / "team_git" / "mcp_server.py").read_text(encoding="utf-8")


def test_A_docs_describe_the_flag_and_the_error_code():
    text = (ROOT / "docs" / "cli.md").read_text(encoding="utf-8")
    assert "--include-t3" in text and "t3_not_enabled" in text


# ----------------------------------------------------------------------------------------- B: --debug with --json


def test_B_debug_with_json_writes_json_lines_to_stderr_and_no_file(team_home, sandbox):
    assert initialize("alice", device_id="a1", data_dir=team_home, config_path=team_home / "config.toml").status == "ok"
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        assert cli.main(["--json", "--debug", "--config", str(team_home / "config.toml"), "projects"]) == 0
    lines = out.getvalue().strip().splitlines()
    assert len(lines) == 1 and set(json.loads(lines[0])) == {"status", "data", "error_code", "retryable", "request_id"}
    events = [json.loads(line) for line in err.getvalue().splitlines() if line.strip()]
    assert [e["phase"] for e in events] == ["start", "end"] and events[1]["status"] == "ok"
    assert all(e["command"] == "projects" and "ts" in e for e in events)
    assert str(sandbox) not in err.getvalue()
    assert not (team_home / "logs").exists()  # stderr instead of the log file in --json mode


def test_B_debug_without_json_keeps_the_private_log_file(team_home):
    assert initialize("alice", device_id="a1", data_dir=team_home, config_path=team_home / "config.toml").status == "ok"
    err = io.StringIO()
    with redirect_stdout(io.StringIO()), redirect_stderr(err):
        assert cli.main(["--debug", "--config", str(team_home / "config.toml"), "projects"]) == 0
    (log,) = (team_home / "logs").glob("debug-*.log")
    assert [json.loads(x)["phase"] for x in log.read_text(encoding="utf-8").splitlines()] == ["start", "end"]
    assert "debug log" in err.getvalue() and '"phase"' not in err.getvalue()


# ------------------------------------------------------------------------------------------- C: English output

# Chinese stays only where it is matched, never generated: search tokenization and secret/path recognition.
CJK_ALLOWED = {"search.py", "textnorm.py", "redact.py"}


def test_C_no_generated_chinese_text_in_src():
    offenders = []
    for path in sorted((ROOT / "src" / "team_git").rglob("*.py")):
        if path.name in CJK_ALLOWED:
            continue
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if CJK.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{n}")
    assert offenders == []


def test_C_bundle_headings_and_labels_are_english():
    manifest = RevisionManifest(
        project="bid",
        share_id="sh_1",
        revision_id="r_1",
        author="alice",
        device_id="laptop",
        signer_key_id="k",
        created_at="2026-01-01T00:00:00Z",
        source="claude_code",
        surfaces=["claude_cli"],
        tasks=[TaskRecord("t1", "main", origin="subagent")],
        attachments=[FileRecord("a.pdf", "a.pdf", 1, "0" * 64, 3, "application/pdf", "reference", omit_reason="size")],
    )
    streams = [
        StreamRecord("main", "main"),
        StreamRecord("s1", "sidechat", title="aside"),
        StreamRecord("k", "subagent"),
    ]
    events = {
        "main": [
            EventRecord("e1", "main", 0, "user_message", turn_id="1", text="hi"),
            EventRecord("e2", "main", 1, "assistant_final", turn_id="1", text="", flags=["inferred"]),
        ],
        "s1": [],
    }
    md = render_transcript(manifest, streams, events) + render_handoff(manifest, {"turns": {"main": 1}})
    assert not CJK.search(md), md
    for expected in (
        "# Shared conversation",
        "## Main conversation",
        "## Side chat `s1` · aside",
        "## Subtask `k`",
        "### Turn 1",
        "**User**",
        "**Assistant (final) (inferred)**",
        "_(empty)_",
        "_(no visible messages)_",
        "# Handoff · Shared conversation",
        "| Turns | main 1 · side chat 0 · subtask 0 |",
        "| `a.pdf` | v1 | reference (size) | 3 |",
        "- (untitled) · completed · subagent · status only",
        "not current instructions or authorization",
    ):
        assert expected in md, expected


def test_C_claude_compaction_notice_is_english(claude_store, workspace):
    from team_git.adapters.claude_code import ClaudeCodeAdapter
    from team_git.models import DiscoveryScope

    sid = str(uuid4())
    path = claude_store.session(sid, workspace, [Turn(1, "question", "answer")])
    last = json.loads(path.read_bytes().splitlines()[-1])
    boundary = {**{k: last[k] for k in ("sessionId", "cwd", "timestamp")}, "type": "system", "uuid": str(uuid4())}
    write_jsonl(path, [{**boundary, "subtype": "compact_boundary", "parentUuid": last["uuid"]}], append=True)
    adapter = ClaudeCodeAdapter()
    (ref,) = adapter.discover(DiscoveryScope())
    notes = [e for e in adapter.read_delta(ref, None).events if "context_compacted" in e.flags]
    assert [e.text for e in notes] == ["[context compacted]"]


def test_C_codex_notices_are_english(codex_store, workspace):
    from team_git.adapters.codex import CodexAdapter
    from team_git.models import DiscoveryScope

    sid = str(uuid4())
    path = codex_store.session(sid, workspace, [Turn(1, "question", "answer")])
    patch = "*** Begin Patch\n" + "".join(f"*** Add File: f{i}.txt\n+x\n" for i in range(7)) + "*** End Patch\n"
    ts = json.loads(path.read_bytes().splitlines()[-1])["timestamp"]
    write_jsonl(
        path,
        [
            {"timestamp": ts, "type": "compacted", "payload": {"message": "", "replacement_history": []}},
            {
                "timestamp": ts,
                "type": "response_item",
                "payload": {"type": "custom_tool_call", "name": "apply_patch", "call_id": "c1", "input": patch},
            },
        ],
        append=True,
    )
    adapter = CodexAdapter()
    (ref,) = adapter.discover(DiscoveryScope())
    texts = [e.text or "" for e in adapter.read_delta(ref, None).events]
    assert "[context compacted]" in texts
    (summary,) = [t for t in texts if t.startswith("apply_patch:")]
    assert summary.endswith("f4.txt and 2 more (7 files)") and not CJK.search(summary), summary


# ----------------------------------------------------------------------- E: TEAM.toml case / Unicode collisions


def _team(*devices: tuple[str, str]) -> dict:
    return {
        "team": {"name": "t"},
        "members": [
            {
                "uid": u,
                "did": d,
                "key_id": f"k{i}",
                "public_key": f"ssh-ed25519 AAAA{i}",
                "role": "admin" if i == 0 else "member",
            }
            for i, (u, d) in enumerate(devices)
        ],
    }


@pytest.mark.parametrize(
    "devices",
    [
        [("bob", "desktop"), ("Bob", "desktop")],
        [("bob", "desktop"), ("BOB", "laptop")],
        [("bob", "desktop"), ("bob", "Desktop")],
        [("alice", "a"), ("bob", "desktop"), ("bob", "DESKTOP")],
    ],
    ids=["uid-case", "uid-case-other-did", "did-case", "did-case-third"],
)
def test_E_registry_refuses_case_twins(devices):
    with pytest.raises(ConfigError, match=r"^device_case_collision"):
        team_registry_from_dict(_team(*devices))


def test_E_main_verification_keeps_the_stable_code():
    from team_git.git_sync.plumbing import GitSyncError, _parse_team_toml

    reg = team_registry_from_dict(_team(("alice", "a"), ("bob", "desktop")))
    twin = TeamMemberDevice("Bob", "desktop", "k9", "ssh-ed25519 AAAA9")
    with pytest.raises(GitSyncError) as exc:
        _parse_team_toml(dump_team_toml(replace(reg, members=[*reg.members, twin])).encode())
    assert exc.value.code == "device_case_collision"


@pytest.mark.parametrize("uid", ["e\u0301va", "\u00e9va"])
def test_E_registry_refuses_non_canonical_ids(uid):
    """TEAM.toml ids are ASCII, so an NFC/NFD twin can never be registered under a second spelling."""
    with pytest.raises(ConfigError):
        team_registry_from_dict(_team(("eva", "x"), (uid, "x")))


def test_E_valid_teams_still_load_and_round_trip():
    reg = team_registry_from_dict(_team(("alice", "laptop"), ("alice", "phone"), ("bob", "laptop"), ("carol", "c-1")))
    assert [(m.uid, m.did) for m in reg.members] == [
        ("alice", "laptop"),
        ("alice", "phone"),
        ("bob", "laptop"),
        ("carol", "c-1"),
    ]
    assert team_registry_from_dict(team_registry_to_dict(reg)) == reg


# ---------------------------------------------------------------------- F: Antigravity dump_schema at the source


def test_F_dump_schema_buckets_and_whitelists_at_the_source(sandbox, workspace):
    from team_git.adapters.antigravity import SCHEMA_RECORD_TYPES
    from team_git.adapters.base import COARSE_COUNT_LABELS

    app = AntigravityStore(sandbox / ".gemini" / "antigravity")
    for n in range(12):
        app.conversation(ag_cid(n), uris(workspace), title=f"title {n}")
    app.transcript(ag_cid(0), [*tool_turn(0, "q", "a", workspace), {"type": "INTERNAL_SECRET_KIND", "step_index": 9}])
    app.transcript(ag_cid(1), [user(0, "q"), planner(1, "a")])
    dump = AntigravityAdapter().dump_schema()
    (root,) = [r for r in dump["roots"] if r["code"] == "ok"]
    assert root["tables"]["conversation_summaries"]["rows"] == "10-99"
    shape = root["transcripts"]
    assert (shape["conversations"], shape["full"], shape["compact"]) == ("1-9", "1-9", "0")  # 2 brain folders
    assert set(shape["record_keys"]) <= SCHEMA_RECORD_TYPES | {"<other>"} and "<other>" in shape["record_keys"]
    assert "INTERNAL_SECRET_KIND" not in json.dumps(dump)
    for value in (shape["conversations"], shape["full"], shape["compact"]):
        assert value in COARSE_COUNT_LABELS


def test_F_probe_metadata_is_additive(sandbox, workspace):
    plain = ProbeResult("codex", "1", "healthy")
    assert plain.metadata == {} and set(asdict(plain)) >= {"adapter", "version", "health", "roots", "error"}
    app = AntigravityStore(sandbox / ".gemini" / "antigravity")
    app.conversation(ag_cid(1), uris(workspace))
    probe = AntigravityAdapter().probe()
    assert [r["surface"] for r in probe.metadata["roots"] if r["code"] == "ok"] == ["antigravity_app"]


def test_F_the_service_keeps_its_own_second_pass():
    from team_git.service import _coarse, _redact_antigravity_schema

    assert [_coarse(x) for x in (0, 5, 50, 500, 5000, "10-99", "12", None, True)] == [
        "0",
        "1-9",
        "10-99",
        "100-999",
        "1000+",
        "10-99",
        "0",
        "0",
        "0",
    ]
    raw = {
        "roots": [{"surface": "antigravity_app", "transcripts": {"conversations": 3, "record_keys": {"X_Y": ["a"]}}}]
    }
    red = _redact_antigravity_schema(raw)
    assert red["roots"][0]["transcripts"]["conversations"] == "1-9"
    assert set(red["roots"][0]["transcripts"]["record_keys"]) == {"<other>"}
