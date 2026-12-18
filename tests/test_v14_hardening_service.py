"""v1.4 hardening of the integration layer (service / CLI / MCP / demo / export / scheduler / state / config).

Every test here fails on the code before its fix. Item ids refer to the two independent v1.4 audits (wave 2: B-/H-/M-/L-,
wave 1: M-0x / L-0x).
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import stat
import subprocess
import tomllib
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fixtures import ClaudeStore, Turn, from_t3, git, stamp
from fixtures_antigravity import AntigravityStore, planner, uris, user
from fixtures_antigravity import cid as ag_cid

from team_git import cli, demo, mcp_server, scheduler
from team_git.config import ConfigError, config_from_dict, load_config, upsert_member_device
from team_git.delta import BundleView
from team_git.export_static import InboxExportError, export_feed_inbox, export_revision
from team_git.git_sync import plumbing
from team_git.models import (
    EventRecord,
    RevisionManifest,
    SourceBatch,
    SourceRef,
    StreamRecord,
    TeamMemberDevice,
    TeamRegistry,
)
from team_git.service import TeamGitService, _sqlite_schema, held, initialize, join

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


def session(
    store: ClaudeStore,
    cwd: Path,
    sid: str,
    when: datetime,
    *,
    word: str = "draft",
    turns: list[Turn] | None = None,
    forked_from: dict[str, str] | None = None,
) -> Path:
    path = store.session(sid, cwd, turns or [Turn(1, f"{word} question", f"{word} answer")], forked_from=forked_from)
    os.utime(path, (when.timestamp(), when.timestamp()))
    return path


def triaged(svc: TeamGitService, status: str | None = None) -> dict[str, dict]:
    return {i["conversation_id"]: i for i in svc.state.list_triage_items(status=status)}


def cid_of(svc: TeamGitService, native_id: str) -> str:
    (cid,) = svc.state.conversations_for_native_id(native_id)
    return cid


def run_cli(*argv: str) -> tuple[int, dict]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(["--json", *argv])
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    return code, json.loads(lines[-1])


@pytest.fixture
def solo(sandbox, remote, fake_gitleaks, claude_store):
    """Alice alone with a remote and a claude_code project ``alpha`` enabled ten days ago."""
    svc, _ = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    root = project(sandbox, "alpha")
    r = svc.register(
        "alpha", allowed_roots=[str(root)], enabled_sources=["claude_code"], enabled_at=iso(now() - timedelta(days=10))
    )
    assert r.status == "ok", r
    yield svc, root, claude_store
    svc.close()


@pytest.fixture
def team(sandbox, remote, fake_gitleaks):
    alice, init = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    yield alice, init.data["fingerprints"]["short"], remote
    alice.close()


def bob_join(sandbox: Path, repo: Path, **kwargs):
    home = home_of(sandbox, "bob")
    kwargs.setdefault("author", "bob")
    kwargs.setdefault("device_id", "laptop-b")
    return join(str(repo), config_path=home / "config.toml", **kwargs), home / "config.toml"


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


def _view(sid: str, rid: str, title: str) -> BundleView:
    m = RevisionManifest("demo-app", sid, rid, "bob", "desktop-b", "k", stamp(), title=title, summary=title,
                         streams=[StreamRecord("main", "main")])  # fmt: skip
    return BundleView(m, [EventRecord("e1", "main", 1, "user_message", text="body " + title)])


# ---------------------------------------------------------------------- B-1: history import + fork privacy contagion


def test_history_import_applies_fork_privacy_contagion(solo):
    svc, alpha, store = solo
    parent = str(uuid4())
    session(store, alpha, parent, now() - timedelta(days=40), word="parent")
    assert svc.discover_and_triage(include_history=True).data["history_items"] == 1
    pcid = cid_of(svc, parent)
    assert svc.mark_private(pcid).status == "ok"
    child, orphan = str(uuid4()), str(uuid4())
    session(store, alpha, child, now() - timedelta(days=35), word="child", forked_from={"sessionId": parent})
    session(store, alpha, orphan, now() - timedelta(days=34), word="orphan", forked_from={"sessionId": str(uuid4())})
    r = svc.discover_and_triage(include_history=True)
    assert r.status == "ok" and r.data["history_items"] == 0, r
    assert r.data["skipped_unverified_origin"] == 1 and r.data["skipped_private"] >= 1
    assert svc.state.is_private(cid_of(svc, child))  # contagion: the fork of a private session is private too
    assert triaged(svc, "pending") == {}


# --------------------------------------------------------------- H-2: nested projects, --project, every observed cwd


def test_nested_project_history_never_becomes_a_live_item(solo):
    svc, alpha, store = solo
    secret = alpha / "secret-app"
    secret.mkdir()
    reg = svc.register(
        "secret",
        allowed_roots=[str(secret)],
        enabled_sources=["claude_code"],
        enabled_at=iso(now() - timedelta(hours=1)),
    )
    assert reg.status == "ok", reg
    session(store, secret, str(uuid4()), now() - timedelta(days=2), word="secret")
    r = svc.discover_and_triage()
    assert r.data["triage_items"] == 0 and triaged(svc) == {}, r
    assert r.data["history_available"] == {"claude_code": 1}
    h = svc.discover_and_triage(include_history=True)
    assert h.data["history_items"] == 1, h
    (item,) = svc.triage_list(origin="history").data["items"]
    assert item["suggested_project"] == "secret" and item["origin"] == "history"


def test_discover_project_filter_never_processes_other_projects(solo, sandbox):
    svc, _alpha, store = solo
    gamma = project(sandbox, "gamma")
    svc.register(
        "gamma", allowed_roots=[str(gamma)], enabled_sources=["claude_code"], enabled_at=iso(now() - timedelta(hours=1))
    )
    session(store, gamma, str(uuid4()), now() - timedelta(days=2), word="gamma-history")
    r = svc.discover_and_triage(project="alpha")
    assert r.status == "ok" and r.data["triage_items"] == 0 and triaged(svc) == {}, r
    r = svc.discover_and_triage(project="gamma")
    assert r.data["triage_items"] == 0 and r.data["history_available"] == {"claude_code": 1}


def test_history_import_checks_every_cwd_of_a_session(solo, sandbox):
    svc, alpha, store = solo
    outside = project(sandbox, "elsewhere")  # not registered
    turns = [Turn(1, "inside question", "inside answer"), Turn(2, "outside question", "outside answer", cwd=outside)]
    session(store, alpha, str(uuid4()), now() - timedelta(days=30), turns=turns)
    r = svc.discover_and_triage(include_history=True)
    assert r.data["history_items"] == 0 and triaged(svc) == {}, r


# -------------------------------------------------------------------------- L-2: history counts and --limit quota


def test_history_limit_skips_decided_items(solo):
    svc, alpha, store = solo
    newer, older = str(uuid4()), str(uuid4())
    session(store, alpha, newer, now() - timedelta(days=20), word="newer")
    session(store, alpha, older, now() - timedelta(days=30), word="older")
    assert svc.discover_and_triage(include_history=True, limit=1).data["history_items"] == 1
    assert svc.dismiss_history_triage().data["dismissed"] == 1
    r = svc.discover_and_triage(include_history=True, limit=1)
    assert r.data["history_items"] == 1, r
    assert [i["conversation_id"] for i in svc.triage_list().data["items"]] == [cid_of(svc, older)]
    assert svc.discover_and_triage(include_history=True).data["history_items"] == 0  # nothing new: nothing counted


# -------------------------------------------------------------------------- H-3: zero ~/.t3 for unknown references


def test_unknown_references_never_open_t3_when_it_is_disabled(solo, monkeypatch):
    svc, *_ = solo
    real = svc.adapter

    def guard(kind: str):
        assert kind != "t3", "the T3 adapter was built although no project enables T3"
        return real(kind)

    monkeypatch.setattr(svc, "adapter", guard)
    env = svc.stage("no-such-conversation", trigger="manual", actor="user", now=True)
    assert (env.status, env.error_code) == ("error", "conversation_not_found")
    assert svc.mark_private("typo-ref").error_code == "conversation_not_found"
    out = mcp_server.TeamTools(service=svc).team_stage("bad_ref")
    assert out["status"] in ("error", "held") and out["error_code"] == "conversation_not_found"


# --------------------------------------------------------------- M-4 / M-6: store-scoped parents, weak bindings


def test_native_fork_parents_are_looked_up_in_the_same_store_only(solo):
    svc, *_ = solo
    other = SourceRef(adapter="codex", environment="local", store_id="s-other", native_id="parent-1")
    svc.state.get_or_create_conversation(
        other.source_key, adapter="codex", store_id="s-other", native_id="parent-1", surface="codex"
    )
    ref = SourceRef(
        adapter="claude_code",
        environment="local",
        store_id="s-mine",
        native_id="child-1",
        metadata={"forked_from_session_id": "parent-1"},
    )
    cid = svc._bind_ref(ref)
    assert svc._fork_parent_owners(ref, "parent-1", cid) == []
    assert svc._fork_parent_gate(ref, cid) == "unknown"
    batch = SourceBatch(ref=ref, forked_from_native={"native_id": "parent-1"})
    assert svc._contagion(cid, None, [batch]).has_unverified_origin
    # Antigravity keeps its lineage on the ref: an unknown parent there is unverified as well.
    agref = SourceRef(
        adapter="antigravity",
        environment="local",
        store_id="s-ag",
        native_id="kid",
        metadata={"parent_native_id": "missing-parent"},
    )
    kid = svc._bind_ref(agref)
    assert svc._contagion(kid, None, [SourceBatch(ref=agref)]).has_unverified_origin


def test_weak_t3_bindings_are_never_bound_eagerly(solo):
    svc, *_ = solo

    class FakeT3:
        def native_bindings(self, _thread_id):
            return [
                {"driver": "claudeAgent", "native_id": "n-weak", "strength": "weak"},
                {"driver": "codex", "native_id": "n-strong", "strength": "strong"},
            ]

    svc._adapters["t3"] = FakeT3()
    with from_t3(svc):  # T3 is not enabled on ``solo``: only the explicit opt-in reaches the (fake) T3 adapter
        assert [k[:1] + k[2:3] for k in svc._native_keys_for_t3("t1")] == [("codex", "n-strong")]
    assert svc._native_keys_for_t3("t1") == []  # without it T3 is never consulted


# ------------------------------------------------------------------- M-5: triage approval is recorded atomically


def test_triage_approval_is_kept_only_when_the_publish_goes_through(solo, monkeypatch):
    svc, alpha, store = solo
    session(store, alpha, str(uuid4()), now() - timedelta(minutes=5), word="fresh")
    svc.discover_and_triage()
    (cid,) = triaged(svc)
    before = svc.state.get_conversation(cid)
    bad = svc.approve_triage(cid, project_slug="alpha", turn_range="9-x")
    assert (bad.status, bad.error_code) == ("error", "invalid_turn_range")
    assert triaged(svc)[cid]["status"] == "pending"
    assert svc.state.get_conversation(cid)["binding_slug"] == before["binding_slug"]
    monkeypatch.setattr(svc, "stage", lambda *a, **k: held("gate_held"))
    r = svc.approve_triage(cid, project_slug="alpha", follow=True)
    assert r.status == "held"
    conv = svc.state.get_conversation(cid)
    assert conv["publish_mode"] == before["publish_mode"] != "follow"  # discover will not retry it on its own
    assert triaged(svc)[cid]["status"] == "pending"


def test_one_shot_approval_is_bound_to_its_project(solo):
    svc, alpha, store = solo
    session(store, alpha, str(uuid4()), now() - timedelta(minutes=5), word="once")
    svc.discover_and_triage()
    (cid,) = triaged(svc)
    env = svc.approve_triage(cid, project_slug="alpha")
    assert env.status == "published", env
    meta = svc.state.get_sync_status(f"request_meta:{env.request_id}")
    assert meta["one_shot_conversation_id"] == cid and meta["one_shot_project_slug"] == "alpha"


# ---------------------------------------------------------------------------------- H-1 / M-1 / L-1: join trust


def test_failed_first_trust_never_binds_the_device_to_the_repository(team, sandbox, tmp_path):
    _alice, short, remote = team
    empty = tmp_path / "typo.git"
    empty.mkdir()
    git(empty, "init", "--bare", "--initial-branch=main")
    r, cfg = bob_join(sandbox, empty, trust_admin=short)
    assert (r.status, r.error_code) == ("error", "team_main_missing"), r
    r, _ = bob_join(sandbox, remote, trust_admin="0000-0000-0000-0000-0000")
    assert r.error_code == "trust_mismatch"
    conf = load_config(cfg)
    assert conf.team_repo_url == ""
    bare = Path(conf.bare_repo_path or Path(conf.data_dir) / "repo.git")
    assert subprocess.run(["git", "-C", str(bare), "remote", "get-url", "origin"], capture_output=True).returncode
    with TeamGitService(config_path=cfg) as bob:
        bob.sync_pull()  # nothing to pull from: a refused repository is never trusted silently
        assert bob.state.get_trusted_tip("main") is None
    ok, _ = bob_join(sandbox, remote, trust_admin=short)
    assert ok.status == "ok" and ok.data["state"] == "pending", ok
    assert load_config(cfg).team_repo_url == str(remote)


def test_explicit_trust_admin_is_checked_even_when_main_is_pinned(team, sandbox):
    _alice, short, remote = team
    first, _ = bob_join(sandbox, remote, trust_admin=short)
    assert first.status == "ok", first
    again, _ = bob_join(sandbox, remote, trust_admin="0000-0000-0000-0000-0000")
    assert (again.status, again.error_code) == ("error", "trust_mismatch")


def test_join_status_never_pins_trust(team, sandbox):
    _alice, _short, remote = team
    bob, _ = device(sandbox, "bob", "laptop-b", remote)  # legacy init with the URL, main never trusted
    git(bob.bare, "fetch", str(remote), "+refs/heads/main:refs/team-remote/main")
    bob.close()
    st, cfg = bob_join(sandbox, remote, status=True)
    assert st.status == "ok" and st.data["trusted"] is False, st
    with TeamGitService(config_path=cfg) as again:
        assert again.state.get_trusted_tip("main") is None


# ---------------------------------------------------------------------- H-4 / L-6 / M-2 / M-3: members commands


def test_approve_refuses_a_request_that_collides_by_case(team, sandbox):
    alice, short, remote = team
    r, _ = bob_join(sandbox, remote, trust_admin=short)
    oid = r.data["oid"]
    # Packed refs, so the case-only twin exists even on a case-insensitive filesystem.
    git(remote, "pack-refs", "--all")
    packed = remote / "packed-refs"
    lines = packed.read_text().splitlines()
    head = [ln for ln in lines if ln.startswith("#")]
    refs = sorted([ln for ln in lines if not ln.startswith("#")] + [f"{oid} refs/heads/join/Bob/laptop-b"],
                  key=lambda ln: ln.split(" ", 1)[1])  # fmt: skip
    packed.write_text("\n".join([*head, *refs]) + "\n")
    assert "refs/heads/join/Bob/laptop-b" in git(remote, "for-each-ref", "refs/heads/join")
    res = alice.approve_member("bob", "laptop-b", fingerprint=r.data["fingerprint_short"])
    assert (res.status, res.error_code) == ("error", "case_collision"), res
    assert alice.registry().find_device("bob", "laptop-b") is None


def test_team_toml_refuses_devices_that_differ_only_by_case(tmp_path):
    from team_git.security.signing import generate_ed25519_keypair

    keys = [generate_ed25519_keypair(tmp_path / f"k{i}", f"k{i}")[1] for i in range(3)]
    reg = TeamRegistry()
    upsert_member_device(reg, TeamMemberDevice("alice", "laptop-a", "k0", keys[0]))
    with pytest.raises(ConfigError, match="device_case_collision"):
        upsert_member_device(reg, TeamMemberDevice("Alice", "phone", "k1", keys[1]))
    with pytest.raises(ConfigError, match="device_case_collision"):
        upsert_member_device(reg, TeamMemberDevice("alice", "Laptop-A", "k2", keys[2]))
    assert [(m.uid, m.did) for m in reg.members] == [("alice", "laptop-a")]


def test_approval_stands_when_only_the_cleanup_fails(team, sandbox, monkeypatch):
    alice, short, remote = team
    r, _ = bob_join(sandbox, remote, trust_admin=short)

    def boom(*_a, **_k):
        raise plumbing.GitSyncError("git_missing", "git vanished")

    monkeypatch.setattr("team_git.git_sync.join.delete_remote_join_branch", boom)
    res = alice.approve_member("bob", "laptop-b", fingerprint=r.data["fingerprint_short"])
    assert res.status == "ok" and res.data["approved"] and res.data["cleanup"] == "pending", res
    assert alice.registry().find_device("bob", "laptop-b") is not None


def test_reject_reports_invalid_ids_as_a_fixed_code(team):
    alice, *_ = team
    res = alice.reject_member("a..b", "x", expected_oid="0" * 40)
    assert (res.status, res.error_code) == ("error", "invalid_id"), res


def test_revoke_finds_devices_another_admin_just_added(team, sandbox, tmp_path):
    from team_git.security.signing import generate_ed25519_keypair

    alice, _short, remote = team
    zed, _ = device(sandbox, "zed", "z1", remote)
    me = zed._own_device()
    assert alice.add_member("zed", "z1", me.key_id, me.public_key, role="admin").status == "ok"
    assert zed.sync_pull().status in ("ok", "held"), "zed pulls the team once"
    erin = generate_ed25519_keypair(tmp_path / "erin", "erin")[1]
    assert alice.add_member("erin", "e1", "erin", erin).status == "ok"  # zed has not seen this yet
    res = zed.revoke_member("erin", "e1")
    assert res.status == "ok", res
    zed.close()


def test_registry_changes_stop_when_the_remote_main_fails_verification(team, tmp_path, monkeypatch):
    from team_git.security.signing import generate_ed25519_keypair

    alice, *_ = team
    monkeypatch.setattr(
        plumbing,
        "fetch_team_refs",
        lambda *a, **k: plumbing.FetchResult(errors={plumbing.REMOTE_PREFIX + "main": "rejected"}),
    )
    erin = generate_ed25519_keypair(tmp_path / "erin", "erin")[1]
    res = alice.add_member("erin", "e1", "erin", erin)
    assert (res.status, res.error_code) == ("error", "main_unverified"), res
    assert alice.registry().find_device("erin", "e1") is None


# ------------------------------------------------------------------------------------------- H-6 / M-9: doctor


def test_dump_schema_redacts_antigravity_counts_and_record_types(ag):
    svc, root, store = ag
    c = store.conversation(ag_cid(1), uris(root), title="conversation 1")
    store.transcript(c, [user(0, "q"), planner(1, "a"), {"type": "ZZ_SECRET_VALUE", "step_index": 2}])
    d = svc.dump_schema("antigravity").data["sources"]["antigravity"]
    assert isinstance(d["roots"], list) and d["roots"], d
    assert "ZZ_SECRET_VALUE" not in json.dumps(d)
    for r in d["roots"]:
        for table in (r.get("tables") or {}).values():
            assert isinstance(table.get("rows", ""), str)
        tr = r.get("transcripts")
        if tr:
            assert all(isinstance(tr[k], str) for k in ("conversations", "full", "compact"))
            assert set(tr["record_keys"]) <= {"USER_INPUT", "PLANNER_RESPONSE", "GENERIC", "SYSTEM_MESSAGE", "<other>"}


def test_dump_schema_never_follows_database_links(tmp_path):
    real = tmp_path / "real.sqlite"
    con = sqlite3.connect(real)
    con.execute("CREATE TABLE t(x)")
    con.commit()
    con.close()
    link = tmp_path / "state_5.sqlite"
    link.symlink_to(real)
    assert _sqlite_schema(link) == {"status": "symlink_refused"}


def test_doctor_reports_uninstalled_clients_as_warnings(sandbox, remote, fake_gitleaks, monkeypatch):
    monkeypatch.delenv("ANTIGRAVITY_ROOTS", raising=False)
    svc, _ = device(sandbox, "alice", "laptop-a", remote, bootstrap=True)
    root = project(sandbox, "p")
    svc.register("p", allowed_roots=[str(root)], enabled_sources=["codex", "claude_code", "antigravity"])
    d = svc.doctor().data
    checks = {c["name"]: c for c in d["checks"]}
    for kind in ("codex", "claude_code", "antigravity"):
        assert checks[f"source:{kind}"] == {"name": f"source:{kind}", "status": "warn", "code": "not_installed"}, d
    roots = d["capabilities"]["sources"]["antigravity"]["roots"]
    assert roots and all(set(r) == {"id", "surface", "status", "code"} for r in roots)
    assert d["healthy"] is True
    svc.close()


# --------------------------------------------------------------------------------------------- CLI: H-5 M-8 L-3 L-4


def test_debug_log_never_follows_links_or_deletes_foreign_files(solo, tmp_path):
    svc, *_ = solo
    logs = svc.config_path.parent / "logs"
    logs.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    os.chmod(victim, 0o644)
    (logs / f"debug-{datetime.now(UTC):%Y-%m-%d}.log").symlink_to(victim)
    foreign = [logs / "debug-000.log", logs / "debug-2020-01-01-save.log"]
    for f in foreign:
        f.write_text("not a rotated log", encoding="utf-8")
    with redirect_stdout(io.StringIO()):  # the log file is the sink without --json
        assert cli.main(["--config", str(svc.config_path), "--debug", "projects"]) == 0
    assert victim.read_text(encoding="utf-8") == "keep" and stat.S_IMODE(victim.stat().st_mode) == 0o644
    assert all(f.exists() for f in foreign)


def test_members_add_reports_unreadable_join_files(team, tmp_path):
    alice, *_ = team
    cfg = str(alice.config_path)
    for target in (tmp_path / "missing.json", tmp_path):
        code, env = run_cli("--config", cfg, "members", "add", "--from", str(target), "--fingerprint", "x")
        assert code == 1 and env["error_code"] == "join_file_unreadable", env
    big = tmp_path / "big.json"
    big.write_bytes(b"{" + b" " * (1 << 20))
    code, env = run_cli("--config", cfg, "members", "add", "--from", str(big), "--fingerprint", "x")
    assert code == 1 and env["error_code"] not in ("internal_error", "not_initialized", "join_file_unreadable")


def test_feed_html_and_discover_have_readable_output():
    from team_git.models import ResponseEnvelope

    env = ResponseEnvelope(status="ok", data={"index_path": "/x/index.html", "items": 3, "excluded_withdrawn": 1})
    assert cli._render("feed", None, env) == ["  inbox: /x/index.html", "  items: 3 (withdrawn excluded: 1)"]
    env = ResponseEnvelope(
        status="ok",
        data={"triage_items": 0, "queued": 0, "history_available": {"codex": 2}, "history_available_total": 2},
    )
    text = "\n".join(cli._render("discover", None, env) or [])
    assert "team-git discover --include-history" in text and "codex: 2" in text


def test_interactive_fingerprint_answers_accept_every_spelling(monkeypatch):
    short = "AB0D-EFGH-JK1M-NPQR-ST0V"
    fps = {"fingerprint": "SHA256:abc", "fingerprint_short": short}
    for answer in ("SHA256:abc", short, "ab0defghjk1mnpqrst0v", "stov", "ST0V", "abOd-efgh-jkIm-npqr-stOv"):
        monkeypatch.setattr(cli, "_ask", lambda _p, a=answer: a)
        assert cli._confirm_fingerprint(fps), answer
    for answer in ("", "ST0", "AB0D", "SHA256:abd"):
        monkeypatch.setattr(cli, "_ask", lambda _p, a=answer: a)
        assert not cli._confirm_fingerprint(fps), answer


# ------------------------------------------------------------------------------------------- MCP: L-7


def test_mcp_fork_never_uses_a_shared_services_launcher(solo, monkeypatch):
    svc, *_ = solo
    svc.launcher = object()
    seen: dict = {}

    class Res:
        status, error_code, readonly_degraded, t3_thread_id = "error", "stop", False, None

        def to_dict(self):
            return {}

    def fake(**kw):
        seen.update(kw)
        return Res()

    monkeypatch.setattr("team_git.service.prepare_or_launch_fork", fake)
    cat = {"withdrawn": False, "revision_id": "r1", "branch": "b", "commit_oid": "c" * 40, "is_own": True}
    monkeypatch.setattr(svc.state, "get_catalog", lambda *a, **k: cat)
    monkeypatch.setattr(svc.state, "is_withdrawn", lambda *a, **k: False)
    view = SimpleNamespace(manifest=SimpleNamespace(kind="relay", code_ref=None, project="alpha"))
    monkeypatch.setattr(svc, "_load_revision", lambda _cat: (view, {}, {}))
    mcp_server.TeamTools(service=svc).team_fork("s1")
    assert "launcher" in seen and seen["launcher"] is None


# ------------------------------------------------------------------------------------------ L-5: managed roots


def test_tracker_ignores_antigravity_roots_the_adapter_rejected(ag):
    svc, _root, store = ag
    svc.config.antigravity_roots = [str(store.root), "relative/ag-root"]
    svc._adapters.pop("antigravity", None)
    tracker = svc._tracker("c_none", None)
    assert tracker.antigravity_roots and all(os.path.isabs(r) for r in tracker.antigravity_roots)


# --------------------------------------------------------------------------------------------- demo: B-2 / M-7


def test_demo_forks_root_is_written_as_valid_toml(tmp_path):
    box = demo._Sandbox(tmp_path / 'odd\\dir "quoted"', None)
    actor = tmp_path / "actor"
    (actor / ".team-git").mkdir(parents=True)
    cfg = actor / ".team-git" / "config.toml"
    cfg.write_text('author = "a"\nforks_root = "/somewhere"\n', encoding="utf-8")
    box.set_forks_root(actor)
    assert tomllib.loads(cfg.read_text(encoding="utf-8"))["forks_root"] == str(box.forks)


def test_demo_cleanup_stays_inside_the_sandbox(sandbox, monkeypatch, tmp_path):
    marked = sandbox / "team-git-demo-abcdef"
    marked.mkdir()
    (marked / demo.MARKER).symlink_to(tmp_path / "elsewhere")
    assert not demo._is_marked(marked)  # a linked marker never counts
    calls: list[str] = []
    monkeypatch.setattr(demo.os, "chmod", lambda p, _m: calls.append(os.path.abspath(p)))
    monkeypatch.setattr(demo.shutil, "rmtree", lambda p, onexc=None: onexc(os.rmdir, str(p), OSError("busy")))
    demo._remove(marked)
    assert os.path.abspath(sandbox) not in calls


def test_demo_removes_a_half_created_sandbox_and_rejects_file_dirs(sandbox, monkeypatch):
    monkeypatch.setattr(demo, "_prerequisites", lambda: None)
    not_a_dir = sandbox / "demo-target.txt"
    not_a_dir.write_text("x", encoding="utf-8")
    assert demo.run_demo(directory=not_a_dir).error_code == "demo_dir_invalid"

    def interrupted(*_a, **_k):
        raise KeyboardInterrupt

    monkeypatch.setattr(demo.subprocess, "run", interrupted)
    with pytest.raises(KeyboardInterrupt):
        demo.run_demo()
    assert not list(sandbox.glob("team-git-demo-*"))


# ------------------------------------------------------------------------------- wave 1 M-03: static exports


def test_inbox_export_refuses_a_linked_marker(sandbox):
    victim = sandbox / "Documents" / "important"
    victim.mkdir(parents=True)
    (victim / "keep.txt").write_text("mine", encoding="utf-8")
    (victim / ".team-git-inbox").symlink_to(victim / "keep.txt")
    with pytest.raises(InboxExportError) as exc:
        export_feed_inbox([], {}, victim)
    assert exc.value.code == "inbox_dir_not_managed"
    assert (victim / "keep.txt").read_text(encoding="utf-8") == "mine"


def test_inbox_pages_never_overwrite_each_other(sandbox):
    out = sandbox / "TeamShare" / "exports" / "inbox"
    items = [
        {"share_id": "a-b", "revision_id": "c", "title": "first", "author": "bob", "device_id": "d"},
        {"share_id": "a", "revision_id": "b-c", "title": "second", "author": "bob", "device_id": "d"},
        {"share_id": "s9", "revision_id": "r9", "title": "dup-1", "author": "bob", "device_id": "d1"},
        {"share_id": "s9", "revision_id": "r9", "title": "dup-2", "author": "eve", "device_id": "d2"},
    ]
    views = {
        ("a-b", "c"): _view("a-b", "c", "first"),
        ("a", "b-c"): _view("a", "b-c", "second"),
        ("s9", "r9"): _view("s9", "r9", "dup"),
    }
    res = export_feed_inbox(items, views, out)
    assert len(res["pages"]) == 1, res
    page = (out / "revisions" / "a-b-c.html").read_text(encoding="utf-8")
    assert "first" in page and "second" not in page
    assert not (out / "revisions" / "s9-r9.html").exists()  # ambiguous between two devices: no page, no link


def test_revision_export_replaces_planted_links_instead_of_following_them(tmp_path):
    out = tmp_path / "exports"
    target = out / "s1-r1"
    target.mkdir(parents=True)
    victim = tmp_path / "victim.html"
    victim.write_text("keep", encoding="utf-8")
    (target / "index.html").symlink_to(victim)
    written = export_revision(_view("s1", "r1", "plain"), {}, out, formats=("html",))
    assert victim.read_text(encoding="utf-8") == "keep"
    assert written == [target / "index.html"] and not written[0].is_symlink()
    (out / "s2-r2").symlink_to(tmp_path, target_is_directory=True)
    with pytest.raises(InboxExportError):
        export_revision(_view("s2", "r2", "plain"), {}, out, formats=("html",))


# -------------------------------------------------------------------------------- wave 1 M-06: scheduler


def test_scheduler_refuses_control_characters_and_unparseable_xml(tmp_path):
    with pytest.raises(ValueError):
        scheduler.plan(platform="windows", team_git_bin="C:\\foo\x01bar.exe", home=tmp_path)
    with pytest.raises(ValueError):
        scheduler.plan(platform="linux", team_git_bin="/opt/team\tgit", home=tmp_path)
    p = scheduler.plan(platform="windows", team_git_bin="C:\\tools\\team-git.exe", home=tmp_path)
    assert scheduler.validate(replace(p, content="<Task")) == ["xml_unparseable"]


def test_scheduler_install_replaces_links_and_checks_every_step(tmp_path, monkeypatch):
    p = scheduler.plan(platform="linux", team_git_bin="/usr/bin/team-git", home=tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("keep", encoding="utf-8")
    Path(p.target_path).parent.mkdir(parents=True)
    Path(p.target_path).symlink_to(victim)
    codes = iter([1, 0])  # daemon-reload fails, enable succeeds
    monkeypatch.setattr(
        scheduler.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=next(codes), stdout="", stderr="")
    )
    res = scheduler.install(p, dry_run=False)
    assert res["installed"] is False, res
    assert victim.read_text(encoding="utf-8") == "keep" and not Path(p.target_path).is_symlink()

    def missing(*_a, **_k):
        raise FileNotFoundError("systemctl")

    monkeypatch.setattr(scheduler.subprocess, "run", missing)
    res = scheduler.install(p, dry_run=False)
    assert res["installed"] is False and res["results"][0]["error"] == "command_not_found"


# ---------------------------------------------------------------------------------- wave 1 L-02 / L-07


def test_triage_upsert_checks_privacy_inside_its_transaction(solo, monkeypatch):
    svc, *_ = solo
    st = svc.state
    key = SourceRef(adapter="codex", environment="local", store_id="s", native_id="n").source_key
    cid = st.get_or_create_conversation(key, adapter="codex", store_id="s", native_id="n", surface="codex")
    orig = st.transaction
    fired: list[int] = []

    @contextmanager
    def tx():
        with orig() as c:
            if not fired:  # a concurrent writer marks it private just before this write lands
                fired.append(1)
                st.mark_private(cid, reason="concurrent")
            yield c

    monkeypatch.setattr(st, "transaction", tx)
    assert st.upsert_triage_item(cid, key, adapter="codex") is False
    assert not st._all("SELECT 1 FROM triage_items WHERE conversation_id=?", (cid,))


def test_config_environment_paths_expand_against_the_given_home(tmp_path):
    custom = tmp_path / "custom-home"
    environ = {
        "CLAUDE_CONFIG_DIR": "~/cc",
        "CODEX_HOME": "~/cx",
        "T3_DATA_DIR": "~/t3",
        "ANTIGRAVITY_ROOTS": "~/ag",
        "TEAM_GIT_HOME": "~/tg",
    }
    c = config_from_dict({"author": "a", "device_id": "d"}, environ, home=custom)
    assert Path(c.claude_config_dir) == custom / "cc" and Path(c.codex_home) == custom / "cx"
    assert Path(c.t3_data_dir) == custom / "t3" and Path(c.data_dir) == custom / "tg"
    assert c.antigravity_roots == [str(custom / "ag")]


def test_antigravity_adapter_receives_source_privacy_callback(ag):
    """wave1 M-04 wiring: the service hands the adapter its private-sub-agent filter."""
    svc = ag[0]
    adapter = svc.adapter("antigravity")
    assert adapter._is_private_cb is not None
    assert adapter._is_private_cb == svc.state.is_source_private
