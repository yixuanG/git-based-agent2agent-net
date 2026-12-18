"""v1.4 hardening regressions for the core modules: adapters, scope, reconcile, git_sync, signing, files, fork.

Every test names the audit finding it pins down and fails without the corresponding fix. All identities are synthetic.
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import sqlite3
import subprocess
import unicodedata
from dataclasses import replace
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fixtures import git, stamp
from fixtures_antigravity import AntigravityStore, cid, planner, qa, uris, user

from team_git import fork as fork_module
from team_git import reconcile
from team_git.adapters import base as base_module
from team_git.adapters import registry
from team_git.adapters.antigravity import (
    AntigravityAdapter,
    _visible_text,
    file_uri_to_path,
    strip_reasoning,
)
from team_git.adapters.base import (
    SourceFormatError,
    open_sqlite_readonly,
    read_sqlite_readonly,
    resolve_local_file,
)
from team_git.adapters.codex import CodexAdapter
from team_git.files.tracker import AttachmentTracker
from team_git.git_sync import join as jn
from team_git.git_sync import plumbing as pl
from team_git.git_sync.verify import main_genesis_oid, verify_main_chain
from team_git.models import (
    DiscoveryScope,
    LocalConfig,
    ProjectBinding,
    RawAttachmentRef,
    RawEvent,
    RawStream,
    SourceBatch,
    SourceRef,
    TeamMemberDevice,
    TeamRegistry,
)
from team_git.reconcile import reconcile_batches
from team_git.scope import cwd_inside_project, is_absolute_location, location_inside, resolve_scope
from team_git.security import join_signing as js
from team_git.security import signing
from team_git.state import StateDB

needs_symlinks = pytest.mark.skipif(os.name == "nt", reason="needs unprivileged symlinks")


@pytest.fixture
def app(sandbox: Path) -> AntigravityStore:
    return AntigravityStore(sandbox / ".gemini" / "antigravity")


@pytest.fixture
def repo(sandbox: Path) -> Path:
    path = sandbox / "projects" / "demo-app"
    path.mkdir(parents=True)
    return path


def read(adapter: AntigravityAdapter, conversation: str) -> SourceBatch:
    ref = next(r for r in adapter.discover(DiscoveryScope(include_unattributed=True)) if r.native_id == conversation)
    return adapter.read_delta(ref, None)


# ============================================================================================ wave1 B-01: reasoning


def test_b01_flagged_reasoning_parts_are_dropped_with_their_text():
    content = [
        {"text": "SECRET_FLAG_THOUGHT", "thought": True},
        {"type": "text", "thought": True, "text": "SECRET_TYPED_THOUGHT"},
        {"type": "text", "isThinking": True, "text": "SECRET_IS_THINKING"},
        {"type": "text", "is_thought": "true", "text": "SECRET_STRING_FLAG"},
        {"channel": "analysis", "text": "SECRET_CHANNEL"},
        {"kind": "model_thought", "text": "SECRET_KIND"},
        {"type": "REDACTED_THINKING", "text": "SECRET_UPPER_TYPE"},
        {"role": "reasoning", "text": "SECRET_ROLE"},
        {"type": "text", "text": "Visible answer"},
        {"type": "text", "thought": False, "text": "Also visible"},
    ]
    stripped = strip_reasoning({"content": content})
    assert _visible_text(stripped["content"]) == "Visible answer\nAlso visible"
    assert "SECRET" not in repr(stripped)
    # a single part that is reasoning leaves nothing behind either
    assert strip_reasoning({"content": {"text": "SECRET_ONLY", "thought": True}}) == {"content": None}


@pytest.mark.parametrize(
    "key",
    ["is_thinking", "isThinking", "planner_thinking", "model_thought", "internal_reasoning", "raw_thinking", "CoT"],
)
def test_b01_reasoning_keys_are_matched_anywhere_in_the_name(key):
    assert strip_reasoning({key: "SECRET", "nested": [{key: "SECRET", "kept": 1}], "content": "ok"}) == {
        "nested": [{"kept": 1}],
        "content": "ok",
    }


def test_b01_a_record_that_is_reasoning_as_a_whole_is_skipped_not_fatal(app, repo):
    app.conversation(cid(1), uris(repo))
    records = [
        user(1, "question one"),
        {"step_index": 2, "type": "THINKING", "content": "SECRET_TOP_LEVEL_THINKING"},
        {"step_index": 3, "type": "REASONING", "content": "SECRET_TOP_LEVEL_REASONING"},
        planner(
            4,
            thinking=False,
            content=[{"text": "SECRET_GEMINI_THOUGHT", "thought": True}, {"type": "text", "text": "answer one"}],
        ),
    ]
    app.transcript(cid(1), records)
    batch = read(AntigravityAdapter(), cid(1))  # used to die with AttributeError on the THINKING record
    texts = [e.text for e in batch.events]
    assert texts == ["question one", "answer one"]
    assert "SECRET" not in repr(batch.events) and "SECRET" not in repr(batch.parse_warnings)
    assert "reasoning_record_dropped:2" in batch.parse_warnings


# ======================================================================================= wave1 L-01: control chars


@pytest.mark.parametrize(
    "uri",
    [
        "\nfile:///work/app",
        "file:///work/app\n",
        "file:///work/app\r",
        "\tfile:///work/app",
        "file:///work/app\x1f",
        "file:///work/a\x7fpp",
        "file:///work/a\x85pp",
        "file:///work/a%7Fpp",
        "file:///work/a%C2%85pp",
        "file:///work/a%0App",
    ],
)
def test_l01_control_characters_are_refused_before_anything_is_trimmed(uri):
    assert file_uri_to_path(uri) == (None, "control_character")


def test_l01_plain_spaces_around_a_uri_are_still_tolerated():
    assert file_uri_to_path("  file:///work/app ") == ("/work/app", "")


# ==================================================================================== wave1 H-01: symlink escapes


def config_for(sandbox: Path, *projects: ProjectBinding) -> LocalConfig:
    return LocalConfig("alice", "laptop-a", sandbox / ".team-git", projects=list(projects))


def binding(slug: str, root: Path, source: str = "claude_code") -> ProjectBinding:
    return ProjectBinding(slug, allowed_roots=[str(root)], enabled_sources=[source], enabled_at="2026-01-01T00:00:00Z")


@needs_symlinks
def test_h01_a_link_inside_a_project_that_leaves_it_is_not_the_project(sandbox, repo):
    private = sandbox / "private-client"
    private.mkdir()
    (repo / "escape").symlink_to(private, target_is_directory=True)
    (repo / "pkg").mkdir()
    (repo / "inner").symlink_to(repo / "pkg", target_is_directory=True)
    project = binding("demo-app", repo)
    cfg = config_for(sandbox, project)
    escaped = str(repo / "escape")

    def decide(**kw):
        return resolve_scope(cfg, adapter="claude_code", follow_approved=True, created_at="2026-06-01T00:00:00Z", **kw)

    assert decide(cwds=[str(repo)]).verdict == "allow"
    assert decide(cwds=[str(repo / "inner")]).verdict == "allow"  # a link that stays inside is fine
    for kw in ({"cwds": [escaped]}, {"workspace_paths": [escaped]}, {"cwds": [str(repo), escaped]}):
        decision = decide(**kw)
        assert decision.verdict != "allow", kw
    assert decide(cwds=[escaped]).project_slug is None and decide(cwds=[escaped]).reason == "unattributed"
    assert decide(cwds=[str(repo), escaped]).reason == "mid_session_cwd_escape"
    assert not cwd_inside_project(project, escaped) and cwd_inside_project(project, str(repo / "inner"))
    assert not location_inside(escaped, [str(repo).casefold()])

    # a project root that is itself reached through a link still matches (the root side keeps both keys)
    linked_root = sandbox / "projects" / "alias"
    linked_root.symlink_to(repo, target_is_directory=True)
    aliased = config_for(sandbox, binding("demo-app", linked_root))
    for cwd in (str(repo / "pkg"), str(linked_root / "pkg")):
        got = resolve_scope(
            aliased, adapter="claude_code", cwds=[cwd], follow_approved=True, created_at="2026-06-01T00:00:00Z"
        )
        assert got.verdict == "allow", cwd


def test_h01_a_relative_path_never_matches_an_absolute_root(sandbox, repo):
    project = binding("demo-app", repo)
    cfg = config_for(sandbox, project)
    relative = str(repo).lstrip("/\\")
    if os.name == "nt":
        relative = relative.split(":", 1)[-1].lstrip("/\\")
    assert not is_absolute_location(relative) and is_absolute_location(str(repo)) and is_absolute_location("~/x")
    assert not is_absolute_location("C:app") and is_absolute_location("C:/app") and is_absolute_location("\\\\srv\\s")
    assert not cwd_inside_project(project, relative)
    decision = resolve_scope(
        cfg, adapter="claude_code", cwds=[relative], follow_approved=True, created_at="2026-06-01T00:00:00Z"
    )
    assert (decision.verdict, decision.reason, decision.project_slug) == ("review", "unattributed", None)


@needs_symlinks
def test_h01_antigravity_attribution_and_lineage_resolve_links(sandbox, app, repo):
    private = sandbox / "private-client"
    private.mkdir()
    (repo / "escape").symlink_to(private, target_is_directory=True)
    app.conversation(cid(1), uris(repo))
    app.conversation(cid(2), uris(repo / "escape"))
    app.conversation(cid(3), uris(repo / "escape"), parent=cid(1), parent_edge=cid(1))
    refs = {
        r.native_id: r
        for r in AntigravityAdapter().discover(DiscoveryScope(allowed_roots=[str(repo)], include_unattributed=True))
    }
    assert refs[cid(1)].metadata["attributed"]
    assert not refs[cid(2)].metadata["attributed"] and refs[cid(2)].metadata["matched_root"] is None
    # the child works somewhere else: it is not folded into the parent, it shows up on its own, unverified
    assert refs[cid(3)].metadata["lineage_code"] == "parent_cross_project"
    assert refs[cid(3)].metadata["has_unverified_origin"] is True


# ================================================================================== wave1 H-02: read-only SQLite


def live_wal(sandbox: Path, repo: Path) -> tuple[AntigravityStore, sqlite3.Connection]:
    store = AntigravityStore(sandbox / "live", journal="WAL")
    writer = store.connect()
    writer.execute("PRAGMA wal_autocheckpoint=0")
    store.conversation(cid(1), uris(repo), db=writer)
    writer.commit()
    assert Path(f"{store.db}-wal").stat().st_size > 0 and Path(f"{store.db}-shm").stat().st_size >= 32768
    return store, writer


def test_h02_every_statement_of_one_read_sees_the_same_snapshot(sandbox, repo):
    store, writer = live_wal(sandbox, repo)
    try:
        with open_sqlite_readonly(store.db) as conn:
            first = conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0]
            store.conversation(cid(2), uris(repo), db=writer)
            writer.commit()  # a client commits between two statements of the reader
            second = conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0]
        assert (first, second) == (1, 1)
        with open_sqlite_readonly(store.db) as conn:
            assert conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0] == 2
    finally:
        writer.close()


@pytest.mark.parametrize("shm", [b"", b"garbage", bytes(32768)], ids=["empty", "truncated", "zeroed"])
def test_h02_an_unusable_wal_index_is_never_rebuilt_in_the_clients_directory(sandbox, repo, shm, monkeypatch):
    store, writer = live_wal(sandbox, repo)
    try:
        copy = sandbox / "copy"
        copy.mkdir()
        for name in (store.db.name, store.db.name + "-wal"):
            shutil.copy2(store.root / name, copy / name)
    finally:
        writer.close()
    index = copy / (store.db.name + "-shm")
    index.write_bytes(shm)
    opened: list[str] = []
    real = sqlite3.connect
    monkeypatch.setattr(base_module.sqlite3, "connect", lambda *a, **k: opened.append(a[0]) or real(*a, **k))
    with pytest.raises(SourceFormatError, match="^pending_wal_unreadable$"):
        with open_sqlite_readonly(copy / store.db.name):
            pass
    assert not opened and index.read_bytes() == shm  # SQLite never got the chance to write the index
    assert sorted(p.name for p in copy.iterdir()) == sorted([store.db.name, store.db.name + "-wal", index.name])


def test_h02_an_index_from_another_wal_is_refused_too(sandbox, repo):
    store, writer = live_wal(sandbox, repo)
    other, other_writer = (AntigravityStore(sandbox / "other", journal="WAL"), None)
    try:
        other_writer = other.connect()
        other_writer.execute("PRAGMA wal_autocheckpoint=0")
        other.conversation(cid(9), uris(repo), db=other_writer)
        other_writer.commit()
        copy = sandbox / "copy"
        copy.mkdir()
        shutil.copy2(store.db, copy / store.db.name)
        shutil.copy2(f"{store.db}-wal", copy / (store.db.name + "-wal"))
        shutil.copy2(f"{other.db}-shm", copy / (store.db.name + "-shm"))  # valid, but indexes other frames
        before = (copy / (store.db.name + "-shm")).read_bytes()
        with pytest.raises(SourceFormatError, match="^pending_wal_unreadable$"):
            with open_sqlite_readonly(copy / store.db.name):
                pass
        assert (copy / (store.db.name + "-shm")).read_bytes() == before
    finally:
        writer.close()
        if other_writer is not None:
            other_writer.close()


def test_h02_an_index_without_its_wal_is_busy_not_immutable(sandbox, app, repo):
    app.conversation(cid(1), uris(repo))
    Path(f"{app.db}-shm").write_bytes(bytes(32768))
    with pytest.raises(SourceFormatError, match="^source_busy$"):
        with open_sqlite_readonly(app.db):
            pass
    assert Path(f"{app.db}-shm").read_bytes() == bytes(32768) and not Path(f"{app.db}-wal").exists()


@needs_symlinks
def test_h02_a_linked_database_is_read_with_the_sidecars_of_its_target(sandbox, repo):
    store, writer = live_wal(sandbox, repo)
    try:
        elsewhere = sandbox / "elsewhere"
        elsewhere.mkdir()
        link = elsewhere / store.db.name
        link.symlink_to(store.db)

        def count(conn):
            return conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0]

        # The row only exists in the WAL next to the real file. Looking for ``<link>-wal`` finds nothing and would
        # choose immutable=1, which silently misses it.
        assert read_sqlite_readonly(link, count) == 1
        assert sorted(p.name for p in elsewhere.iterdir()) == [store.db.name]
    finally:
        writer.close()


def test_h02_an_error_caused_by_a_concurrent_write_is_retried(app, repo):
    app.conversation(cid(1), uris(repo))
    calls: list[int] = []

    def reader(conn):
        calls.append(1)
        if len(calls) == 1:  # the file changes underneath an immutable read, and SQLite stumbles over it
            st = app.db.stat()
            os.utime(app.db, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            raise sqlite3.DatabaseError("database disk image is malformed")
        return conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0]

    assert read_sqlite_readonly(app.db, reader) == 1 and len(calls) == 2

    def broken(conn):
        raise sqlite3.DatabaseError("really broken")  # nothing changed: the error is the reader's own

    with pytest.raises(sqlite3.DatabaseError, match="really broken"):
        read_sqlite_readonly(app.db, broken)


def test_h02_a_changed_sidecar_counts_even_when_its_size_stays_the_same(app, repo):
    app.conversation(cid(1), uris(repo))
    journal = Path(f"{app.db}-journal")
    journal.write_bytes(b"")  # rollback mode: an empty journal is left to SQLite (mode=ro), no immutable check
    journal.unlink()
    wal = Path(f"{app.db}-wal")
    wal.write_bytes(b"")
    calls: list[int] = []

    def reader(conn):
        calls.append(1)
        if len(calls) == 1:
            st = wal.stat()
            os.utime(wal, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))  # same size, another moment
        return 1

    assert read_sqlite_readonly(app.db, reader) == 1 and len(calls) == 2


def test_h02_codex_state_is_read_with_the_retrying_reader(sandbox, monkeypatch):
    home = sandbox / ".codex"
    db = sqlite3.connect(home / "state_5.sqlite")
    db.executescript(
        "CREATE TABLE threads (id TEXT, rollout_path TEXT, source TEXT);"
        "CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT);"
        "INSERT INTO threads VALUES ('t-1', '', 'cli');"
    )
    db.commit()
    db.close()
    real = base_module._sqlite_snapshot
    calls: list[int] = []

    def flaky(path):
        calls.append(1)
        main, sides = real(path)
        if len(calls) == 2:  # the closing comparison of the first attempt sees a changed file
            main = (main[0], main[1], main[2], main[3] + 1)
        return main, sides

    monkeypatch.setattr(base_module, "_sqlite_snapshot", flaky)
    adapter = CodexAdapter(home)
    state = adapter._load_state()
    assert state.available and list(state.threads) == ["t-1"] and len(calls) == 4  # two full attempts
    calls.clear()
    monkeypatch.setattr(base_module, "_sqlite_snapshot", real)
    assert adapter._check_state_schema() == (True, "")


# ====================================================================================== wave1 H-03: reconciliation

SECRET = b"local-only-qa-alignment-material"
NATIVE = cid(1)


@pytest.fixture
def state(team_home):
    with StateDB(team_home / "state.sqlite") as db:
        yield db


def merge(db, *batches):
    return reconcile_batches(list(batches), state=db, conversation_id=db.create_conversation(), hmac_secret=SECRET)


def synthetic(adapter, numbers, *, store="a" * 16, bind=None, native_id=NATIVE):
    root = "local-thread" if adapter == "t3" else "main"
    ref = SourceRef(
        adapter, "local", "t3-store" if adapter == "t3" else store, "local-thread" if adapter == "t3" else native_id
    )
    batch = SourceBatch(ref, streams=[RawStream(root, "main")], surface=adapter)
    if adapter == "t3":
        batch.provider_bindings = [dict(kind="provider_thread", driver="antigravity", native_id=NATIVE, **(bind or {}))]
    for position, n in enumerate(numbers, 1):
        for role, text in [("user_message", f"question {n}"), ("assistant_final", f"answer {n}")]:
            batch.events.append(
                RawEvent(
                    f"{adapter}-{position}-{role}",
                    root,
                    len(batch.events),
                    role,
                    turn_key=f"{adapter}-{position}",
                    text=text,
                    created_at=stamp(position),
                )
            )
    return batch


def test_h03_two_stores_are_never_merged_through_a_t3_projection(state):
    t3 = synthetic("t3", [1, 2], bind={"strength": "weak"})
    one = synthetic("antigravity", [1, 2], store="a" * 16)
    two = synthetic("antigravity", [1, 2], store="b" * 16)
    assert merge(state, t3, one)["status"] == "merged"  # each of them alone has the evidence ...
    assert merge(state, t3, two)["status"] == "merged"
    result = merge(state, t3, one, two)  # ... together they are two stores in one conversation
    assert result["status"] == "held" and "different" in result["reason"] and not result["events"]
    other_session = synthetic("antigravity", [1, 2], store="b" * 16, native_id=cid(2))
    assert merge(state, t3, one, other_session)["status"] == "held"
    # the same rule for a harness whose bindings are ordinary: equal ids from two configuration roots
    t3_claude = synthetic("t3", [1, 2])
    t3_claude.provider_bindings[0]["driver"] = "claude"
    claude_a = replace(one, ref=replace(one.ref, adapter="claude_code"))
    claude_b = replace(two, ref=replace(two.ref, adapter="claude_code"))
    assert merge(state, t3_claude, claude_a, claude_b)["status"] == "held"


def test_h03_an_empty_side_is_no_evidence_for_an_unbound_source(state):
    native = synthetic("antigravity", [1, 2])
    empty_t3 = synthetic("t3", [], bind={"strength": "weak"})
    result = merge(state, empty_t3, native)  # used to hand all four messages to the empty T3 thread
    assert result["status"] == "held" and not result["events"]

    t3 = synthetic("t3", [1, 2], bind={"strength": "weak"})
    silent = synthetic("antigravity", [])
    silent.attachments.append(RawAttachmentRef("artifact:x:plan.md", "plan.md", local_path="/x/plan.md"))
    result = merge(state, t3, silent)  # nothing to align: its artifacts are not attached to the T3 thread either
    assert result["status"] == "held" and not result["attachments"]

    # a verified binding needs no content evidence, exactly as before
    verified = {"strength": "strong", "store_id": "a" * 16, "native_environment": "local"}
    assert merge(state, synthetic("t3", [], bind=verified), native)["status"] == "merged"
    assert reconcile.MIN_WEAK_TURNS == 2


# ================================================================================== wave1 H-04 / wave2 H-4: joins


@pytest.fixture
def team(git_team):
    alice, bob = git_team.members
    for member in git_team.members:
        pl.init_bare_repo(member.repo, str(git_team.remote))
    reg = TeamRegistry(members=[TeamMemberDevice("alice", "mac", "alice-mac", alice.public_key, role="admin")])
    tip = pl.init_or_update_team_toml(alice.repo, reg, signing_key_path=alice.key)
    assert pl.push_main_branch(alice.repo)["ok"]
    assert main_genesis_oid(alice.repo, tip) == tip
    return git_team, tip, reg


def request(member, genesis, *, uid=None, did=None):
    return jn.create_join_commit(
        member.repo,
        uid=uid or member.uid,
        did=did or member.did,
        key_id=f"{member.uid}-{member.did}",
        public_key=member.public_key,
        private_key_path=member.key,
        genesis_oid=genesis,
    )


def pending(member, genesis, **kw):
    result = jn.fetch_and_verify_join_requests(member.repo, expected_genesis_oid=genesis, **kw)
    assert result["ok"], result
    return {r["ref"]: r for r in result["requests"]}


def local_refs(repo_path, prefix):
    out = git(repo_path, "for-each-ref", "--format=%(refname)", prefix)
    return set(out.splitlines())


def plant_collision(git_team, bob, genesis, spelled="Bob"):
    """A second join branch that differs from ``join/bob/win`` only by case, kept apart in packed-refs."""
    upper, _ = request(bob, genesis, uid=spelled)
    git(bob.repo, "push", "--quiet", "origin", f"{upper}:refs/heads/tmp-upper")
    git(git_team.remote, "pack-refs", "--all")
    packed = git_team.remote / "packed-refs"
    packed.write_text(packed.read_text().replace("refs/heads/tmp-upper", f"refs/heads/join/{spelled}/win"))
    return f"refs/heads/join/{spelled}/win"


def test_h04_looking_at_one_request_still_sees_its_case_twin(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    assert jn.push_join_request(bob.repo, uid="bob", did="win", commit_oid=oid)["ok"]
    assert pending(alice, genesis, only=("bob", "win"))["refs/heads/join/bob/win"]["ok"]
    twin = plant_collision(team[0], bob, genesis)
    for only, ref in ((("bob", "win"), "refs/heads/join/bob/win"), (("Bob", "win"), twin)):
        got = pending(alice, genesis, only=only)  # what ``members approve <uid>/<did>`` asks
        assert list(got) == [ref]
        assert (got[ref]["ok"], got[ref]["code"], got[ref]["payload"]) == (False, "case_collision", None)


def test_h04_the_limit_cannot_push_the_twin_out_of_sight(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    assert jn.push_join_request(bob.repo, uid="bob", did="win", commit_oid=oid)["ok"]
    twin = plant_collision(team[0], bob, genesis)
    got = pending(alice, genesis, limit=1)  # ``Bob`` sorts first; ``bob`` is beyond the limit
    assert list(got) == [twin] and got[twin]["code"] == "case_collision"


def test_h04_a_cached_request_does_not_come_back_once_it_collides(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    assert jn.push_join_request(bob.repo, uid="bob", did="win", commit_oid=oid)["ok"]
    assert pending(alice, genesis)["refs/heads/join/bob/win"]["ok"]
    assert local_refs(alice.repo, "refs/team-join/") == {"refs/team-join/bob/win"}
    plant_collision(team[0], bob, genesis)
    assert {r["code"] for r in pending(alice, genesis).values()} == {"case_collision"}
    assert local_refs(alice.repo, "refs/team-join/") == set()
    assert pending(alice, genesis, fetch=False) == {}  # ``--no-fetch`` has nothing left to call valid
    assert pending(alice, genesis, fetch=False, only=("bob", "win")) == {}


# ========================================================================= wave1 M-05 / H-04(4): registry on main


def candidate(member, parent, reg):
    tree = pl._write_tree(member.repo, parent, {pl.TEAM_TOML: pl._dump_team_toml(reg)})
    return pl._create_commit(
        member.repo,
        tree,
        parent,
        "team: update TEAM.toml\n",
        name=member.uid,
        email="qa@example.invalid",
        when=None,
        signing_key_path=member.key,
    )


def verify(member, tip, trusted):
    return verify_main_chain(member.repo, candidate_oid=tip, trusted_tip_oid=trusted)


def test_m05_main_never_rotates_removes_or_revives_a_device(team):
    (alice, bob), genesis, reg = team[0].members, team[1], team[2]
    admin = reg.members[0]
    bob_device = TeamMemberDevice("bob", "win", "bob-win", bob.public_key)
    with_bob = candidate(alice, genesis, TeamRegistry(members=[admin, bob_device]))
    assert verify(alice, with_bob, genesis)["ok"]
    other_key = signing.openssh_public_key(Ed25519PrivateKey.generate().public_key())

    def step(members, parent=with_bob):
        result = verify(alice, candidate(alice, parent, TeamRegistry(members=members)), parent)
        return result["ok"], (result["errors"] or [""])[0].split(":")[0]

    assert step([admin, replace(bob_device, public_key=other_key)]) == (False, "device_key_conflict")
    assert step([admin]) == (False, "team_toml_device_removed")
    # allowed: the same key with a comment, a role change, a revocation
    assert step([admin, replace(bob_device, public_key=bob.public_key + " bob@win")]) == (True, "")
    assert step([admin, replace(bob_device, role="admin")]) == (True, "")
    revoked = candidate(alice, with_bob, TeamRegistry(members=[admin, replace(bob_device, revoked=True)]))
    assert verify(alice, revoked, with_bob)["ok"]
    assert step([admin, bob_device], parent=revoked) == (False, "device_revoked")
    assert step([admin, replace(bob_device, revoked=True)], parent=revoked) == (True, "")
    # a removal followed by a re-add under another key is caught at its first step, wherever verification starts
    removed = candidate(alice, with_bob, TeamRegistry(members=[admin]))
    readded = candidate(
        alice, removed, TeamRegistry(members=[admin, replace(bob_device, key_id="bob-2", public_key=other_key)])
    )
    for trusted in (with_bob, genesis, None):
        result = verify(alice, readded, trusted)
        assert not result["ok"] and result["errors"][0].startswith("team_toml_device_removed"), trusted


def test_h04_main_never_gains_a_device_that_differs_only_by_case(team):
    (alice, bob), genesis, reg = team[0].members, team[1], team[2]
    admin = reg.members[0]
    bob_device = TeamMemberDevice("bob", "win", "bob-win", bob.public_key)
    revoked = candidate(alice, genesis, TeamRegistry(members=[admin, replace(bob_device, revoked=True)]))
    assert verify(alice, revoked, genesis)["ok"]
    other_key = signing.openssh_public_key(Ed25519PrivateKey.generate().public_key())
    for uid, did in (("Bob", "win"), ("bob", "WIN"), ("BOB", "other")):
        twin = TeamMemberDevice(uid, did, f"twin-{uid}-{did}", other_key)
        tip = candidate(alice, revoked, TeamRegistry(members=[admin, replace(bob_device, revoked=True), twin]))
        result = verify(alice, tip, revoked)
        assert not result["ok"] and result["errors"][0].startswith("device_case_collision"), (uid, did)
    fine = TeamMemberDevice("bob", "mac", "bob-mac", other_key)
    tip = candidate(alice, revoked, TeamRegistry(members=[admin, replace(bob_device, revoked=True), fine]))
    assert verify(alice, tip, revoked)["ok"]


# ================================================================================= wave1 M-01: offline join bundle


def git_oid(kind: str, data: bytes, algo: str = "sha1") -> str:
    digest = hashlib.new(algo, usedforsecurity=False)
    digest.update(f"{kind} {len(data)}".encode() + b"\x00" + data)
    return digest.hexdigest()


@pytest.fixture
def bundle(team):
    (_, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    data = js.export_join_bundle(bob.repo, oid)
    assert js.verify_join_bundle(data, expected_genesis_oid=genesis).ok
    return data, genesis, bob


def refused(result, code):
    assert (result.ok, result.state, result.code) == (False, "invalid", code), result
    assert result.payload is None and result.fingerprint is None


def signed_commit(unsigned: bytes, key_path: Path, header: bytes = b"gpgsig") -> bytes:
    armored = signing.sshsig_sign(unsigned, signing.load_private_key(key_path))
    head, _, body = unsigned.partition(b"\n\n")
    return head + b"\n" + header + b" " + armored.encode().replace(b"\n", b"\n ") + b"\n\n" + body


def rebundle(data: dict, raw_commit: bytes, **changes) -> dict:
    out = {**data, "commit": base64.b64encode(raw_commit).decode(), "commit_oid": git_oid("commit", raw_commit)}
    return {**out, **changes}


def test_m01_a_bundle_that_shows_another_fingerprint_is_refused(bundle):
    data, genesis, _ = bundle
    for field, value in (("fingerprint", "SHA256:" + "A" * 43), ("fingerprint_short", "0000-0000-0000-0000-0000")):
        refused(
            js.verify_join_bundle({**data, field: value}, expected_genesis_oid=genesis), "bundle_fingerprint_mismatch"
        )


def test_m01_a_commit_git_itself_would_refuse_is_refused_offline(bundle):
    data, genesis, bob = bundle
    tree_oid = git_oid("tree", base64.b64decode(data["tree"]))
    ident = b"bob <qa@example.invalid> 1797602340 +0000"
    proper = b"tree " + tree_oid.encode() + b"\nauthor " + ident + b"\ncommitter " + ident + b"\n\njoin\n"

    def check(raw_commit: bytes, **changes):
        return js.verify_join_bundle(rebundle(data, raw_commit, **changes), expected_genesis_oid=genesis)

    assert check(signed_commit(proper, bob.key)).ok  # the hand-built commit is otherwise a valid request
    headerless = b"tree " + tree_oid.encode() + b"\n\njoin\n"  # no author, no committer: properly signed all the same
    refused(check(signed_commit(headerless, bob.key)), "commit_malformed")
    no_committer = b"tree " + tree_oid.encode() + b"\nauthor " + ident + b"\n\njoin\n"
    refused(check(signed_commit(no_committer, bob.key)), "commit_malformed")
    extra = proper.replace(b"\n\n", b"\nencoding latin-1\n\n", 1)
    refused(check(signed_commit(extra, bob.key)), "commit_malformed")
    doubled = proper.replace(b"\ncommitter ", b"\nauthor " + ident + b"\ncommitter ", 1)
    refused(check(signed_commit(doubled, bob.key)), "commit_malformed")
    # In a SHA-1 repository git reads ``gpgsig-sha256`` as an ordinary header: no signature of this commit.
    refused(check(signed_commit(proper, bob.key, b"gpgsig-sha256")), "commit_malformed")
    refused(check(proper), "commit_signature_invalid")
    payload, armored = signing.split_commit_signature(signed_commit(proper, bob.key, b"gpgsig-sha256"), "0" * 40)
    assert armored is None and b"gpgsig-sha256" in payload
    assert signing.split_commit_signature(signed_commit(proper, bob.key, b"gpgsig-sha256"), "0" * 64)[1] is not None


def test_m01_a_request_in_the_other_hash_family_is_refused(bundle):
    data, genesis, bob = bundle
    assert len(genesis) == 40
    blob = data["join_json"].encode()
    tree = b"100644 join.json\x00" + bytes.fromhex(git_oid("blob", blob, "sha256"))
    ident = b"bob <qa@example.invalid> 1797602340 +0000"
    unsigned = (
        b"tree "
        + git_oid("tree", tree, "sha256").encode()
        + b"\nauthor "
        + ident
        + b"\ncommitter "
        + ident
        + b"\n\nj\n"
    )
    raw_commit = signed_commit(unsigned, bob.key)
    forged = {
        **data,
        "tree": base64.b64encode(tree).decode(),
        "commit": base64.b64encode(raw_commit).decode(),
        "commit_oid": git_oid("commit", raw_commit, "sha256"),  # 64 hex digits, bound to a 40-digit genesis
    }
    refused(js.verify_join_bundle(forged, expected_genesis_oid=genesis), "object_format_mismatch")


def test_m01_objects_must_be_canonical_base64(bundle):
    data, genesis, _ = bundle
    tree = data["tree"]
    assert tree.endswith("==")  # 17 + 20 bytes: the last symbol carries four unused bits
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    sloppy = tree[:-3] + alphabet[alphabet.index(tree[-3]) | 1] + "=="
    if sloppy == tree:
        sloppy = tree[:-3] + alphabet[alphabet.index(tree[-3]) & ~1] + "=="
    assert sloppy != tree and base64.b64decode(sloppy, validate=True) == base64.b64decode(tree)
    refused(js.verify_join_bundle({**data, "tree": sloppy}, expected_genesis_oid=genesis), "bundle_invalid")


def test_m01_sshsig_reserved_field_must_be_empty(bundle):
    _, _, bob = bundle
    key = signing.load_private_key(bob.key)
    payload = b"signed bytes"
    good = signing.sshsig_sign(payload, key)
    assert signing.sshsig_verify(payload, good, bob.public_key)
    blob = base64.b64decode("".join(good.splitlines()[1:-1]))
    reader = signing._Reader(blob)
    magic, version = reader.take(6), reader.take(4)
    signer, namespace, reserved, hash_alg, inner = (reader.string() for _ in range(5))
    assert reserved == b""
    pack = signing._pack
    tampered = magic + version + pack(signer) + pack(namespace) + pack(b"smuggled") + pack(hash_alg) + pack(inner)
    b64 = base64.b64encode(tampered).decode()
    armored = "\n".join(
        [good.splitlines()[0], *(b64[i : i + 70] for i in range(0, len(b64), 70)), good.splitlines()[-1]]
    )
    assert not signing.sshsig_verify(payload, armored, bob.public_key)


# ====================================================================================== wave1 M-02: managed artifacts


def artifact_ref(path: Path | str) -> RawAttachmentRef:
    return RawAttachmentRef("x", Path(path).name, local_path=str(path), origin="artifact")


def test_m02_tracker_takes_exactly_what_the_adapter_lists(app, repo):
    app.conversation(cid(1), uris(repo))
    store = app.brain_dir(cid(1))
    app.artifact(cid(1), "plan.md")
    (store / ".user_uploaded").mkdir()
    (store / ".user_uploaded" / "secret.txt").write_text("upload\n", "utf-8")
    (store / "state.pb").write_bytes(b"\x08\x01")
    (store / ".hidden.md").write_text("hidden\n", "utf-8")
    (store / "notes").mkdir()
    (store / "notes" / "deep.md").write_text("deep\n", "utf-8")
    tracker = AttachmentTracker(antigravity_roots=[str(app.root)])
    assert tracker.resolve(artifact_ref(store / "plan.md")).exists
    got = {
        name: tracker.resolve(artifact_ref(store / name)).error
        for name in (".user_uploaded/secret.txt", "state.pb", ".hidden.md", "notes/deep.md", "STATE.PB")
    }
    assert got == {
        ".user_uploaded/secret.txt": "artifact_internal_dir",
        "state.pb": "artifact_internal_file",
        ".hidden.md": "artifact_hidden_file",
        "notes/deep.md": "artifact_nested_path",
        "STATE.PB": "artifact_internal_file",
    }
    tracked, unresolved = tracker.track([artifact_ref(store / n) for n in ("plan.md", "state.pb", ".hidden.md")])
    assert [t.logical_path for t in tracked] == ["artifacts/plan.md"] and len(unresolved) == 2
    # the adapter never lists them in the first place
    app.transcript(cid(1), qa(1, "q", "a"))
    listed = {a.display_name for a in read(AntigravityAdapter(), cid(1)).attachments}
    assert listed == {"plan.md"}


def test_m02_a_decomposed_spelling_of_the_root_does_not_shift_the_conversation_id(sandbox):
    composed = unicodedata.normalize("NFC", "café")
    decomposed = unicodedata.normalize("NFD", "café")
    assert len(decomposed) == len(composed) + 1
    root = sandbox / composed / "antigravity"
    tracker = AttachmentTracker(antigravity_roots=[str(root)])
    spelled = sandbox / decomposed / "antigravity" / "brain" / cid(1) / "task.md"
    located, error = tracker.locate_artifact(str(spelled))
    assert error is None and located is not None
    assert located[1:] == (cid(1), "task.md")  # was ("n", "<cid>/task.md"): cut one character too early
    upper = Path(str(root).upper()) / "brain" / cid(1) / "task.md"
    if os.path.normcase("A") == "a" or os.uname().sysname == "Darwin":
        assert tracker.locate_artifact(str(upper))[0][1:] == (cid(1), "task.md")


@needs_symlinks
def test_m02_adapter_refuses_linked_store_directories_and_hidden_files(sandbox, app, repo):
    app.conversation(cid(1), uris(repo))
    plan = app.artifact(cid(1), "plan.md")
    (app.brain_dir(cid(1)) / ".hidden.md").write_text("hidden\n", "utf-8")
    outside = sandbox / "outside"
    outside.mkdir()
    (outside / "plan.md").write_text("not an artifact\n", "utf-8")
    (app.root / "brain" / cid(5)).symlink_to(outside, target_is_directory=True)
    adapter = AntigravityAdapter()
    ok = adapter.resolve_file(artifact_ref(plan))
    assert ok.exists and ok.error is None and ok.sha256 == hashlib.sha256(plan.read_bytes()).hexdigest()
    assert adapter.resolve_file(artifact_ref(app.root / "brain" / cid(5) / "plan.md")).error == "symlink"
    assert adapter.resolve_file(artifact_ref(app.brain_dir(cid(1)) / ".hidden.md")).error == "not_an_artifact"


@pytest.mark.parametrize("origin", ["file_change", "artifact"])
def test_m02_a_file_swapped_after_the_check_is_not_hashed(sandbox, app, repo, monkeypatch, origin):
    app.conversation(cid(1), uris(repo))
    target = app.artifact(cid(1), "plan.md") if origin == "artifact" else repo / "notes.md"
    target.write_text("checked content\n", "utf-8")
    real = base_module.validate_local_file_safe

    def check_then_swap(path, allowed_roots=None):
        verdict = real(path, allowed_roots)
        replacement = Path(str(path) + ".new")
        replacement.write_text("SWAPPED_IN_SECRET\n", "utf-8")
        os.replace(replacement, path)  # another inode under the checked name
        return verdict

    monkeypatch.setattr(base_module, "validate_local_file_safe", check_then_swap)
    import team_git.adapters.antigravity as antigravity_module

    monkeypatch.setattr(antigravity_module, "validate_local_file_safe", check_then_swap)
    ref = RawAttachmentRef("x", target.name, local_path=str(target), origin=origin)
    result = AntigravityAdapter().resolve_file(ref) if origin == "artifact" else resolve_local_file(ref)
    assert not result.exists and result.error == "file_swapped_during_check" and result.sha256 is None


@needs_symlinks
def test_m02_resolve_local_file_does_not_follow_a_link_put_in_place_late(sandbox, repo, monkeypatch):
    secret = sandbox / "secret.txt"
    secret.write_text("SECRET\n", "utf-8")
    target = repo / "notes.md"
    target.write_text("fine\n", "utf-8")
    real = base_module.validate_local_file_safe

    def check_then_link(path, allowed_roots=None):
        verdict = real(path, allowed_roots)
        os.unlink(path)
        os.symlink(secret, path)
        return verdict

    monkeypatch.setattr(base_module, "validate_local_file_safe", check_then_link)
    result = resolve_local_file(RawAttachmentRef("x", "notes.md", local_path=str(target), origin="file_change"))
    assert not result.exists and result.sha256 is None and result.error


# ================================================================================= wave1 M-04 / wave2 M-4: lineage


def family(app: AntigravityStore, parent_ws: Path, child_ws: Path) -> None:
    app.conversation(cid(1), uris(parent_ws), title="parent")
    app.conversation(cid(2), uris(child_ws), title="child", parent=cid(1), parent_edge=cid(1))
    app.transcript(cid(1), qa(1, "parent question", "parent answer"))
    app.transcript(cid(2), qa(1, "CHILD_QUESTION", "CHILD_ANSWER"))


def test_m04_a_private_sub_agent_is_never_read_into_its_parent(app, repo):
    family(app, repo, repo)
    plain = read(AntigravityAdapter(), cid(1))
    assert [s.kind for s in plain.streams] == ["main", "subagent"] and "CHILD_ANSWER" in repr(plain.events)

    asked: list[str] = []

    def is_private(source_key: str) -> bool:
        asked.append(source_key)
        return source_key.split(":")[3] == cid(2)

    batch = read(AntigravityAdapter(is_conversation_private=is_private), cid(1))
    child_key = SourceRef("antigravity", "local", plain.ref.store_id, cid(2)).source_key
    assert asked == [child_key]
    assert [s.kind for s in batch.streams] == ["main"] and not batch.tasks
    assert "CHILD" not in repr(batch.events) and "child" not in repr(batch.streams)
    assert "subagent_withheld:private" in batch.parse_warnings

    def broken(_source_key: str) -> bool:
        raise RuntimeError("state unavailable")

    assert [s.kind for s in read(AntigravityAdapter(is_conversation_private=broken), cid(1)).streams] == ["main"]


def test_m04_registry_hands_project_roots_and_the_privacy_callback_to_the_adapter(sandbox, repo):
    cfg = config_for(sandbox, binding("demo-app", repo, "antigravity"), binding("other", sandbox / "x", "codex"))

    def callback(_key: str) -> bool:
        return True

    adapter = registry.build_adapter("antigravity", cfg, is_source_private=callback)
    assert adapter._project_roots == [str(repo)] and adapter._is_private("anything") is True
    assert registry.build_adapter("antigravity", cfg)._is_private("anything") is False


def test_m04_a_sub_agent_of_a_nested_project_is_another_project(sandbox, app):
    mono = sandbox / "projects" / "mono"
    nested = mono / "sub"
    nested.mkdir(parents=True)
    (mono / "pkg").mkdir()
    family(app, mono, nested)
    app.conversation(cid(3), uris(mono / "pkg"), title="same project", parent=cid(1), parent_edge=cid(1))
    app.transcript(cid(3), qa(1, "SIBLING_QUESTION", "SIBLING_ANSWER"))
    roots = [str(mono), str(nested)]

    adapter = AntigravityAdapter(project_roots=roots)
    refs = {r.native_id: r for r in adapter.discover(DiscoveryScope(allowed_roots=roots, include_unattributed=True))}
    assert set(refs) == {cid(1), cid(2)}  # the nested project's session stands on its own
    assert refs[cid(2)].metadata["lineage_code"] == "parent_cross_project"
    assert refs[cid(2)].metadata["matched_root"] == str(nested)
    batch = adapter.read_delta(refs[cid(1)], None)
    assert "SIBLING_ANSWER" in repr(batch.events) and "CHILD" not in repr(batch.events)
    assert "subagent_truncated:parent_cross_project" in batch.parse_warnings
    # discovery restricted to one project (``discover --project``) agrees with read_delta: same lineage either way
    narrow = {
        r.native_id for r in adapter.discover(DiscoveryScope(allowed_roots=[str(mono)], include_unattributed=True))
    }
    assert narrow == {cid(1), cid(2)}
    # without any knowledge of projects the two are one tree, as before
    assert "CHILD_ANSWER" in repr(read(AntigravityAdapter(), cid(1)).events)


def test_m04_a_conflict_or_bad_workspace_anywhere_up_the_chain_breaks_the_lineage(app, repo):
    app.conversation(cid(1), uris(repo))
    app.conversation(cid(9), uris(repo))
    # the parent declares one parent and is listed under another: its own place in the tree is contested
    app.conversation(cid(2), uris(repo), parent=cid(1), parent_edge=cid(9))
    app.conversation(cid(3), uris(repo), parent=cid(2), parent_edge=cid(2))
    # an ancestor whose workspace cannot be read
    app.conversation(cid(4), "garbage")
    app.conversation(cid(5), uris(repo), parent=cid(4), parent_edge=cid(4))
    refs = {
        r.native_id: r
        for r in AntigravityAdapter().discover(DiscoveryScope(allowed_roots=[str(repo)], include_unattributed=True))
    }
    assert refs[cid(2)].metadata["lineage_code"] == "parent_conflict"
    assert refs[cid(3)].metadata["lineage_code"] == "parent_conflict"  # was "verified": only the child was checked
    assert refs[cid(5)].metadata["lineage_code"] == "parent_cross_project"
    assert all(refs[cid(n)].metadata["has_unverified_origin"] for n in (2, 3, 5))


def test_m04_unmatched_workspaces_are_unattributed_not_ok_or_ambiguous(sandbox, app, repo):
    elsewhere, third = sandbox / "projects" / "elsewhere", sandbox / "projects" / "third"
    app.conversation(cid(1), uris(elsewhere))
    app.conversation(cid(2), uris(elsewhere, third))
    app.conversation(cid(3), uris(repo))
    refs = {
        r.native_id: r.metadata
        for r in AntigravityAdapter().discover(DiscoveryScope(allowed_roots=[str(repo)], include_unattributed=True))
    }
    assert [refs[cid(n)]["attribution_code"] for n in (1, 2, 3)] == ["unattributed", "unattributed", "ok"]
    assert [refs[cid(n)]["unattributed_reason"] for n in (1, 2, 3)] == ["unattributed", "unattributed", None]
    assert not refs[cid(1)]["attributed"] and not refs[cid(2)]["attributed"]


def test_m04_plural_conversation_id_arguments_are_cited(app, repo):
    app.conversation(cid(1), uris(repo))
    records = [
        user(1, "check on them"),
        planner(2, "done", tools=[("manage_subagents", {"ConversationIds": [cid(7), cid(8)], "Action": "status"})]),
    ]
    app.transcript(cid(1), records)
    batch = read(AntigravityAdapter(), cid(1))
    cited = {c for e in batch.events for c in e.cited_thread_ids}
    assert cited == {cid(7), cid(8)}


def test_wave2_m4_a_batch_names_its_parent_even_for_a_ref_without_discovery_metadata(app, repo):
    other = repo.parent / "other-project"
    other.mkdir()
    family(app, repo, other)  # the child ran somewhere else: unverified, read on its own
    adapter = AntigravityAdapter()
    store_id = next(iter(adapter.discover(DiscoveryScope(include_unattributed=True)))).store_id
    bare_ref = SourceRef("antigravity", "local", store_id, cid(2))  # rebuilt from a stored source key
    assert bare_ref.metadata == {}
    batch = adapter.read_delta(bare_ref, None)
    assert batch.ref.metadata["parent_native_id"] == cid(1)
    assert batch.ref.metadata["lineage_code"] == "parent_cross_project" and batch.has_unverified_origin
    assert batch.ref.source_key == bare_ref.source_key and bare_ref.metadata == {}
    top = adapter.read_delta(SourceRef("antigravity", "local", store_id, cid(1)), None)
    assert top.ref.metadata["parent_native_id"] is None and not top.has_unverified_origin


# ====================================================================================== wave1 L-03: push refusals


@pytest.mark.parametrize(
    ("code", "stdout", "stderr", "denied"),
    [
        (1, b"!\trefs/heads/main:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n", b"", True),
        (
            128,
            b"",
            b"fatal: unable to access 'https://example.invalid/t.git/': The requested URL returned error: 403",
            True,
        ),
        (128, b"", b"ERROR: Permission to team/repo.git denied to bob.\nfatal: Could not read from remote", True),
        (128, b"", b"git@example.invalid: Permission denied (publickey).", True),
        (128, b"", b"fatal: unable to access 'https://example.invalid/': Could not resolve host", False),
        (1, b"!\trefs/heads/main:refs/heads/main\t[rejected] (fetch first)\n", b"hint: Updates were rejected", False),
        (0, b"", b"remote: forbidden words are fine in a successful push", False),
    ],
)
def test_l03_push_denied_covers_http_and_ssh_refusals(code, stdout, stderr, denied):
    proc = subprocess.CompletedProcess(["git", "push"], code, stdout, stderr)
    assert pl.push_denied(proc) is denied
    assert jn._push_failure(proc) == (("push_rejected", False) if denied else ("push_failed", True))
    assert pl.push_denied(None) is False


def test_l03_a_403_on_a_branch_push_is_rejected_not_retried(team, monkeypatch):
    (alice, _), _, reg = team[0].members, team[1], team[2]
    reg.team_name = "renamed"
    pl.init_or_update_team_toml(alice.repo, reg, signing_key_path=alice.key)  # local main is one commit ahead
    refusal = subprocess.CompletedProcess(
        ["git", "push"], 128, b"", b"fatal: unable to access 'https://example.invalid/t.git/': error: 403"
    )
    monkeypatch.setattr(pl, "_push", lambda *a, **k: refusal)
    result = pl.push_main_branch(alice.repo)
    assert (result["ok"], result["error_code"], result["retryable"]) == (False, "push_rejected", False)
    unreachable = subprocess.CompletedProcess(["git", "push"], 128, b"", b"fatal: Could not resolve host")
    monkeypatch.setattr(pl, "_push", lambda *a, **k: unreachable)
    result = pl.push_main_branch(alice.repo)
    assert (result["ok"], result["error_code"], result["retryable"]) == (False, "push_failed", True)


def test_l03_a_relative_remote_url_resolves_the_same_in_the_quarantine_repository(team):
    """Audit claim rejected: ``run_git`` addresses both repositories with ``--git-dir`` from the same working directory,
    so a relative ``remote.origin.url`` means the same place for the quarantine fetch as for every other fetch."""
    (alice, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    assert jn.push_join_request(bob.repo, uid="bob", did="win", commit_oid=oid)["ok"]
    relative = os.path.relpath(team[0].remote, Path.cwd())
    assert not os.path.isabs(relative)
    git(alice.repo, "config", "remote.origin.url", relative)
    got = pending(alice, genesis)
    assert got["refs/heads/join/bob/win"]["ok"] and got["refs/heads/join/bob/win"]["oid"] == oid


# ============================================================================================= wave1 L-06: fork git


def test_l06_fork_git_drops_git_variables_in_any_case_and_runs_no_hooks(sandbox, monkeypatch):
    seen: dict = {}

    def fake_run(cmd, **kw):
        seen.update(cmd=cmd, env=kw["env"])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(fork_module.subprocess, "run", fake_run)
    monkeypatch.setitem(os.environ, "git_dir", "/somewhere/else")
    monkeypatch.setitem(os.environ, "Git_Work_Tree", "/somewhere/else")
    monkeypatch.setitem(os.environ, "GIT_INDEX_FILE", "/somewhere/else")
    fork_module._git(sandbox, "status")
    assert not {k for k in seen["env"] if k.upper() in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")}
    assert seen["env"]["GIT_CONFIG_GLOBAL"] == os.devnull and seen["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert seen["cmd"][:5] == ["git", "-C", str(sandbox), "-c", f"core.hooksPath={os.devnull}"]


@pytest.mark.skipif(os.name == "nt", reason="needs an executable hook script")
def test_l06_making_a_fork_worktree_does_not_run_post_checkout(sandbox):
    source = sandbox / "projects" / "source"
    source.mkdir(parents=True)
    git(source, "init", "--initial-branch=main")
    git(source, "config", "user.name", "alice")
    git(source, "config", "user.email", "alice@example.invalid")
    (source / "README.md").write_text("hello\n", "utf-8")
    git(source, "add", "README.md")
    git(source, "commit", "--quiet", "-m", "init")
    marker = sandbox / "hook-ran"
    hook = source / ".git" / "hooks" / "post-checkout"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n", "utf-8")
    hook.chmod(0o755)
    sha = git(source, "rev-parse", "HEAD").strip()
    fork_module._git(source, "worktree", "add", "-b", "fork-1", str(sandbox / "forks" / "wt"), sha)
    assert (sandbox / "forks" / "wt" / "README.md").is_file() and not marker.exists()
