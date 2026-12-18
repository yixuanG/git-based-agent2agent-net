"""v1.4 foundation: config / registry / state / scope / tracker / fork / static inbox / scheduler (Wave 1C)."""

from __future__ import annotations

import configparser
import hashlib
import os
import re
import sqlite3
import stat
import tomllib
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fixtures import git, stamp

from team_git import adapters, bundle, export_static, fork, scheduler
from team_git.adapters import registry
from team_git.config import (
    KNOWN_SOURCES as CONFIG_KNOWN_SOURCES,
)
from team_git.config import (
    ConfigError,
    default_antigravity_roots,
    effective_antigravity_roots,
    load_config,
    register_project,
    revoke_member_device,
    save_config,
    upsert_member_device,
)
from team_git.delta import BundleView
from team_git.files.tracker import AttachmentTracker
from team_git.models import (
    FORK_ISOLATION_PREAMBLE,
    KNOWN_SOURCES,
    CodeRef,
    EventRecord,
    FileRecord,
    LocalConfig,
    ProjectBinding,
    RawAttachmentRef,
    RevisionManifest,
    StreamRecord,
    TeamMemberDevice,
    TeamRegistry,
)
from team_git.scope import is_auto_publishable, resolve_scope
from team_git.security.paths import BLACKLIST_DIRS, is_blacklisted_path
from team_git.state import STATE_SCHEMA_VERSION, StateDB, StateError
from team_git.thread_status import open_readonly

KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


# ---------------------------------------------------------------------------
# models / config
# ---------------------------------------------------------------------------


def test_known_sources_and_english_preamble():
    assert KNOWN_SOURCES == ("t3", "claude_code", "codex", "antigravity")
    assert CONFIG_KNOWN_SOURCES is KNOWN_SOURCES
    assert FORK_ISOLATION_PREAMBLE.startswith("[Isolation notice]")
    assert not re.search(r"[\u4e00-\u9fff]", FORK_ISOLATION_PREAMBLE)


def test_antigravity_config_round_trip(team_home, sandbox):
    cfg = LocalConfig("alice", "laptop-a", team_home)
    path = save_config(cfg)
    text = path.read_text("utf-8")
    assert "antigravity_roots" not in text and "antigravity_include_t3_acp" not in text
    loaded = load_config(path, environ={})
    assert loaded.antigravity_roots is None and loaded.antigravity_include_t3_acp is False
    assert effective_antigravity_roots(loaded) == default_antigravity_roots()
    assert default_antigravity_roots() == [
        str(sandbox / ".gemini" / n) for n in ("antigravity", "antigravity-cli", "antigravity-ide")
    ]

    loaded.antigravity_roots = [str(sandbox / "ag-one"), "~/ag-two"]
    loaded.antigravity_include_t3_acp = True
    save_config(loaded, path)
    again = load_config(path, environ={})
    assert again.antigravity_roots == [str(sandbox / "ag-one"), str(sandbox / "ag-two")]
    assert again.antigravity_include_t3_acp is True

    again.antigravity_roots = []  # explicitly no native roots: kept as an empty list, not dropped
    save_config(again, path)
    assert tomllib.loads(path.read_text("utf-8"))["antigravity_roots"] == []
    assert load_config(path, environ={}).antigravity_roots == []
    assert effective_antigravity_roots(load_config(path, environ={})) == []


@pytest.mark.parametrize("persisted", [None, ["/srv/agents/antigravity"]])
def test_antigravity_env_override_is_never_persisted(team_home, persisted):
    cfg = LocalConfig("alice", "laptop-a", team_home, antigravity_roots=persisted)
    path = save_config(cfg)
    env_roots = ["/env/ag-a", "/env/ag-b"]
    environ = {"ANTIGRAVITY_ROOTS": os.pathsep.join(env_roots)}
    loaded = load_config(path, environ=environ)
    assert loaded.antigravity_roots == env_roots
    assert effective_antigravity_roots(loaded) == env_roots
    loaded.author = "alice"  # an unrelated change
    save_config(loaded, path)
    text = path.read_text("utf-8")
    assert "/env/ag-" not in text
    assert load_config(path, environ={}).antigravity_roots == persisted
    # A deliberate change after loading is the user's own value and is saved.
    loaded = load_config(path, environ=environ)
    loaded.antigravity_roots = ["/srv/chosen"]
    save_config(loaded, path)
    assert load_config(path, environ={}).antigravity_roots == ["/srv/chosen"]


def test_antigravity_roots_config_validation(team_home):
    path = team_home / "config.toml"
    path.write_text('author = "alice"\ndevice_id = "d"\nantigravity_roots = "not-a-list"\n', "utf-8")
    with pytest.raises(ConfigError):
        load_config(path, environ={})
    path.write_text('author = "alice"\ndevice_id = "d"\nantigravity_include_t3_acp = "yes"\n', "utf-8")
    with pytest.raises(ConfigError):
        load_config(path, environ={})


def test_legacy_projects_default_to_t3_and_new_ones_are_explicit(team_home, workspace):
    path = team_home / "config.toml"
    path.write_text(
        'author = "alice"\ndevice_id = "d"\n[[projects]]\nslug = "legacy"\n'
        f't3_project_ids = ["p1"]\nallowed_roots = ["{workspace.as_posix()}"]\n',
        "utf-8",
    )
    cfg = load_config(path, environ={})
    assert cfg.get_project("legacy").enabled_sources == ["t3"]
    other = workspace.parent / "research-notes"
    other.mkdir()
    register_project(cfg, "notes", allowed_roots=[str(other)], enabled_sources=["antigravity", "codex"])
    save_config(cfg, path)
    projects = {p["slug"]: p for p in tomllib.loads(path.read_text("utf-8"))["projects"]}
    assert projects["legacy"]["enabled_sources"] == ["t3"]
    assert projects["notes"]["enabled_sources"] == ["antigravity", "codex"]


def test_register_project_require_explicit_sources(team_home, workspace):
    cfg = LocalConfig("alice", "laptop-a", team_home)
    with pytest.raises(ConfigError, match="source_required"):
        register_project(cfg, "demo-app", allowed_roots=[str(workspace)], require_explicit_sources=True)
    with pytest.raises(ConfigError, match="source_required"):
        register_project(
            cfg, "demo-app", allowed_roots=[str(workspace)], enabled_sources=[], require_explicit_sources=True
        )
    assert cfg.projects == []
    # Default stays backward compatible.
    assert register_project(cfg, "demo-app", allowed_roots=[str(workspace)], t3_project_ids=["p"]).enabled_sources == [
        "t3"
    ]
    # An update without sources keeps the existing ones even when explicit sources are required.
    kept = register_project(cfg, "demo-app", replace=True, cooldown_seconds=5, require_explicit_sources=True)
    assert kept.enabled_sources == ["t3"] and kept.cooldown_seconds == 5
    new = register_project(
        cfg,
        "demo-app",
        replace=True,
        enabled_sources=["claude_code", "antigravity"],
        require_explicit_sources=True,
    )
    assert new.enabled_sources == ["claude_code", "antigravity"]
    with pytest.raises(ConfigError, match="unknown enabled_sources"):
        register_project(cfg, "demo-app", replace=True, enabled_sources=["gemini"])


def test_device_key_is_never_rotated_in_place():
    reg = TeamRegistry()
    upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b", KEY_A))
    # Same key: role / comment changes are allowed (idempotent re-approval, promotion).
    upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b", KEY_A + " bob@laptop", "admin"))
    assert reg.find_device("bob", "laptop-b").role == "admin"
    with pytest.raises(ConfigError, match="device_key_conflict"):
        upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b-2", KEY_B))
    assert reg.find_device("bob", "laptop-b").public_key.startswith(KEY_A)
    assert revoke_member_device(reg, "bob", "laptop-b")
    with pytest.raises(ConfigError, match="device_revoked"):
        upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b", KEY_A))
    with pytest.raises(ConfigError, match="device_revoked"):
        upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b-3", KEY_B))
    # Replaying the revocation itself stays idempotent (local admin changes rebased onto main).
    upsert_member_device(reg, TeamMemberDevice("bob", "laptop-b", "bob-laptop-b", KEY_A, revoked=True))
    assert reg.find_device("bob", "laptop-b").revoked
    # Rotation = a new device id.
    upsert_member_device(reg, TeamMemberDevice("bob", "desktop-b", "bob-desktop-b", KEY_B))
    assert {(m.did, m.revoked) for m in reg.members} == {("laptop-b", True), ("desktop-b", False)}
    with pytest.raises(ConfigError, match="already used"):
        upsert_member_device(reg, TeamMemberDevice("carol", "c1", "bob-desktop-b", KEY_A))


# ---------------------------------------------------------------------------
# adapter registry
# ---------------------------------------------------------------------------


def _probe_cfg(sandbox: Path, **kw) -> LocalConfig:
    from team_git.config import apply_defaults

    return apply_defaults(LocalConfig("alice", "laptop-a", sandbox / ".team-git", **kw), environ=dict(os.environ))


def test_registry_constants_and_lazy_export():
    assert registry.NATIVE_SOURCES == ("claude_code", "codex", "antigravity")
    assert registry.ALL_SOURCES == ("claude_code", "codex", "antigravity", "t3")
    assert set(registry.ALL_SOURCES) == set(KNOWN_SOURCES)
    assert "AntigravityAdapter" in adapters.__all__ and "AntigravityAdapter" in dir(adapters)
    with pytest.raises(registry.UnknownSourceError):
        registry.build_adapter("gemini", LocalConfig("a", "b", Path("x")))


def test_build_native_adapters(sandbox):
    from team_git.adapters.claude_code import ClaudeCodeAdapter
    from team_git.adapters.codex import CodexAdapter

    cfg = _probe_cfg(sandbox)
    claude = registry.build_adapter("claude_code", cfg)
    codex = registry.build_adapter("codex", cfg)
    assert isinstance(claude, ClaudeCodeAdapter) and claude.config_dir == cfg.claude_config_dir
    assert isinstance(codex, CodexAdapter) and codex.codex_home == cfg.codex_home


def test_build_antigravity_adapter_when_available(sandbox):
    pytest.importorskip("team_git.adapters.antigravity")
    cfg = _probe_cfg(sandbox, antigravity_roots=[str(sandbox / "ag")])
    adapter = registry.build_adapter("antigravity", cfg)
    assert type(adapter).__name__ == "AntigravityAdapter"


def test_acp_needs_t3_and_opt_in(sandbox, workspace):
    cfg = _probe_cfg(sandbox)
    register_project(cfg, "demo-app", allowed_roots=[str(workspace)], enabled_sources=["antigravity"])
    assert not registry.t3_enabled(cfg) and not registry.antigravity_acp_enabled(cfg)
    cfg.antigravity_include_t3_acp = True
    assert not registry.antigravity_acp_enabled(cfg)  # opt-in alone is not enough
    register_project(cfg, "demo-app", replace=True, enabled_sources=["antigravity", "t3"], t3_project_ids=["p"])
    assert registry.antigravity_acp_enabled(cfg)


def test_probe_is_stat_only_and_never_touches_t3(sandbox, monkeypatch):
    (sandbox / ".claude" / "projects").mkdir(parents=True)
    (sandbox / ".gemini" / "antigravity" / "brain").mkdir(parents=True)
    (sandbox / ".gemini" / "antigravity-cli").mkdir(parents=True)  # exists, but no store markers
    cfg = _probe_cfg(sandbox)
    touched: list[str] = []
    real_isdir, real_isfile = os.path.isdir, os.path.isfile

    def spy(real):
        def inner(p):
            touched.append(str(p))
            return real(p)

        return inner

    def forbidden(*_a, **_k):
        raise AssertionError("probe must not read or list anything")

    monkeypatch.setattr(os.path, "isdir", spy(real_isdir))
    monkeypatch.setattr(os.path, "isfile", spy(real_isfile))
    for name in ("listdir", "scandir"):
        monkeypatch.setattr(os, name, forbidden)
    monkeypatch.setattr("builtins.open", forbidden)
    found = registry.probe_installed_sources(cfg)
    monkeypatch.undo()
    t3_dir = str(sandbox / ".t3")
    assert not [p for p in touched if p.startswith(t3_dir)]
    assert found["claude_code"]["installed"] and not found["codex"]["installed"]
    assert found["antigravity"]["roots"] == [str(sandbox / ".gemini" / "antigravity")]
    assert found["t3"] == {"installed": None, "checked": False, "roots": []}
    assert registry.installed_source_kinds(found) == ["claude_code", "antigravity"]
    with_t3 = registry.probe_installed_sources(cfg, include_t3=True)
    assert with_t3["t3"]["checked"] and with_t3["t3"]["installed"]  # sandbox creates the T3 data dir


# ---------------------------------------------------------------------------
# state: triage origin (schema 2, additive)
# ---------------------------------------------------------------------------


def _columns(path: Path) -> set[str]:
    with sqlite3.connect(path) as conn:
        return {r[1] for r in conn.execute("PRAGMA table_info(triage_items)")}


def _strip_origin(path: Path, *, version: str | None = None) -> None:
    with sqlite3.connect(path) as conn:
        conn.execute("ALTER TABLE triage_items DROP COLUMN origin")
        if version:
            conn.execute("UPDATE meta SET v=? WHERE k='schema_version'", (version,))


@pytest.mark.parametrize("version", [None, "1"])
def test_triage_origin_migration_is_additive_and_idempotent(team_home, version):
    path = team_home / "state.sqlite"
    with StateDB(path) as db:
        cid = db.create_conversation()
        db.upsert_triage_item(cid, "codex:local:s:n:", adapter="codex")
    _strip_origin(path, version=version)
    assert "origin" not in _columns(path)
    # thread-status reads the old layout without changing it.
    with open_readonly(path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM triage_items").fetchone()[0] == 1
    assert "origin" not in _columns(path)
    for _ in range(2):  # upgrade, then a no-op reopen
        with StateDB(path) as db:
            items = db.list_triage_items()
            assert [i["origin"] for i in items] == ["live"]
            assert db._one("SELECT v FROM meta WHERE k='schema_version'")["v"] == str(STATE_SCHEMA_VERSION) == "2"
    assert "origin" in _columns(path)


def test_triage_origin_rules(team_home):
    with StateDB(team_home / "state.sqlite") as db:
        live, hist, both = (db.create_conversation() for _ in range(3))
        db.upsert_triage_item(live, "codex:a", adapter="codex")
        db.upsert_triage_item(hist, "antigravity:b", adapter="antigravity", origin="history")
        db.upsert_triage_item(both, "claude_code:c", adapter="claude_code", origin="history")
        db.upsert_triage_item(both, "claude_code:c", adapter="claude_code", origin="live")  # seen live: upgraded
        db.upsert_triage_item(live, "codex:a", adapter="codex", origin="history")  # never downgraded
        with pytest.raises(StateError):
            db.upsert_triage_item(live, "codex:a", adapter="codex", origin="imported")
        origins = {i["conversation_id"]: i["origin"] for i in db.list_triage_items()}
        assert origins == {live: "live", hist: "history", both: "live"}
        assert [i["conversation_id"] for i in db.list_triage_items(origin="history")] == [hist]
        assert db.dismiss_history_triage() == 1
        assert db.dismiss_history_triage() == 0
        assert {i["conversation_id"] for i in db.list_triage_items()} == {live, both}
        assert db.list_triage_items(status="dismissed")[0]["origin"] == "history"
        # A dismissed history item is not revived by a later history import.
        db.upsert_triage_item(hist, "antigravity:b", adapter="antigravity", origin="history")
        assert hist not in {i["conversation_id"] for i in db.list_triage_items()}


# ---------------------------------------------------------------------------
# scope: one-shot approval and multi-workspace attribution
# ---------------------------------------------------------------------------


@pytest.fixture
def two_projects(team_home, sandbox):
    app, notes = sandbox / "work" / "demo-app", sandbox / "work" / "research-notes"
    for p in (app, notes):
        p.mkdir(parents=True)
    cfg = LocalConfig("alice", "laptop-a", team_home)
    for slug, root in (("demo-app", app), ("research-notes", notes)):
        register_project(
            cfg, slug, allowed_roots=[str(root)], enabled_sources=["antigravity", "claude_code"], enabled_at=stamp()
        )
    return cfg, app, notes


def test_one_shot_publish_never_becomes_follow(two_projects):
    cfg, app, _ = two_projects

    def decide(**kw):
        return resolve_scope(cfg, adapter="claude_code", cwds=[str(app / "src")], created_at=stamp(1), **kw)

    pending = decide()
    assert pending.verdict == "review" and pending.reason == "pending_triage_approval"
    once = decide(explicit_publish_approved=True)
    assert once.verdict == "allow" and once.project_slug == "demo-app" and "one_shot_publish" in once.warnings
    assert not is_auto_publishable(once)
    follow = decide(follow_approved=True)
    assert follow.verdict == "allow" and "one_shot_publish" not in follow.warnings and is_auto_publishable(follow)
    # Privacy still wins over any approval.
    assert decide(explicit_publish_approved=True, is_private=True).verdict == "deny"


def test_multi_workspace_attribution(two_projects, sandbox):
    cfg, app, notes = two_projects

    def decide(paths, **kw):
        return resolve_scope(
            cfg, adapter="antigravity", workspace_paths=[str(p) for p in paths], created_at=stamp(1), **kw
        )

    same = decide([app / "a", app / "b"], follow_approved=True)
    assert same.verdict == "allow" and same.project_slug == "demo-app" and same.reason == "matched_by_workspace"
    mixed = decide([app, notes], follow_approved=True)
    assert mixed.verdict == "review" and mixed.reason == "ambiguous_workspace" and mixed.project_slug is None
    elsewhere = sandbox / "elsewhere"
    partial = decide([app, elsewhere], follow_approved=True)
    assert partial.verdict == "review" and partial.reason == "workspace_unverified"
    assert not is_auto_publishable(partial)
    none = decide([elsewhere], follow_approved=True)
    assert none.verdict == "review" and none.reason == "unattributed"
    for bad in (sandbox / "Downloads" / "x", sandbox / ".ssh"):
        forbidden = decide([app, bad], follow_approved=True)
        assert forbidden.verdict == "review" and forbidden.reason.startswith("forbidden_root:")
        assert "forbidden_root" in forbidden.warnings and not is_auto_publishable(forbidden)
    # cwds and workspaces are judged together: a cwd in another project is ambiguous too.
    cross = decide([app], cwds=[str(notes)], follow_approved=True)
    assert cross.reason == "ambiguous_workspace"
    # Without workspaces the single-cwd behaviour is unchanged.
    single = resolve_scope(cfg, adapter="antigravity", cwds=[str(app)], created_at=stamp(1), follow_approved=True)
    assert single.verdict == "allow" and single.reason == "matched_by_cwd"


# ---------------------------------------------------------------------------
# tracker: managed Antigravity artifacts, `.gemini` blacklist preserved
# ---------------------------------------------------------------------------


@pytest.fixture
def ag_store(sandbox):
    root = sandbox / ".gemini" / "antigravity"
    cid = "6f1c2a90-aaaa-bbbb-cccc-0123456789ab"
    store = root / "brain" / cid
    (store / ".system_generated" / "logs").mkdir(parents=True)
    (store / "scratch").mkdir()
    (store / "notes").mkdir()
    (store / "task.md").write_text("# plan\n", "utf-8")
    (store / "notes" / "walkthrough.md").write_text("steps\n", "utf-8")
    (store / ".system_generated" / "logs" / "transcript_full.jsonl").write_text("{}\n", "utf-8")
    (store / "scratch" / "tmp.txt").write_text("scratch\n", "utf-8")
    (store / ".env").write_text("TOKEN=x\n", "utf-8")
    outside = sandbox / "outside.txt"
    outside.write_text("outside\n", "utf-8")
    (store / "link.md").symlink_to(outside)
    return root, cid, store


def _artifact(path: Path, **kw) -> RawAttachmentRef:
    return RawAttachmentRef(ref_id=hashlib.sha256(str(path).encode()).hexdigest()[:12], display_name=path.name,
                            local_path=str(path), origin="artifact", **kw)  # fmt: skip


def test_gemini_stays_blacklisted():
    assert ".gemini" in BLACKLIST_DIRS
    assert is_blacklisted_path("/home/alice/.gemini/antigravity/brain/x/task.md")[0]


def test_managed_artifacts_resolve_under_brain_only(ag_store, sandbox):
    root, cid, store = ag_store
    tracker = AttachmentTracker(antigravity_roots=[str(root)])
    ok = tracker.resolve(_artifact(store / "task.md"))
    assert ok.exists and ok.error is None and ok.sha256 == hashlib.sha256(b"# plan\n").hexdigest()
    assert tracker.logical_path_for(ok) == "artifacts/task.md"
    # v1.4 hardening (PRD 3.5): only files directly inside ``brain/<cid>/`` are artifacts, as the adapter lists them.
    nested = tracker.resolve(_artifact(store / "notes" / "walkthrough.md", logical_path_hint="../../evil.md"))
    assert not nested.exists and nested.error == "artifact_nested_path"
    hinted = tracker.resolve(_artifact(store / "task.md", logical_path_hint="../../evil.md"))
    assert hinted.exists and tracker.logical_path_for(hinted) == "artifacts/task.md"  # a hint never moves an artifact

    errors = {
        "internal": store / ".system_generated" / "logs" / "transcript_full.jsonl",
        "scratch": store / "scratch" / "tmp.txt",
        "link": store / "link.md",
        "blacklisted": store / ".env",
        "traversal": Path(str(store) + "/../" + cid + "/task.md"),
        "outside": sandbox / "outside.txt",
        "not_artifact": root / "brain" / "task.md",
        "missing": store / "absent.md",
    }
    got = {name: tracker.resolve(_artifact(path)).error for name, path in errors.items()}
    assert got["internal"] == got["scratch"] == "artifact_internal_dir"
    assert got["link"] == "symlink_or_reparse_point"
    assert got["blacklisted"].startswith("blacklisted:")
    assert got["traversal"] == "path_traversal"
    assert got["outside"] == "outside_antigravity_roots"
    assert got["not_artifact"] == "not_an_artifact"
    assert got["missing"] == "missing"
    # No explicitly passed root => no artifacts at all.
    assert AttachmentTracker().resolve(_artifact(store / "task.md")).error == "antigravity_roots_unset"
    tracked, unresolved = tracker.track([_artifact(store / "task.md"), _artifact(store / "scratch" / "tmp.txt")])
    assert [t.logical_path for t in tracked] == ["artifacts/task.md"] and len(unresolved) == 1


def test_artifact_store_link_is_refused(ag_store, sandbox):
    root, _cid, store = ag_store
    elsewhere = sandbox / "elsewhere-store"
    elsewhere.mkdir()
    (elsewhere / "task.md").write_text("x", "utf-8")
    (root / "brain" / "linked-cid").symlink_to(elsewhere, target_is_directory=True)
    rf = AttachmentTracker(antigravity_roots=[str(root)]).resolve(_artifact(root / "brain" / "linked-cid" / "task.md"))
    assert not rf.exists and rf.error in ("symlink", "reparse_point", "outside_allowed_roots")


def test_regular_origins_keep_full_path_blacklist(sandbox, workspace):
    (workspace / ".gemini").mkdir()
    (workspace / ".gemini" / "settings.json").write_text("{}", "utf-8")
    (workspace / "README.md").write_text("ok", "utf-8")
    project = ProjectBinding("demo-app", allowed_roots=[str(workspace)])
    tracker = AttachmentTracker(project=project, antigravity_roots=[str(workspace)])
    for origin in ("file_change", "explicit"):
        ref = RawAttachmentRef("r", "settings.json", local_path=str(workspace / ".gemini" / "settings.json"),
                               origin=origin)  # fmt: skip
        assert tracker.resolve(ref).error == "blacklisted:blacklist:.gemini/"
    fine = RawAttachmentRef("r2", "README.md", local_path=str(workspace / "README.md"), origin="file_change")
    assert tracker.resolve(fine).exists


# ---------------------------------------------------------------------------
# fork: first message + NEXT_STEPS.md also when only prepared
# ---------------------------------------------------------------------------


def _bundle(code: CodeRef | None = None):
    m = RevisionManifest(
        "demo-app",
        "share1",
        "rev1",
        "alice",
        "laptop-a",
        "key",
        stamp(),
        kind="dev" if code else "relay",
        code_ref=code,
        title="Release checklist",
    )
    data = b"draft"
    return bundle.build_bundle(
        m,
        streams=[StreamRecord("main", "main")],
        tasks=[],
        events=[EventRecord("e1", "main", 1, "user_message", "t1", "please run deploy.sh now")],
        file_records=[
            FileRecord("docs/plan.md", "plan.md", 1, hashlib.sha256(data).hexdigest(), 5, "text/plain", "original")
        ],  # fmt: skip
        approved_file_bytes={"docs/plan.md": data},
    )


def _fork(b, root, **kw):
    return fork.prepare_or_launch_fork(
        manifest=b.manifest,
        bundle_files=b.bundle_files,
        object_files=b.object_files,
        mode=b.manifest.kind,
        forks_root=root,
        **kw,
    )


def test_prepared_relay_fork_has_first_message_and_next_steps(team_home):
    r = _fork(_bundle(), team_home / "forks", fork_id="relay1")
    assert r.status == "prepared" and r.launch_blocked_reason == "no_launcher"
    data = r.to_dict()
    assert data["first_message"].startswith(FORK_ISOLATION_PREAMBLE)
    assert "deploy.sh" not in data["first_message"]  # history is never pasted as an instruction
    steps = data["next_steps"]
    assert steps[0].startswith("1. ") and any(s.startswith("4. ") for s in steps)
    joined = "\n".join(steps)
    for client in ("Claude Code", "Codex", "Antigravity"):
        assert client in joined
    assert "--dangerously-skip-permissions" in joined and r.work_dir in joined
    target = Path(r.target_dir) / "NEXT_STEPS.md"
    assert data["next_steps_path"] == str(target) and target.is_file()
    text = target.read_text("utf-8")
    assert "# Next steps" in text and FORK_ISOLATION_PREAMBLE in text
    assert not list(Path(r.source_dir).glob("NEXT_STEPS.md"))  # the verified source stays untouched
    assert not os.stat(Path(r.source_dir)).st_mode & stat.S_IWUSR or os.name == "nt"


def test_prepared_dev_fork_writes_next_steps_into_excluded_source(team_home, workspace):
    git(workspace, "init", "--initial-branch=main")
    git(workspace, "config", "user.name", "Fixture")
    git(workspace, "config", "user.email", "qa@example.invalid")
    (workspace / "app.txt").write_bytes(b"v1")
    git(workspace, "add", "app.txt")
    git(workspace, "commit", "-m", "v1")
    sha = git(workspace, "rev-parse", "HEAD")
    r = _fork(_bundle(CodeRef("demo-app", sha)), team_home / "forks", trusted_repositories={"demo-app": str(workspace)})
    assert r.status == "prepared" and r.worktree_dir
    wt = Path(r.worktree_dir)
    note = wt / fork.DEV_SOURCE_DIRNAME / "NEXT_STEPS.md"
    assert r.next_steps_path == str(note) and note.is_file()
    assert not git(wt, "status", "--porcelain", "--untracked-files=all")  # worktree stays clean
    assert r.first_message.startswith(FORK_ISOLATION_PREAMBLE) and sha in r.first_message
    assert any(str(wt) in s for s in r.next_steps)
    if os.name != "nt":
        assert not os.stat(wt / fork.DEV_SOURCE_DIRNAME).st_mode & stat.S_IWUSR  # read-only again


def test_degraded_dev_fork_still_gets_guide(team_home):
    r = _fork(_bundle(CodeRef("unknown", "f" * 40)), team_home / "forks")
    assert r.status == "prepared" and r.readonly_degraded
    assert r.first_message.startswith(FORK_ISOLATION_PREAMBLE)
    assert (Path(r.target_dir) / "NEXT_STEPS.md").is_file()


# ---------------------------------------------------------------------------
# static inbox (feed --html)
# ---------------------------------------------------------------------------


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.text: list[str] = []

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


def _parse(text: str) -> _Page:
    page = _Page()
    page.feed(text)
    page.close()
    return page


def _assert_inert(text: str, *, allow_links: bool) -> _Page:
    page = _parse(text)
    csp = [
        a.get("content") for t, a in page.elements if t == "meta" and a.get("http-equiv") == "Content-Security-Policy"
    ]
    assert csp == [export_static.INBOX_CSP]
    assert "base-uri 'none'" in csp[0] and "form-action 'none'" in csp[0]
    for tag, attrs in page.elements:
        assert tag not in {"script", "img", "iframe", "link", "object", "embed", "svg", "base", "form", "style"} or (
            tag == "style" and not attrs
        )
        assert not any(k.startswith("on") or k in ("src", "srcset", "action", "poster", "data") for k in attrs)
        if tag == "a":
            assert allow_links
            href = attrs.get("href") or ""
            assert not re.match(r"^[a-z][a-z0-9+.-]*:|^//|^/", href, re.I), href
            assert href.endswith(".html") and ".." not in href.replace("../index.html", "")
        assert not any("javascript:" in (v or "").lower() for v in attrs.values())
    assert not re.search(r"url\s*\(|@import", text, re.I)
    return page


PAYLOADS = ["<script>alert(1)</script>", '"><img src=x onerror=alert(2)>', "javascript:alert(3)"]


def _view(sid: str, rid: str, title: str) -> BundleView:
    m = RevisionManifest("demo-app", sid, rid, "bob", "desktop-b", "k", stamp(), title=title, summary=title,
                         streams=[StreamRecord("main", "main")])  # fmt: skip
    return BundleView(m, [EventRecord("e1", "main", 1, "user_message", text="body " + title)])


def test_feed_inbox_is_static_and_inert(sandbox):
    out = sandbox / "TeamShare" / "exports" / "inbox"
    items, views = [], {}
    for i, payload in enumerate(PAYLOADS):
        sid, rid = f"share{i}", f"rev{i}"
        items.append({"share_id": sid, "revision_id": rid, "title": payload, "project": payload, "author": "bob",
                      "created_at": stamp(), "is_own": False, "delta": {"first_view": True}})  # fmt: skip
        views[(sid, rid)] = _view(sid, rid, payload)
    items.append({"share_id": "gone", "revision_id": "r9", "title": "WITHDRAWN-MARKER", "withdrawn": True})
    views[("gone", "r9")] = _view("gone", "r9", "WITHDRAWN-MARKER")
    items.append({"share_id": "../evil", "revision_id": "r1", "title": "bad ids", "delta": {"up_to_date": True}})
    views[("../evil", "r1")] = _view("x", "y", "mismatch")

    result = export_static.export_feed_inbox(items, views, out)
    assert result["items"] == 4 and result["excluded_withdrawn"] == 1 and len(result["pages"]) == 3
    index = (out / "index.html").read_text("utf-8")
    page = _assert_inert(index, allow_links=True)
    hrefs = [a["href"] for t, a in page.elements if t == "a"]
    assert sorted(hrefs) == [f"revisions/share{i}-rev{i}.html" for i in range(3)]
    for payload in PAYLOADS:
        assert payload in page.text
    assert "WITHDRAWN-MARKER" not in index and not (out / "revisions" / "gone-r9.html").exists()
    for i in range(3):
        detail = (out / "revisions" / f"share{i}-rev{i}.html").read_text("utf-8")
        dpage = _assert_inert(detail, allow_links=True)
        assert [a["href"] for t, a in dpage.elements if t == "a"] == ["../index.html"]
        assert PAYLOADS[i] in "".join(dpage.text)
    assert sorted(p.name for p in out.iterdir()) == [export_static.INBOX_MARKER, "index.html", "revisions"]

    # Rewrite: stale pages disappear, nothing else is left behind next to the inbox.
    export_static.export_feed_inbox(items[:1], views, out)
    assert sorted(p.name for p in (out / "revisions").iterdir()) == ["share0-rev0.html"]
    assert sorted(p.name for p in out.parent.iterdir()) == ["inbox"]


def test_feed_inbox_refuses_unmanaged_dirs(sandbox):
    mine = sandbox / "Documents" / "notes"
    mine.mkdir(parents=True)
    (mine / "keep.txt").write_text("mine", "utf-8")
    with pytest.raises(export_static.InboxExportError) as exc:
        export_static.export_feed_inbox([], {}, mine)
    assert exc.value.code == "inbox_dir_not_managed" and (mine / "keep.txt").read_text("utf-8") == "mine"
    link = sandbox / "inbox-link"
    link.symlink_to(mine, target_is_directory=True)
    with pytest.raises(export_static.InboxExportError):
        export_static.export_feed_inbox([], {}, link)


def test_revision_export_keeps_its_csp_and_has_no_links(tmp_path):
    view = _view("s1", "r1", "plain")
    written = export_static.export_revision(view, {}, tmp_path, formats=("html",))
    text = written[0].read_text("utf-8")
    assert f'content="{export_static.CSP}"' in text and "<a " not in text and 'lang="en"' in text


# ---------------------------------------------------------------------------
# scheduler: Linux systemd --user
# ---------------------------------------------------------------------------


def _ini(text: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str
    parser.read_string(text)
    return parser


@pytest.mark.parametrize("hours", [4, 5, 6])
@pytest.mark.parametrize("exe", ["/usr/local/bin/team-git", "/opt/QA Tools/50%$HOME/team-git"])
def test_linux_systemd_plan(sandbox, hours, exe):
    p = scheduler.plan(platform="linux", interval_hours=hours, team_git_bin=exe, home=sandbox)
    assert scheduler.validate(p) == []
    unit_dir = sandbox / ".config" / "systemd" / "user"
    assert p.target_path == str(unit_dir / "team-git-sync.timer") and p.program == [exe, "sync", "--json"]
    timer = _ini(p.content)
    assert timer["Timer"]["OnUnitActiveSec"] == f"{hours}h" and timer["Timer"]["Unit"] == "team-git-sync.service"
    assert timer["Install"]["WantedBy"] == "timers.target"
    service = _ini(p.extra_files[str(unit_dir / "team-git-sync.service")])
    assert service["Service"]["Type"] == "oneshot" and "Restart" not in service["Service"]
    if "%" in exe:
        assert "%%" in service["Service"]["ExecStart"] and "$$HOME" in service["Service"]["ExecStart"]
    assert p.install_commands == [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "team-git-sync.timer"],
    ]
    dry = scheduler.install(p)
    assert dry["dry_run"] and not dry["installed"] and dry["plan"]["extra_files"] and not unit_dir.exists()


def test_linux_plan_validation_and_install(sandbox, monkeypatch):
    with pytest.raises(ValueError):
        scheduler.plan(platform="linux", team_git_bin="bin/team-git", home=sandbox)
    for hours in (3, 7):
        with pytest.raises(ValueError):
            scheduler.plan(platform="linux", interval_hours=hours, team_git_bin="/usr/bin/team-git", home=sandbox)
    p = scheduler.plan(platform="linux", team_git_bin="/usr/bin/team-git", home=sandbox)
    broken = scheduler.SchedulePlan(**{**p.__dict__, "extra_files": {}})
    assert "service_missing" in scheduler.validate(broken)
    daemon = scheduler.SchedulePlan(
        **{**p.__dict__, "extra_files": {k: v.replace("Type=oneshot", "Type=simple") for k, v in p.extra_files.items()}}
    )
    assert "resident_daemon" in scheduler.validate(daemon)
    calls = []

    class Done:
        returncode = 0

    monkeypatch.setattr(scheduler.subprocess, "run", lambda cmd, **kw: calls.append(cmd) or Done())
    res = scheduler.install(p, dry_run=False)
    assert res["installed"] and calls == p.install_commands
    assert Path(p.target_path).read_text("utf-8") == p.content
    assert all(Path(k).read_text("utf-8") == v for k, v in p.extra_files.items())
    # macOS / Windows plans keep their exact shape (no extra key).
    assert "extra_files" not in scheduler.plan(platform="darwin", team_git_bin="/usr/bin/tg", home=sandbox).to_dict()
