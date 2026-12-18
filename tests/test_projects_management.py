"""Tests for project discovery, registration guardrails, unregister, and unregistered-project push payload."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from pathlib import Path

from fixtures import EPOCH, T3Store, make_gitleaks, stamp

from team_git import cli, mcp_server
from team_git.config import suggest_project_slug
from team_git.service import TeamGitService, initialize


def _setup_env(tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setattr(Path, "home", lambda: home)
    t3_dir = home / ".t3" / "userdata"
    monkeypatch.setenv("T3_DATA_DIR", str(t3_dir))
    monkeypatch.setenv("TEAM_GIT_HOME", str(home / ".team-git"))
    work_a = home / "dev" / "alpha"
    work_b = home / "dev" / "beta"
    downloads = home / "Downloads"
    for d in (work_a, work_b, downloads):
        d.mkdir(parents=True, exist_ok=True)
    store = T3Store(t3_dir)
    store.project(work_a, project="proj-alpha")
    store.project(work_b, project="proj-beta")
    store.project(downloads, project="proj-downloads")
    with sqlite3.connect(store.db) as conn:
        now = stamp()
        conn.execute("UPDATE projection_projects SET title=? WHERE project_id=?", ("Alpha", "proj-alpha"))
        conn.execute("UPDATE projection_projects SET title=? WHERE project_id=?", ("Alpha", "proj-beta"))
        conn.execute(
            "UPDATE projection_projects SET title=? WHERE project_id=?", ("Downloads Scratch", "proj-downloads")
        )
        conn.execute(
            "INSERT INTO projection_projects (project_id,title,workspace_root,scripts_json,created_at,updated_at,deleted_at) "
            "VALUES (?,?,?,'[]',?,?,?)",
            ("proj-deleted", "Old Deleted", str(home / "dev" / "old"), now, now, now),
        )
    store.thread("thr-alpha", project="proj-alpha", title="Alpha discussion")
    store.qa("thr-alpha", 1, "Hello alpha team", "Ready to collaborate on alpha")
    store.thread("thr-dl", project="proj-downloads", title="Downloads scratch", worktreePath=str(downloads))
    store.qa("thr-dl", 1, "Scratch in downloads", "Not shareable")

    cfg_path = home / ".team-git" / "config.toml"
    init = initialize("alice", device_id="mac1", config_path=cfg_path, bootstrap_team=True)
    assert init.status == "ok"
    gitleaks = make_gitleaks(tmp_path / "bin", mode="pass")
    # These flows start in the T3 extension, which passes --include-t3 on every call: a thread may be pushed
    # before its project is registered (no project enables T3 yet). MCP never gets this opt-in (see below).
    svc = TeamGitService(config_path=cfg_path, include_t3=True)
    svc.config.gitleaks_bin = str(gitleaks)
    svc.save()
    return home, cfg_path, svc, store, "thr-alpha", work_a, work_b, downloads


def test_suggest_project_slug_sanitizes_and_deduplicates() -> None:
    assert suggest_project_slug("My Cool App!", "/x/y") == "my-cool-app"
    assert suggest_project_slug("中文标题", "/workspace/Developer/TeamGit") == "teamgit"
    assert suggest_project_slug("中文", "/workspace/中文目录") == "project"
    assert suggest_project_slug("Alpha", "/a", taken={"alpha", "alpha-2"}) == "alpha-3"


def test_projects_list_flags_forbidden_and_deduplicates_slugs(tmp_path: Path, monkeypatch) -> None:
    _, _, svc, _, _, work_a, work_b, downloads = _setup_env(tmp_path, monkeypatch)
    try:
        res = svc.list_projects(include_t3=True)  # nothing registered yet: T3 is probed only on request
        assert res.status == "ok"
        assert res.data["registered_count"] == 0
        assert res.data["total_count"] == 3  # deleted project excluded
        by_id = {it["t3_project_id"]: it for it in res.data["items"]}
        assert set(by_id) == {"proj-alpha", "proj-beta", "proj-downloads"}
        assert by_id["proj-alpha"]["registered"] is False
        assert by_id["proj-alpha"]["can_register"] is True
        assert by_id["proj-alpha"]["suggested_slug"] == "alpha"
        assert by_id["proj-beta"]["suggested_slug"] == "alpha-2"
        assert by_id["proj-downloads"]["forbidden_reason"] == "downloads_dir"
        assert by_id["proj-downloads"]["can_register"] is False
        assert by_id["proj-downloads"]["workspace_root"] == str(downloads)

        # Registering a forbidden T3 project is refused even when --root is omitted.
        bad = svc.register("dl", t3_project_ids=["proj-downloads"])
        assert bad.status == "error" and bad.error_code == "register_refused"

        # Registering Alpha succeeds and shows up as registered.
        ok_reg = svc.register("alpha", t3_project_ids=["proj-alpha"], allowed_roots=[str(work_a)])
        assert ok_reg.status == "ok"
        after = svc.list_projects()
        assert after.data["registered_count"] == 1
        by_id_after = {it["t3_project_id"]: it for it in after.data["items"]}
        assert by_id_after["proj-alpha"]["registered"] is True
        assert by_id_after["proj-alpha"]["slug"] == "alpha"
        assert by_id_after["proj-beta"]["workspace_root"] == str(work_b)
    finally:
        svc.close()


def test_unregistered_push_returns_project_candidate_for_user_never_mcp_or_private(tmp_path: Path, monkeypatch) -> None:
    _, _, svc, _, tid, work_a, _, _ = _setup_env(tmp_path, monkeypatch)
    try:
        # User push returns project_candidate for Entry A confirmation card.
        held_user = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert held_user.status == "held"
        assert held_user.error_code == "unregistered_t3_project"
        cand = held_user.data["project_candidate"]
        assert cand["t3_project_id"] == "proj-alpha"
        assert cand["workspace_root"] == str(work_a)
        assert cand["suggested_slug"] == "alpha"
        assert cand["can_register"] is True
        assert cand["forbidden_reason"] is None

        # Forbidden T3 project returns can_register=False and forbidden_reason.
        held_dl = svc.stage("thread:thr-dl", trigger="manual", actor="t3x", now=True)
        assert held_dl.status == "held"
        assert held_dl.error_code == "unregistered_t3_project"
        dl_cand = held_dl.data["project_candidate"]
        assert dl_cand["can_register"] is False
        assert dl_cand["forbidden_reason"] == "downloads_dir"

        # MCP actor NEVER receives project_candidate.
        held_mcp = svc.stage(f"thread:{tid}", trigger="mcp", actor="mcp", now=False)
        assert held_mcp.status == "held"
        assert "project_candidate" not in held_mcp.data

        # Private conversation in an unregistered project stays strictly private without project_candidate.
        assert svc.mark_private(f"thread:{tid}").status == "ok"
        held_priv = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert held_priv.status == "held"
        assert held_priv.error_code == "private"
        assert "project_candidate" not in held_priv.data
    finally:
        svc.close()


def test_unregister_cancels_queue_preserves_history_and_cli_mcp_boundary(tmp_path: Path, monkeypatch, capsys) -> None:
    _, cfg_path, svc, store, tid, work_a, _, _ = _setup_env(tmp_path, monkeypatch)
    svc.clock = lambda: EPOCH + timedelta(seconds=1000)
    try:
        assert (
            svc.register(
                "alpha",
                t3_project_ids=["proj-alpha"],
                allowed_roots=[str(work_a)],
                enabled_at=stamp(-50),
            ).status
            == "ok"
        )
        # Publish once so history exists.
        pub = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert pub.status == "published"
        share_id = pub.data["share_id"]

        # Queue another publish of the unlocked thread and unregister.
        assert svc.unlock_thread(f"thread:{tid}").data["changed"]
        store.qa(tid, 900, "Later question", "Later answer")  # a turn from after the unlock
        queued = svc.stage(f"thread:{tid}", trigger="turn", actor="t3x", now=False)
        assert queued.status == "queued"

        unreg = svc.unregister("alpha")
        assert unreg.status == "ok"
        assert unreg.data["unregistered"] is True
        assert unreg.data["cancelled_queued"] == 1 and unreg.data["locked_threads"] == 1
        assert unreg.data["history_preserved"] is True

        # Published history remains readable.
        read_res = svc.read(share_id)
        assert read_res.status == "ok"

        # Pushing again now cleanly reports unregistered_t3_project (not unknown_explicit_project).
        held_again = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert held_again.status == "held"
        assert held_again.error_code == "unregistered_t3_project"
        assert held_again.data["project_candidate"]["t3_project_id"] == "proj-alpha"

        # Re-registering under a new slug immediately works.
        assert (
            svc.register(
                "alpha-v2",
                t3_project_ids=["proj-alpha"],
                allowed_roots=[str(work_a)],
                enabled_at=stamp(-50),
            ).status
            == "ok"
        )
        pub2 = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert pub2.status == "published"
    finally:
        svc.close()

    # CLI exposes `projects` and `unregister`, while MCP stays strictly 6 tools.
    assert cli.main(["--json", "--config", str(cfg_path), "projects"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["status"] == "ok" and listed["data"]["registered_count"] == 1

    assert cli.main(["--json", "--config", str(cfg_path), "unregister", "alpha-v2"]) == 0
    removed = json.loads(capsys.readouterr().out)
    assert removed["status"] == "ok" and removed["data"]["unregistered"] is True

    assert cli.main(["--json", "--config", str(cfg_path), "unregister", "does-not-exist"]) == 1
    missing = json.loads(capsys.readouterr().out)
    assert missing["status"] == "error" and missing["error_code"] == "unknown_project"

    assert len(mcp_server.TOOL_NAMES) == 6
    assert "projects" not in mcp_server.TOOL_NAMES
    assert "register" not in mcp_server.TOOL_NAMES
    assert "unregister" not in mcp_server.TOOL_NAMES


def test_queue_hygiene_mcp_dedup_stage_candidate_and_role_validation(tmp_path: Path, monkeypatch, capsys) -> None:
    """M-2 & L-3: full publish settles prior held items; MCP dedups held; unregister clears held; role is validated."""
    _, cfg_path, svc, _, tid, work_a, _, _ = _setup_env(tmp_path, monkeypatch)
    try:
        # Non-immediate stage for user also includes project_candidate (L-3).
        staged = svc.stage(f"thread:{tid}", trigger="turn", actor="t3x", now=False)
        assert staged.status == "held"
        assert staged.error_code == "unregistered_t3_project"
        assert staged.data["project_candidate"]["t3_project_id"] == "proj-alpha"

        # Repeated MCP stage on unregistered project deduplicates to one held row (M-2).
        m1 = svc.stage(f"thread:{tid}", trigger="mcp", actor="mcp", now=False)
        m2 = svc.stage(f"thread:{tid}", trigger="mcp", actor="mcp", now=False)
        assert m1.status == "held" and m2.request_id == m1.request_id

        # Registering and pushing the whole conversation settles all earlier waiting held rows (M-2).
        assert (
            svc.register(
                "alpha", t3_project_ids=["proj-alpha"], allowed_roots=[str(work_a)], enabled_at=stamp(-50)
            ).status
            == "ok"
        )
        pub = svc.stage(f"thread:{tid}", trigger="manual", actor="t3x", now=True)
        assert pub.status == "published"
        assert svc.queue_status().data["items"] == []

        # MCP approval request (status=held) is also cancelled on unregister (M-2).
        mcp_req = svc.stage(f"thread:{tid}", trigger="mcp", actor="mcp", now=False)
        assert mcp_req.status == "held"
        unreg = svc.unregister("alpha")
        assert unreg.status == "ok" and unreg.data["cancelled_queued"] == 1
        assert svc.queue_status().data["items"] == []

        # Invalid member role is refused by service & CLI (L-3).
        bad_svc = svc.add_member("bob", "d1", "bob-d1", "ssh-ed25519 AAAA", role="admins")
        assert bad_svc.status == "error"
    finally:
        svc.close()

    assert (
        cli.main(
            [
                "--json",
                "--config",
                str(cfg_path),
                "member",
                "bob",
                "d1",
                "bob-d1",
                "ssh-ed25519 AAAA",
                "--role",
                "admins",
            ]
        )
        == 1
    )
    bad_cli = json.loads(capsys.readouterr().out)
    assert bad_cli["status"] == "error" and bad_cli["error_code"] == "invalid_argument"
