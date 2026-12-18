"""L01: explicit, isolated macOS smoke test. No discovery or transcript access.

Capture the opt-in before the autouse test sandbox clears TEAM_GIT_* variables.
The worker is launched only by this test, with filesystem writes and networking
prohibited by the OS. Only fixed enums and integer counts cross the boundary.
"""

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

LIVE = os.environ.get("TEAM_GIT_LIVE_SMOKE") == "1"
HEALTH = {"healthy", "degraded", "unsupported"}
SOURCES = ("t3", "claude_code", "codex")


def schema_only(connect, counts):
    def authorize(action, first, second, *rest):
        if action == sqlite3.SQLITE_READ:
            if first in ("sqlite_master", "sqlite_schema"):
                return sqlite3.SQLITE_OK
            counts["blocked"] += 1
        elif action == sqlite3.SQLITE_PRAGMA:
            if first.lower() == "table_info":
                counts["schema_checks"] += 1
                return sqlite3.SQLITE_OK
            if first.lower() == "query_only" and str(second).lower() in ("on", "1"):
                return sqlite3.SQLITE_OK
        elif action in (sqlite3.SQLITE_SELECT, sqlite3.SQLITE_TRANSACTION):
            return sqlite3.SQLITE_OK
        elif action == sqlite3.SQLITE_FUNCTION and second in ("count", "json_extract"):
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def guarded(url, /, *args, **kwargs):
        if not kwargs.get("uri") or "mode=ro" not in str(url).split("?", 1)[-1].split("&"):
            raise sqlite3.DatabaseError("read-only connection required")
        conn = connect(url, *args, **kwargs)
        conn.set_authorizer(authorize)
        return conn

    return guarded


def inspect_roots(profile):
    from team_git.adapters.claude_code import ClaudeCodeAdapter
    from team_git.adapters.codex import CodexAdapter
    from team_git.adapters.t3 import T3ProjectionAdapter

    adapters = (
        T3ProjectionAdapter(profile / ".t3/userdata"),
        ClaudeCodeAdapter(profile / ".claude", desktop_dirs=[]),
        CodexAdapter(profile / ".codex"),
    )
    report = {}
    for adapter in adapters:
        counts = {"schema_checks": 0, "blocked": 0}
        with patch.object(sqlite3, "connect", schema_only(sqlite3.connect, counts)):
            result = adapter.probe()
            if adapter.kind == "codex":
                # Check the remaining schema even if probe() tried to read rows early.
                from team_git.adapters.base import open_sqlite_readonly, table_columns

                with open_sqlite_readonly(profile / ".codex/state_5.sqlite") as conn:
                    for name, columns in [
                        ("threads", {"id", "rollout_path", "source", "cwd", "originator"}),
                        ("thread_spawn_edges", {"parent_thread_id", "child_thread_id"}),
                        ("thread_attachments", {"id", "thread_id", "attachment_type", "payload"}),
                    ]:
                        if not columns <= table_columns(conn, name):
                            raise ValueError("incompatible schema")
        if result.health not in HEALTH:
            raise ValueError("health enum")
        report[adapter.kind] = {"health": result.health, **counts}
    return report


def test_L01_guard_denies_rows_and_writes(tmp_path):
    path = tmp_path / "schema.sqlite"
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE sample(body TEXT)")
    db.close()
    counts = {"blocked": 0, "schema_checks": 0}
    connect = schema_only(sqlite3.connect, counts)
    db = connect(path.as_uri() + "?mode=ro", uri=True)
    try:
        assert db.execute("PRAGMA table_info(sample)").fetchone()[1] == "body"
        with pytest.raises(sqlite3.DatabaseError):
            db.execute("SELECT body FROM sample")
        with pytest.raises(sqlite3.DatabaseError):
            db.execute("DELETE FROM sample")
        with pytest.raises(sqlite3.DatabaseError):
            connect(path.as_uri(), uri=True)
        assert counts == {"blocked": 1, "schema_checks": 1}
    finally:
        db.close()


def test_L01_codex_probe_metadata_boundary(codex_store, workspace, monkeypatch):
    """Synthetic data only: flag row access even if probe discards the result."""
    from team_git.adapters.codex import CodexAdapter

    codex_store.sample(workspace)
    connect = sqlite3.connect
    touched = set()

    def record(action, table, column, *rest):
        if action == sqlite3.SQLITE_READ and table in {"threads", "thread_attachments", "thread_spawn_edges"}:
            touched.add(table)
        return sqlite3.SQLITE_OK

    def observe(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_authorizer(record)
        return conn

    monkeypatch.setattr(sqlite3, "connect", observe)
    assert CodexAdapter(codex_store.root).probe().health in HEALTH
    assert len(touched) == 0, "probe must check schema without selecting application rows"


@pytest.mark.skipif(not LIVE, reason="L01 live smoke requires explicit opt-in")
def test_L01_live(request):
    if sys.platform != "darwin":
        pytest.skip("L01 requires macOS write isolation")
    try:
        child = subprocess.run(
            [
                "/usr/bin/sandbox-exec",
                "-p",
                "(version 1)(allow default)(deny file-write*)(deny network*)",
                sys.executable,
                "-I",
                "-B",
                str(Path(__file__).resolve()),
                "--probe",
            ],
            env={**os.environ, "TEAM_GIT_LIVE_SMOKE": "1"},
            capture_output=True,
            timeout=25,
            check=True,
        )
        report = json.loads(child.stdout)
        valid = set(report) == set(SOURCES) and all(
            set(row) == {"health", "blocked", "schema_checks"}
            and row["health"] in HEALTH
            and all(type(row[k]) is int for k in ("blocked", "schema_checks"))
            for row in report.values()
        )
    except Exception:
        pytest.fail("isolated probe unavailable", pytrace=False)
    if not valid:
        pytest.fail("unexpected probe output", pytrace=False)
    reporter = request.config.pluginmanager.getplugin("terminalreporter")
    if reporter:
        reporter.write_line("L01 " + json.dumps(report, sort_keys=True))
    if any(row["health"] == "unsupported" for row in report.values()):
        pytest.fail("source unavailable", pytrace=False)


if __name__ == "__main__" and sys.argv[1:] == ["--probe"]:
    # The test process clears the opt-in; only the sandboxed worker gets it back.
    if not LIVE:
        raise SystemExit(2)
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    print(json.dumps(inspect_roots(Path.home())))
