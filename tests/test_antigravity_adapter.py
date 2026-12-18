"""Antigravity adapter: root isolation, read-only SQLite, attribution, hard stripping, cursors and artifacts."""

from __future__ import annotations

import builtins
import json
import os
import shutil
import sqlite3
from pathlib import Path

import pytest
from fixtures_antigravity import (
    ARGS_CANARY,
    CANARIES,
    MODIFIED_RFC3339,
    AntigravityStore,
    cid,
    generic,
    leaked,
    planner,
    qa,
    system,
    tool_turn,
    uris,
    user,
)

from team_git.adapters import antigravity as module
from team_git.adapters.antigravity import (
    AntigravityAdapter,
    file_uri_to_path,
    parse_workspace_uris,
    strip_reasoning,
)
from team_git.adapters.base import (
    ADAPTER_VERSION,
    SourceFormatError,
    open_sqlite_readonly,
    read_sqlite_readonly,
)
from team_git.models import AdapterCursor, DiscoveryScope, RawAttachmentRef, SourceAdapter, SourceRef
from team_git.security.paths import BLACKLIST_DIRS
from team_git.security.redact import WITHHELD_PLACEHOLDER, sanitize_tool_event


@pytest.fixture
def app(sandbox: Path) -> AntigravityStore:
    return AntigravityStore(sandbox / ".gemini" / "antigravity")


@pytest.fixture
def repo(sandbox: Path) -> Path:
    path = sandbox / "projects" / "demo-app"
    path.mkdir(parents=True)
    return path


def one(adapter: AntigravityAdapter, scope: DiscoveryScope | None = None) -> SourceRef:
    (ref,) = adapter.discover(scope or DiscoveryScope())
    return ref


def types(batch) -> list[tuple[str, str]]:
    return [(e.source_event_key, e.type) for e in batch.events]


# ---------------------------------------------------------------------------
# Protocol, roots, isolation
# ---------------------------------------------------------------------------


def test_protocol_and_identity(app):
    adapter = AntigravityAdapter()
    assert isinstance(adapter, SourceAdapter)
    assert (adapter.kind, adapter.version) == ("antigravity", ADAPTER_VERSION)


def test_same_id_in_two_roots_stays_two_sources(sandbox, app, repo):
    cli = AntigravityStore(sandbox / ".gemini" / "antigravity-cli")
    app.conversation(cid(1), uris(repo), title="from app")
    cli.conversation(cid(1), uris(repo), title="from cli")
    app.transcript(cid(1), qa(0, "app question", "app answer"))
    cli.transcript(cid(1), qa(0, "cli question", "cli answer"))
    adapter = AntigravityAdapter()
    refs = sorted(adapter.discover(DiscoveryScope()), key=lambda r: r.surface)
    assert [r.surface for r in refs] == ["antigravity_app", "antigravity_cli"]
    assert refs[0].store_id != refs[1].store_id and refs[0].source_key != refs[1].source_key
    assert all(r.source_key == f"antigravity:local:{r.store_id}:{cid(1)}:" for r in refs)
    texts = [[e.text for e in adapter.read_delta(r, None).events] for r in refs]
    assert texts == [["app question", "app answer"], ["cli question", "cli answer"]]
    assert adapter.probe().health == "healthy"  # the IDE root is simply not installed


def test_roots_env_override_dedup_and_explicit_empty(sandbox, app, repo, monkeypatch):
    app.conversation(cid(1), uris(repo))
    other = AntigravityStore(sandbox / "elsewhere" / "store")
    other.conversation(cid(2), uris(repo))
    link = sandbox / "alias"
    link.symlink_to(other.root, target_is_directory=True)

    assert not list(AntigravityAdapter(roots=[]).discover(DiscoveryScope()))
    explicit = AntigravityAdapter(roots=[other.root, link, str(other.root) + os.sep])
    roots, rejected = explicit.resolve_roots()
    assert len(roots) == 1 and not rejected and roots[0].explicit
    assert one(explicit).native_id == cid(2)

    monkeypatch.setenv("ANTIGRAVITY_ROOTS", os.pathsep.join([str(other.root), str(link)]))
    assert [r.native_id for r in AntigravityAdapter().discover(DiscoveryScope())] == [cid(2)]
    assert [r.native_id for r in AntigravityAdapter(roots=[app.root]).discover(DiscoveryScope())] == [cid(2)]
    assert [r["code"] for r in AntigravityAdapter(environ={"ANTIGRAVITY_ROOTS": "relative/dir"}).probe_roots()] == [
        "root_not_absolute"
    ]


def test_store_id_collision_refuses_both_roots(sandbox, app, repo, monkeypatch):
    cli = AntigravityStore(sandbox / ".gemini" / "antigravity-cli")
    app.conversation(cid(1), uris(repo))
    cli.conversation(cid(2), uris(repo))
    monkeypatch.setattr(module, "store_id_for", lambda root: "0" * 16)
    adapter = AntigravityAdapter()
    roots, rejected = adapter.resolve_roots()
    assert not [r for r in roots if r.path.is_dir()]
    assert [r["code"] for r in rejected if r["surface"] != "antigravity_ide"] == ["store_id_collision"] * 2
    assert not list(adapter.discover(DiscoveryScope()))
    assert adapter.probe().health == "unsupported" and adapter.probe().error == "store_id_collision"


class _FsSpy:
    """Record every path handed to the filesystem entry points Python code goes through."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch):
        self.paths: list[str] = []
        for owner, name in [
            (os, "stat"),
            (os, "lstat"),
            (os, "scandir"),
            (os, "listdir"),
            (os, "open"),
            (os, "access"),
            (os, "readlink"),
            (builtins, "open"),
            (sqlite3, "connect"),
        ]:
            original = getattr(owner, name)

            def wrapper(target=None, *args, _original=original, **kwargs):
                if isinstance(target, (str, bytes, os.PathLike)):
                    self.paths.append(os.fsdecode(target))
                return _original(target, *args, **kwargs) if target is not None else _original(*args, **kwargs)

            monkeypatch.setattr(owner, name, wrapper)

    def under(self, base: Path) -> list[str]:
        marker = os.sep + base.name
        return [p for p in self.paths if (marker + os.sep) in p + os.sep]


def test_t3_store_is_untouched_unless_opted_in(sandbox, app, repo, monkeypatch):
    t3_data = sandbox / ".t3" / "userdata"
    acp = AntigravityStore(t3_data / "providers" / "antigravity" / "abc123" / "antigravity-acp", parents=False)
    acp.conversation(cid(9), uris(repo), title="acp")
    acp.transcript(cid(9), qa(0, "acp question", "acp answer"))
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "question", "answer"))

    with monkeypatch.context() as patch:
        spy = _FsSpy(patch)
        for adapter in (AntigravityAdapter(), AntigravityAdapter(t3_data_dir=t3_data)):
            adapter.probe()
            adapter.dump_schema()
            (ref,) = adapter.discover(DiscoveryScope())
            adapter.read_delta(ref, None)
        assert spy.paths and not spy.under(sandbox / ".t3")

    opted = AntigravityAdapter(include_t3_acp=True, t3_data_dir=t3_data)
    refs = {r.surface: r for r in opted.discover(DiscoveryScope())}
    assert set(refs) == {"antigravity_app", "antigravity_acp"}
    assert refs["antigravity_acp"].store_id != refs["antigravity_app"].store_id
    assert [e.text for e in opted.read_delta(refs["antigravity_acp"], None).events] == ["acp question", "acp answer"]
    # the ACP store has no conversation_parents table and is healthy all the same
    assert {d["surface"]: d["status"] for d in opted.probe_roots() if d["code"] == "ok"} == {
        "antigravity_app": "healthy",
        "antigravity_acp": "healthy",
    }


# ---------------------------------------------------------------------------
# Read-only SQLite
# ---------------------------------------------------------------------------


@pytest.fixture
def connections(monkeypatch):
    opened: list[str] = []
    connect = sqlite3.connect

    def observe(target, /, *args, **kwargs):
        if kwargs.get("uri"):
            opened.append(str(target))
        return connect(target, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", observe)
    return opened


@pytest.mark.parametrize("journal", ["DELETE", "WAL"])
def test_closed_database_is_read_immutable_without_side_files(sandbox, repo, connections, journal):
    store = AntigravityStore(sandbox / ".gemini" / "antigravity", journal=journal)
    store.conversation(cid(1), uris(repo))
    assert not store.sidecars()
    before = sorted(p.name for p in store.root.iterdir())
    adapter = AntigravityAdapter()
    assert adapter.probe().health == "healthy" and one(adapter).native_id == cid(1)
    assert connections and all("mode=ro&immutable=1" in u for u in connections)
    assert sorted(p.name for p in store.root.iterdir()) == before and not store.sidecars()


def test_live_wal_is_read_through_the_existing_index(sandbox, repo, connections):
    store = AntigravityStore(sandbox / ".gemini" / "antigravity", journal="WAL")
    writer = store.connect()
    try:
        writer.execute("PRAGMA wal_autocheckpoint=0")
        store.conversation(cid(1), uris(repo), db=writer)
        writer.commit()
        assert Path(str(store.db) + "-wal").stat().st_size > 0 and Path(str(store.db) + "-shm").exists()
        assert one(AntigravityAdapter()).native_id == cid(1)  # the row only exists in the WAL
        assert connections and all("mode=ro" in u and "immutable=1" not in u for u in connections)

        # The same pending WAL without its index: refuse instead of missing frames or creating a file.
        copy = sandbox / "copy"
        copy.mkdir()
        for name in (store.db.name, store.db.name + "-wal"):
            shutil.copy2(store.root / name, copy / name)
        (copy / "brain").mkdir()
        listing = sorted(p.name for p in copy.iterdir())
        connections.clear()
        with pytest.raises(SourceFormatError, match="^pending_wal_unreadable$"):
            with open_sqlite_readonly(copy / store.db.name):
                pass
        assert not connections  # never even opened, in particular not with immutable=1
        broken = AntigravityAdapter(roots=[copy])
        assert [(d["status"], d["code"]) for d in broken.probe_roots()] == [("unsupported", "pending_wal_unreadable")]
        assert broken.probe().health == "unsupported" and not list(broken.discover(DiscoveryScope()))
        assert sorted(p.name for p in copy.iterdir()) == listing
    finally:
        writer.close()


def test_sqlite_error_codes_and_retry(sandbox, app, repo):
    with pytest.raises(SourceFormatError, match="^db_missing$"):
        with open_sqlite_readonly(sandbox / "absent.db"):
            pass
    garbage = sandbox / "garbage.db"
    garbage.write_bytes(b"not a database at all" * 64)
    with pytest.raises(SourceFormatError, match="^db_unreadable$"):
        with open_sqlite_readonly(garbage):
            pass

    app.conversation(cid(1), uris(repo))
    calls = []

    def reader(limit):
        def read(conn):
            calls.append(1)
            if len(calls) <= limit:  # a client writes while we read
                st = app.db.stat()
                os.utime(app.db, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000_000))
            return conn.execute("SELECT count(*) FROM conversation_summaries").fetchone()[0]

        return read

    assert read_sqlite_readonly(app.db, reader(1)) == 1 and len(calls) == 2  # first result discarded, read again
    calls.clear()
    with pytest.raises(SourceFormatError, match="^source_busy$"):
        read_sqlite_readonly(app.db, reader(2))
    assert len(calls) == 2

    def sidecar_appears(data):
        def read(conn):
            calls.append(1)
            if len(calls) == 1:  # the sidecar appears once; rewriting it on the retry would be a second change
                Path(str(app.db) + "-wal").write_bytes(data)
            return 1

        return read

    calls.clear()
    assert read_sqlite_readonly(app.db, sidecar_appears(b"")) == 1 and len(calls) == 2  # an empty WAL holds nothing
    Path(str(app.db) + "-wal").unlink()
    calls.clear()
    with pytest.raises(SourceFormatError, match="^pending_wal_unreadable$"):  # the retry finds frames it cannot read
        read_sqlite_readonly(app.db, sidecar_appears(b"frames"))
    assert len(calls) == 1 and app.sidecars() == [app.db.name + "-wal"]
    Path(str(app.db) + "-wal").unlink()

    wal = AntigravityStore(sandbox / "walstore", journal="WAL")
    Path(str(wal.db) + "-journal").write_bytes(b"")
    with pytest.raises(SourceFormatError, match="^source_busy$"):
        with open_sqlite_readonly(wal.db):
            pass
    assert wal.sidecars() == [wal.db.name + "-journal"]


# ---------------------------------------------------------------------------
# probe / dump_schema
# ---------------------------------------------------------------------------


def test_probe_health_per_root(sandbox, repo):
    assert AntigravityAdapter().probe().health == "unsupported"
    assert AntigravityAdapter().probe().error == "not_installed"

    app = AntigravityStore(sandbox / ".gemini" / "antigravity", parents=False)
    adapter = AntigravityAdapter()
    result = adapter.probe()
    assert result.health == "healthy" and not result.warnings and result.adapter == "antigravity"

    AntigravityStore(sandbox / ".gemini" / "antigravity-cli", brain=False)
    details = {d["surface"]: (d["status"], d["code"]) for d in adapter.probe_roots()}
    assert details == {
        "antigravity_app": ("healthy", "ok"),
        "antigravity_cli": ("degraded", "brain_missing"),
        "antigravity_ide": ("unsupported", "not_installed"),
    }
    assert all(set(d) == {"id", "surface", "status", "code"} for d in adapter.probe_roots())
    assert adapter.probe().health == "degraded"

    with app.session() as db:
        db.execute("ALTER TABLE conversation_summaries DROP COLUMN workspace_uris")
    assert dict((d["surface"], d["code"]) for d in adapter.probe_roots())["antigravity_app"] == "schema_unsupported"
    assert adapter.probe().health == "degraded"  # the CLI root still works
    only = AntigravityAdapter(roots=[app.root])
    assert only.probe().health == "unsupported" and only.probe().error == "schema_unsupported"
    missing = AntigravityAdapter(roots=[sandbox / "nowhere"])
    assert [(d["status"], d["code"]) for d in missing.probe_roots()] == [("unsupported", "root_missing")]


def test_only_whitelisted_columns_are_selected(app, repo, monkeypatch):
    app.conversation(cid(1), uris(repo), title="visible title")
    app.transcript(cid(1), qa(0, "question", "answer"))
    statements: list[str] = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr(sqlite3, "connect", traced)
    adapter = AntigravityAdapter()
    adapter.probe()
    ref = one(adapter)
    batch = adapter.read_delta(ref, None)
    selects = [s for s in statements if "conversation_summaries" in s and s.lstrip().upper().startswith("SELECT")]
    assert selects and not any("*" in s for s in selects)
    joined = " ".join(statements).lower()
    assert not any(word in joined for word in ("preview", "raw_summary", "conversations_fts"))
    assert ref.title == "visible title" and not leaked((ref, ref.metadata, batch))


def test_dump_schema_carries_structure_only(sandbox, app, repo):
    secret_title = "Quarterly numbers for the launch"
    app.conversation(cid(1), uris(repo), title=secret_title)
    app.transcript(cid(1), tool_turn(0, "private question text", "private answer text", repo))
    app.forbidden_files(cid(1))
    app.artifact(cid(1), "plan.md")
    dump = AntigravityAdapter().dump_schema()
    text = json.dumps(dump, ensure_ascii=False)
    for forbidden in (
        str(sandbox),
        sandbox.name,
        cid(1),
        secret_title,
        "private question",
        "private answer",
        "demo-app",
        "project-demo",
        "plan.md",
        "file://",
        *CANARIES,
    ):
        assert forbidden not in text
    (root,) = [r for r in dump["roots"] if r["code"] == "ok"]
    assert root["surface"] == "antigravity_app" and "id" not in root
    assert root["sidecars"] == {"wal": False, "shm": False, "journal": False}
    tables = root["tables"]
    # Counts are bucketed at the source (the service buckets once more): never an exact number.
    assert tables["conversation_summaries"]["rows"] == "1-9" and tables["conversation_parents"]["rows"] == "0"
    names = {c["name"] for c in tables["conversation_summaries"]["columns"]}
    assert {"conversation_id", "workspace_uris", "last_modified_time", "preview"} <= names
    shape = root["transcripts"]
    assert (shape["conversations"], shape["full"], shape["compact"]) == ("1-9", "1-9", "0")
    assert set(shape["record_keys"]) == {"USER_INPUT", "PLANNER_RESPONSE", "GENERIC"}
    assert "thinking" in shape["record_keys"]["PLANNER_RESPONSE"]  # the key name, never its value


# ---------------------------------------------------------------------------
# workspace_uris and attribution
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("uri", "expected"),
    [
        ("file:///Users/alice/repo", "/Users/alice/repo"),
        ("file://localhost/Users/alice/repo/", "/Users/alice/repo"),
        ("file:/Users/alice/repo", "/Users/alice/repo"),
        ("file:///Users/alice/my%20repo", "/Users/alice/my repo"),
        ("file:///Users/alice/%E9%A1%B9%E7%9B%AE", "/Users/alice/项目"),
        ("file:///Users/alice/a%2520b", "/Users/alice/a%20b"),  # decoded exactly once
        ("file:///Users/alice/a;b", "/Users/alice/a;b"),
        ("file:///C:/Users/alice/repo", "C:/Users/alice/repo"),
        ("file:///c%3A/Users/alice/repo", "c:/Users/alice/repo"),
        ("FILE:///D:/", "D:/"),
    ],
)
def test_file_uri_accepted(uri, expected):
    assert file_uri_to_path(uri) == (expected, "")


@pytest.mark.parametrize(
    ("uri", "reason"),
    [
        ("file://fileserver/share/repo", "remote_host"),
        ("file://localhost:8080/repo", "remote_host"),
        ("file://alice:secret@localhost/repo", "credentials_not_allowed"),
        ("file:///Users/alice/repo?token=1", "query_not_allowed"),
        ("file:///Users/alice/repo#L10", "fragment_not_allowed"),
        ("file:///Users/alice/re%00po", "control_character"),
        ("file:///Users/alice/re\x00po", "control_character"),
        ("file:relative/repo", "not_absolute"),
        ("file:////fileserver/share", "unverified_unc"),
        ("file:///%5C%5Cfileserver/share", "unverified_unc"),
        ("file:///Users/alice/../bob", "path_traversal"),
        ("file:///Users/alice/%FF", "invalid_encoding"),
        ("https://example.com/repo", "unsupported_scheme"),
        ("vscode-remote://ssh/repo", "unsupported_scheme"),
        ("/Users/alice/repo", "unsupported_scheme"),
        ("", "empty_uri"),
        (None, "empty_uri"),
        (17, "empty_uri"),
    ],
)
def test_file_uri_rejected(uri, reason):
    assert file_uri_to_path(uri) == (None, reason)


def test_workspace_uris_encodings():
    assert parse_workspace_uris('["file:///Users/alice/repo"]') == (["/Users/alice/repo"], [])
    assert parse_workspace_uris("file:///Users/alice/repo") == (["/Users/alice/repo"], [])
    assert parse_workspace_uris(b'["file:///Users/alice/repo"]') == (["/Users/alice/repo"], [])
    assert parse_workspace_uris("") == ([], []) and parse_workspace_uris(None) == ([], [])
    assert parse_workspace_uris("[]") == ([], [])
    for unknown in ("/Users/alice/repo", '{"a": 1}', "[not json", b"\xff\xfe", 12, '"file:///x"'):
        assert parse_workspace_uris(unknown) == ([], ["unknown_encoding"]), unknown
    paths, issues = parse_workspace_uris(
        '["file:///a/one", "https://example.com", "file:///a/two", 5, "file:///a/one"]'
    )
    assert paths == ["/a/one", "/a/two"] and issues == ["unsupported_scheme", "empty_uri"]


def test_attribution_reports_every_workspace(sandbox, app, repo):
    notes = sandbox / "projects" / "research-notes"
    (repo / "pkg").mkdir()
    notes.mkdir()
    cases = {
        1: (uris(repo), "ok"),
        2: (repo.as_uri(), "ok"),
        3: ("", "unattributed"),
        4: (uris(repo, notes), "ambiguous_workspace"),
        5: (uris(repo, repo / "pkg"), "ok"),
        6: (uris(repo, "https://example.com/x"), "workspace_unverified"),
        7: ("garbage", "workspace_unverified"),
        8: (uris(repo, sandbox / ".ssh" / "keys"), "forbidden_root"),
        9: (uris(sandbox), "forbidden_root"),
        10: (uris(repo, sandbox / "projects" / "unregistered"), "workspace_unverified"),
        11: (uris(sandbox / "projects" / "unregistered"), "unattributed"),
        12: (uris(notes, sandbox / ".t3" / "userdata" / "x"), "forbidden_root"),
    }
    for n, (raw, _) in cases.items():
        app.conversation(cid(n), raw)
    scope = DiscoveryScope(allowed_roots=[str(repo), str(notes)])
    refs = {r.native_id: r for r in AntigravityAdapter().discover(scope)}
    assert {n: refs[cid(n)].metadata["attribution_code"] for n in cases} == {n: c for n, (_, c) in cases.items()}

    single = refs[cid(1)]
    assert single.cwd == str(repo) and single.metadata["workspace_paths"] == [str(repo)]
    assert single.metadata["attributed"] and single.metadata["matched_root"] == str(repo)
    assert single.metadata["root_path"] == os.path.realpath(app.root) and single.metadata["parent_native_id"] is None
    assert single.updated_at == MODIFIED_RFC3339
    assert refs[cid(2)].cwd == str(repo)
    # several workspaces: never just the first one
    assert refs[cid(4)].cwd is None and refs[cid(4)].metadata["workspace_paths"] == [str(repo), str(notes)]
    assert refs[cid(5)].cwd is None and refs[cid(5)].metadata["matched_root"] == str(repo)
    assert refs[cid(5)].metadata["attributed"]
    assert refs[cid(6)].cwd is None and refs[cid(6)].metadata["workspace_paths"] == [str(repo)]
    assert refs[cid(6)].metadata["workspace_issues"] == ["unsupported_scheme"]
    assert refs[cid(7)].metadata["workspace_issues"] == ["unknown_encoding"]
    assert refs[cid(8)].cwd is None and refs[cid(8)].metadata["forbidden_reason"] == "sensitive_dir"
    assert len(refs[cid(8)].metadata["workspace_paths"]) == 2
    assert refs[cid(9)].metadata["forbidden_reason"] == "home_dir"
    assert refs[cid(11)].cwd and not refs[cid(11)].metadata["attributed"]
    assert refs[cid(12)].metadata["forbidden_reason"] == "sensitive_dir"

    strict = DiscoveryScope(allowed_roots=[str(repo), str(notes)], include_unattributed=False)
    assert {r.native_id for r in AntigravityAdapter().discover(strict)} == {cid(1), cid(2), cid(5)}
    late = DiscoveryScope(since_iso="2027-01-01T00:00:00Z")
    assert not list(AntigravityAdapter().discover(late))


def test_discover_reads_no_conversation_file(app, repo, monkeypatch):
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "question", "answer"))
    app.forbidden_files(cid(1))
    spy = _FsSpy(monkeypatch)
    assert one(AntigravityAdapter()).native_id == cid(1)
    assert not spy.under(app.root / "brain") and not spy.under(app.root / "scratch")


# ---------------------------------------------------------------------------
# Lineage
# ---------------------------------------------------------------------------


def test_verified_child_is_a_substream(sandbox, app, repo):
    other = sandbox / "projects" / "research-notes"
    other.mkdir()
    app.conversation(cid(1), uris(repo), title="parent")
    app.conversation(cid(2), uris(repo), title="child", parent=cid(1))
    app.conversation(cid(3), "", title="grandchild", parent_edge=cid(2))  # only in conversation_parents
    app.conversation(cid(4), uris(other), parent=cid(1))  # another project
    app.conversation(cid(5), uris(repo), parent=cid(1))  # no transcript
    app.transcript(cid(1), qa(0, "parent question", "parent answer"))
    app.transcript(cid(2), qa(0, "delegated work", "child answer"))
    app.transcript(cid(3), qa(0, "nested work", "grandchild answer"))
    app.transcript(cid(4), qa(0, "foreign question", "foreign answer"))
    adapter = AntigravityAdapter()
    refs = {r.native_id: r for r in adapter.discover(DiscoveryScope())}
    assert set(refs) == {cid(1), cid(4)}
    assert refs[cid(4)].metadata["lineage_code"] == "parent_cross_project"
    assert refs[cid(4)].metadata["parent_native_id"] == cid(1) and refs[cid(4)].metadata["has_unverified_origin"]

    batch = adapter.read_delta(refs[cid(1)], None)
    streams = {s.local_stream_key: s for s in batch.streams}
    assert set(streams) == {"main", f"subagent:{cid(2)}", f"subagent:{cid(3)}"}
    assert streams[f"subagent:{cid(2)}"].parent_local_key == "main" and streams["main"].kind == "main"
    assert streams[f"subagent:{cid(3)}"].parent_local_key == f"subagent:{cid(2)}"
    assert all(s.kind == "subagent" for k, s in streams.items() if k != "main")
    tasks = {t.local_task_key: t for t in batch.tasks}
    assert tasks[f"spawn:{cid(2)}"].child_local_stream_key == f"subagent:{cid(2)}"
    assert tasks[f"spawn:{cid(5)}"].child_local_stream_key is None
    assert f"spawn:{cid(4)}" not in tasks and "foreign" not in repr(batch.events)
    assert batch.completeness == "partial"
    assert "subagent_truncated:parent_cross_project" in batch.parse_warnings
    assert "subagent_truncated:transcript_missing" in batch.parse_warnings
    assert not batch.has_unverified_origin
    child = [e for e in batch.events if e.local_stream_key == f"subagent:{cid(2)}"]
    assert [(e.source_event_key, e.type, e.turn_key) for e in child] == [
        (f"{cid(2)}:step:0:user:0", "system_notification", f"{cid(2)}:user:0"),
        (f"{cid(2)}:step:1:assistant:0", "assistant_final", f"{cid(2)}:user:0"),
    ]
    assert len({e.source_event_key for e in batch.events}) == len(batch.events)

    foreign = adapter.read_delta(refs[cid(4)], None)
    assert foreign.has_unverified_origin and "parent_cross_project" in foreign.parse_warnings


def test_conflict_cycle_and_unknown_parent_fail_closed(app, repo):
    app.conversation(cid(1), uris(repo))
    app.conversation(cid(2), uris(repo), parent=cid(1), parent_edge=cid(3))  # the two sources disagree
    app.conversation(cid(3), uris(repo))
    app.conversation(cid(4), uris(repo), parent=cid(99))  # parent not in this store
    app.conversation(cid(5), uris(repo), parent=cid(6))
    app.conversation(cid(6), uris(repo), parent=cid(5))
    app.conversation(cid(7), uris(repo), parent=cid(1), parent_edge=cid(1))  # agreeing sources are fine
    for n in range(1, 8):
        app.transcript(cid(n), qa(0, f"question {n}", f"answer {n}"))
    adapter = AntigravityAdapter()
    refs = {r.native_id: r for r in adapter.discover(DiscoveryScope())}
    codes = {n: refs[cid(n)].metadata["lineage_code"] for n in (1, 2, 3, 4, 5, 6)}
    assert codes == {
        1: None,
        2: "parent_conflict",
        3: None,
        4: "parent_unknown",
        5: "parent_cycle",
        6: "parent_cycle",
    }
    assert cid(7) not in refs and refs[cid(2)].metadata["parent_native_id"] == cid(1)
    for n in (2, 4, 5, 6):
        batch = adapter.read_delta(refs[cid(n)], None)
        assert batch.has_unverified_origin and [e.text for e in batch.events][:1] == [f"question {n}"]
    parent = adapter.read_delta(refs[cid(1)], None)
    assert {s.local_stream_key for s in parent.streams} == {"main", f"subagent:{cid(7)}"}
    assert parent.completeness == "partial" and "subagent_truncated:parent_conflict" in parent.parse_warnings
    assert "question 2" not in repr(parent.events) and not parent.has_unverified_origin
    # a cycle terminates and is never merged into either side
    assert {s.local_stream_key for s in adapter.read_delta(refs[cid(5)], None).streams} == {"main"}


def test_lineage_depth_is_bounded(app, repo, monkeypatch):
    monkeypatch.setattr(module, "MAX_LINEAGE_DEPTH", 3)
    for n in range(1, 8):
        app.conversation(cid(n), uris(repo), parent=cid(n - 1) if n > 1 else "")
        app.transcript(cid(n), qa(0, f"question {n}", f"answer {n}"))
    adapter = AntigravityAdapter()
    refs = {r.native_id: r for r in adapter.discover(DiscoveryScope())}
    assert refs[cid(5)].metadata["lineage_code"] == "parent_depth_exceeded"
    batch = adapter.read_delta(refs[cid(1)], None)
    assert len(batch.streams) == 4 and batch.completeness == "partial"


# ---------------------------------------------------------------------------
# read_delta
# ---------------------------------------------------------------------------


def test_events_are_mapped_and_stripped(app, repo, monkeypatch):
    app.conversation(cid(1), uris(repo), title="demo")
    records = [
        user(0, "ignored injection", source="SYSTEM_INJECTED"),
        planner(1, "before any question"),
        *tool_turn(2, "<system-reminder>hidden</system-reminder>please fix the bug", "fixed it", repo),
        system(7, "CONTEXT_COMPACTED"),
        system(8, "INTERNAL_PROMPT"),
        user(9, "second question", media=[{"mime_type": "image/png", "uri": "file:///x.png"}]),
        planner(10, "half way", status="RUNNING"),
        generic(11),
        {"step_index": 12, "type": "BRAND_NEW_KIND", "content": "x"},
        planner(13, None, tools=[("mystery_tool", {"blob": ARGS_CANARY})]),
        planner(
            14,
            [{"type": "thinking", "text": "CANARY-reasoning-7f3a part"}, {"type": "text", "text": "almost done"}],
            reasoning_content="CANARY-reasoning-7f3a nested",
            metadata={"thought_signature": "CANARY-reasoning-7f3a sig", "kept": 1},
        ),
    ]
    app.transcript(cid(1), records)
    forbidden = app.forbidden_files(cid(1))
    adapter = AntigravityAdapter()
    ref = one(adapter)
    spy = _FsSpy(monkeypatch)
    batch = adapter.read_delta(ref, None)

    assert types(batch) == [
        ("step:1:assistant:0", "assistant_progress"),
        ("step:2:user:0", "user_message"),
        ("step:3:assistant:0", "assistant_progress"),
        ("step:3:tool:0", "tool_summary"),
        ("step:3:tool:1", "tool_summary"),
        ("step:4:tool_result:0", "tool_summary"),
        ("step:5:tool_result:0", "tool_summary"),
        ("step:6:assistant:0", "assistant_final"),
        ("step:7:system:0", "system_notification"),
        ("step:9:user:0", "user_message"),
        ("step:10:assistant:0", "assistant_progress"),
        ("step:13:tool:0", "tool_summary"),
        ("step:14:assistant:0", "assistant_final"),
    ]
    by_key = {e.source_event_key: e for e in batch.events}
    assert [e.ordinal for e in batch.events] == list(range(1, 14))
    assert by_key["step:1:assistant:0"].turn_key is None
    assert {e.turn_key for k, e in by_key.items() if 2 <= int(k.split(":")[1]) <= 7} == {"user:2"}
    assert by_key["step:14:assistant:0"].turn_key == "user:9"
    assert by_key["step:2:user:0"].text == "please fix the bug"
    assert by_key["step:9:user:0"].flags == ["media_omitted"]
    assert by_key["step:3:tool:0"].text == "read_file: src/app.py"
    assert by_key["step:3:tool:0"].tool_paths == [f"{repo}/src/app.py"]
    assert by_key["step:3:tool:1"].text == "run_command: pytest"
    assert by_key["step:4:tool_result:0"].text == "read_file: done"
    assert by_key["step:5:tool_result:0"].text == "run_command: failed"
    assert by_key["step:5:tool_result:0"].flags == ["status:failed", "exit_code:1"]
    assert by_key["step:7:system:0"].text == "[context compacted]"
    assert by_key["step:13:tool:0"].text == "tool" and by_key["step:13:tool:0"].flags == ["tool_unlisted"]
    assert by_key["step:14:assistant:0"].text == "almost done"
    assert all(e.cwd == str(repo) and e.source_surface == "antigravity_app" for e in batch.events)
    assert all(e.created_at.endswith("Z") for e in batch.events)

    assert not leaked(batch) and str(repo) not in " ".join(e.text or "" for e in batch.events)
    assert batch.completeness == "partial"  # an unknown record type cannot be vouched for
    assert {"unknown_event_type:1", "system_message_withheld:1", "injected_input_ignored:1"} <= set(
        batch.parse_warnings
    )
    assert "uncorrelated_tool_output:1" in batch.parse_warnings
    (stream,) = batch.streams
    assert (stream.local_stream_key, stream.kind, stream.title, stream.status) == ("main", "main", "demo", "completed")
    assert batch.provider_bindings == [
        {
            "kind": "native_session",
            "driver": "antigravity",
            "native_id": cid(1),
            "store_id": ref.store_id,
            "strength": "strong",
            "surfaces": ["antigravity_app"],
        }
    ]
    assert batch.cwds_observed == [str(repo)]
    opened = set(spy.paths)
    assert not any(str(f) in opened for f in forbidden)
    assert not any(os.sep + "scratch" in p or p.endswith(".pb") for p in opened)


def test_strip_reasoning_is_recursive():
    record = {
        "thinking": "x",
        "Thinking_Signature": "x",
        "reasoningContent": "x",
        "content": [{"type": "thinking", "text": "x"}, {"type": "text", "text": "kept"}, None],
        "tool_calls": [{"name": "t", "args": {"thought": "x", "Path": "/a", "nested": [{"reasoning": "x", "k": 1}]}}],
    }
    assert strip_reasoning(record) == {
        "content": [{"type": "text", "text": "kept"}, None],
        "tool_calls": [{"name": "t", "args": {"Path": "/a", "nested": [{"k": 1}]}}],
    }


def test_sensitive_and_cross_conversation_references_reach_the_gate(sandbox, app, repo):
    app.conversation(cid(1), uris(repo))
    other_brain = app.root / "brain" / cid(2) / "plan.md"
    app.transcript(
        cid(1),
        [
            user(0, "look around"),
            planner(
                1,
                tools=[
                    ("read_file", {"Path": str(sandbox / ".ssh" / "id_ed25519")}),
                    ("run_command", {"CommandLine": "cat .env && ls"}),
                    ("read_file", {"Path": str(other_brain)}),
                    ("mystery_tool", {"Target": {"deep": ["~/.aws/credentials"]}, "ConversationId": cid(3)}),
                    ("read_file", {"Path": str(app.root / "brain" / cid(1) / "notes.md")}),
                    ("search_web", {"query": "how to parse a file"}),
                ],
            ),
            *[generic(n) for n in range(2, 8)],
            planner(8, "done"),
        ],
    )
    adapter = AntigravityAdapter()
    batch = adapter.read_delta(one(adapter), None)
    tools = [e for e in batch.events if e.source_event_key.startswith("step:1:tool:")]
    results = [e for e in batch.events if ":tool_result:" in e.source_event_key]
    withheld = [sanitize_tool_event(e.tool_name or "", e.tool_paths, e.text)[0] for e in tools]
    assert withheld[:5] == [WITHHELD_PLACEHOLDER] * 5 and withheld[5] == "search_web"
    assert [sanitize_tool_event(e.tool_name or "", e.tool_paths, e.text)[0] for e in results[:5]] == [
        WITHHELD_PLACEHOLDER
    ] * 5
    assert tools[2].cited_thread_ids == [cid(2)] and results[2].cited_thread_ids == [cid(2)]
    assert tools[3].cited_thread_ids == [cid(3)] and tools[3].tool_paths == ["~/.aws/credentials"]
    assert tools[4].cited_thread_ids == []  # its own conversation directory
    assert tools[5].tool_paths == [] and "parse" not in (tools[5].text or "")
    assert ".gemini" in BLACKLIST_DIRS


def test_write_tools_become_file_changes(app, repo):
    app.conversation(cid(1), uris(repo))
    app.transcript(
        cid(1),
        [
            user(0, "write it"),
            planner(
                1,
                tools=[
                    ("write_to_file", {"TargetFile": f"{repo}/docs/guide.md", "CodeContent": ARGS_CANARY}),
                    ("replace_file_content", {"TargetFile": "src/app.py"}),
                    ("write_to_file", {"TargetFile": str(app.root / "brain" / cid(1) / "plan.md")}),
                ],
            ),
            planner(2, "written"),
        ],
    )
    adapter = AntigravityAdapter()
    batch = adapter.read_delta(one(adapter), None)
    changes = {a.ref_id: a for a in batch.attachments if a.origin == "file_change"}
    assert set(changes) == {f"fc:{repo}/docs/guide.md", f"fc:{repo}/src/app.py"}
    change = changes[f"fc:{repo}/docs/guide.md"]
    assert (change.logical_path_hint, change.message_key) == ("docs/guide.md", "step:1:tool:0")
    assert batch.events[1].text == "write_to_file: docs/guide.md" and not leaked(batch)


def test_final_answer_needs_a_finished_turn(app, repo):
    app.conversation(cid(1), uris(repo))
    adapter = AntigravityAdapter()
    cases = {
        "done": ([user(0, "q"), planner(1, "a")], "assistant_final", "completed"),
        "tool_after": (
            [user(0, "q"), planner(1, "a"), planner(2, tools=[("search_web", {})])],
            "assistant_progress",
            "running",
        ),
        "same_record": ([user(0, "q"), planner(1, "a", tools=[("search_web", {})])], "assistant_progress", "running"),
        "unknown_status": ([user(0, "q"), planner(1, "a", status="STREAMING")], "assistant_progress", "running"),
        "missing_status": ([user(0, "q"), planner(1, "a", status="")], "assistant_progress", "running"),
        "output_after": ([user(0, "q"), planner(1, "a"), generic(2)], "assistant_progress", "running"),
    }
    for name, (records, expected, status) in cases.items():
        app.transcript(cid(1), records)
        batch = adapter.read_delta(one(adapter), None)
        answer = next(e for e in batch.events if e.source_event_key == "step:1:assistant:0")
        assert (answer.type, batch.streams[0].status) == (expected, status), name
    image_only = user(
        0, "<system-reminder>wrapper only</system-reminder>", media=[{"mime_type": "image/png", "uri": "x"}]
    )
    app.transcript(cid(1), [image_only, planner(1, "a"), user(2, "<system-reminder>nothing</system-reminder>")])
    batch = adapter.read_delta(one(adapter), None)
    assert [(e.type, e.text, e.flags) for e in batch.events] == [
        ("user_message", "[attachment omitted]", ["media_omitted"]),
        ("assistant_final", "a", []),
    ]
    app.transcript(cid(1), [*qa(0, "q1", "first"), planner(2, "second"), *qa(3, "q2", "third")])
    batch = adapter.read_delta(one(adapter), None)
    assert [(e.text, e.type) for e in batch.events if "assistant" in e.type] == [
        ("first", "assistant_progress"),
        ("second", "assistant_final"),
        ("third", "assistant_final"),
    ]


def test_missing_transcript_is_a_source_gap(app, repo):
    app.conversation(cid(1), uris(repo))
    adapter = AntigravityAdapter()
    ref = one(adapter)
    for prepare in (lambda: None, lambda: app.brain_dir(cid(1)), lambda: app.logs(cid(1))):
        prepare()
        batch = adapter.read_delta(ref, AdapterCursor(source_key=ref.source_key, byte_offset=10))
        assert batch.ref is ref and batch.source_unavailable and batch.completeness == "unknown"
        assert batch.next_cursor is None and batch.parse_warnings == ["source_gap:transcript_missing"]
        assert not batch.events and not batch.streams and not batch.attachments
    other_store = SourceRef("antigravity", "local", "f" * 16, cid(1))
    assert adapter.read_delta(other_store, None).parse_warnings == ["source_gap:store_unknown"]


def test_full_transcript_never_falls_back_silently(app, repo):
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "compact question", "compact answer"), variant="compact")
    adapter = AntigravityAdapter()
    ref = one(adapter)
    assert [e.text for e in adapter.read_delta(ref, None).events] == ["compact question", "compact answer"]

    full = app.logs(cid(1)) / "transcript_full.jsonl"
    full.write_text("{broken\nalso broken\n", encoding="utf-8")
    with pytest.raises(SourceFormatError, match="^transcript_full_corrupt$"):
        adapter.read_delta(ref, None)

    full.unlink()
    full.mkdir()
    with pytest.raises(SourceFormatError, match="^transcript_full_unsafe$"):
        adapter.read_delta(ref, None)
    full.rmdir()

    real = app.root / "elsewhere.jsonl"
    real.write_text(json.dumps(user(0, "linked")) + "\n", encoding="utf-8")
    full.symlink_to(real)
    with pytest.raises(SourceFormatError, match="^transcript_full_unsafe$"):
        adapter.read_delta(ref, None)
    full.unlink()

    if os.geteuid() != 0:
        app.transcript(cid(1), qa(0, "full question", "full answer"))
        full.chmod(0)
        try:
            with pytest.raises(SourceFormatError, match="^transcript_full_unreadable$"):
                adapter.read_delta(ref, None)
        finally:
            full.chmod(0o644)

    # a damaged line inside an otherwise readable file is reported, not hidden
    app.transcript(cid(1), qa(0, "full question", "full answer"))
    with full.open("a", encoding="utf-8") as fh:
        fh.write("{broken\n")
    batch = adapter.read_delta(ref, None)
    assert [e.text for e in batch.events] == ["full question", "full answer"]
    assert batch.completeness == "partial" and any("corrupt_line" in w for w in batch.parse_warnings)


def test_conversation_id_and_links_cannot_escape_the_root(sandbox, app, repo):
    app.conversation(cid(1), uris(repo))
    outside = sandbox / "outside" / "brain-copy"
    (outside / ".system_generated" / "logs").mkdir(parents=True)
    (outside / ".system_generated" / "logs" / "transcript_full.jsonl").write_text(
        json.dumps(user(0, "outside text")) + "\n", encoding="utf-8"
    )
    adapter = AntigravityAdapter()
    ref = one(adapter)
    for bad in ("../outside", "..", ".", "a/b", "a\\b", "", "x" * 200, ".hidden"):
        batch = adapter.read_delta(SourceRef("antigravity", "local", ref.store_id, bad), None)
        assert batch.parse_warnings == ["source_gap:invalid_conversation_id"] and not batch.events
    (app.root / "brain" / cid(1)).symlink_to(outside, target_is_directory=True)
    with pytest.raises(SourceFormatError, match="^transcript_path_unsafe$"):
        adapter.read_delta(ref, None)
    with app.session() as db:
        db.execute("UPDATE conversation_summaries SET conversation_id='../outside'")
    assert not list(adapter.discover(DiscoveryScope()))


# ---------------------------------------------------------------------------
# Cursor, variants, completeness
# ---------------------------------------------------------------------------


def test_compact_to_full_keeps_event_identity(app, repo):
    app.conversation(cid(1), uris(repo))
    records = tool_turn(0, "please fix the bug", "fixed it", repo)
    compact = [dict(r) for r in records]
    compact[2]["truncated_fields"] = ["content"]
    app.transcript(cid(1), compact, variant="compact")
    adapter = AntigravityAdapter()
    ref = one(adapter)

    first = adapter.read_delta(ref, None)
    assert first.completeness == "partial" and "degraded:compact_transcript" in first.parse_warnings
    assert "truncated_fields" in first.parse_warnings
    extra = first.next_cursor.extra
    assert (extra["variant"], extra["format_version"], extra["last_step_index"], extra["truncated_seen"]) == (
        "compact",
        1,
        4,
        True,
    )
    assert first.next_cursor.generation == 0 and first.next_cursor.byte_offset > 0
    assert not adapter.read_delta(ref, first.next_cursor).events  # nothing new

    app.transcript(cid(1), records, variant="full")
    second = adapter.read_delta(ref, first.next_cursor)
    assert second.next_cursor.generation == 1 and second.next_cursor.extra["variant"] == "full"
    assert second.next_cursor.extra["truncated_seen"] is False and second.completeness == "complete"
    assert types(second) == types(first) and [e.text for e in second.events] == [e.text for e in first.events]
    assert "variant_changed:compact_to_full" in second.parse_warnings
    assert not adapter.read_delta(ref, second.next_cursor).events

    (app.logs(cid(1)) / "transcript_full.jsonl").unlink()
    third = adapter.read_delta(ref, second.next_cursor)
    assert third.next_cursor.generation == 2 and third.next_cursor.extra["variant"] == "compact"
    assert third.completeness == "partial" and "variant_changed:full_to_compact" in third.parse_warnings
    assert types(third) == types(first)


def test_incremental_reads_and_open_turns(app, repo):
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "first question", "first answer"))
    adapter = AntigravityAdapter()
    ref = one(adapter)
    first = adapter.read_delta(ref, None)
    assert first.completeness == "complete" and first.next_cursor.extra["changed"]
    idle = adapter.read_delta(ref, first.next_cursor)
    assert not idle.events and not idle.next_cursor.extra["changed"]

    app.transcript(cid(1), [user(2, "second question"), planner(3, "working", tools=[("search_web", {})])], append=True)
    open_turn = adapter.read_delta(ref, idle.next_cursor)
    assert types(open_turn) == [
        ("step:2:user:0", "user_message"),
        ("step:3:assistant:0", "assistant_progress"),
        ("step:3:tool:0", "tool_summary"),
    ]
    assert open_turn.streams[0].status == "running" and open_turn.next_cursor.extra["last_step_index"] == 3

    app.transcript(cid(1), [generic(4), planner(5, "second answer")], append=True)
    closed = adapter.read_delta(ref, open_turn.next_cursor)
    # the unfinished turn is read again as a whole, under the same keys
    assert types(closed) == [
        ("step:2:user:0", "user_message"),
        ("step:3:assistant:0", "assistant_progress"),
        ("step:3:tool:0", "tool_summary"),
        ("step:4:tool_result:0", "tool_summary"),
        ("step:5:assistant:0", "assistant_final"),
    ]
    assert {e.turn_key for e in closed.events} == {"user:2"}
    assert not adapter.read_delta(ref, closed.next_cursor).events
    assert types(adapter.read_delta(ref, None))[:2] == types(first)

    # the file is rewritten from scratch: a new generation, the same keys
    app.transcript(cid(1), qa(0, "rewritten question", "rewritten answer"))
    rewritten = adapter.read_delta(ref, closed.next_cursor)
    assert rewritten.next_cursor.generation == closed.next_cursor.generation + 1
    assert types(rewritten) == types(first) and rewritten.events[0].text == "rewritten question"


def test_truncated_fields_and_bad_records_make_it_partial(app, repo):
    app.conversation(cid(1), uris(repo))
    adapter = AntigravityAdapter()
    app.transcript(
        cid(1), [user(0, "q"), planner(1, tools=[("search_web", {})]), generic(2, truncated=True), planner(3, "a")]
    )
    batch = adapter.read_delta(one(adapter), None)
    assert batch.completeness == "partial" and batch.next_cursor.extra["truncated_seen"]

    app.transcript(cid(1), [user(0, "q"), {"type": "PLANNER_RESPONSE", "content": "no index"}, planner(1, "a")])
    batch = adapter.read_delta(one(adapter), None)
    assert batch.completeness == "partial" and "missing_step_index:1" in batch.parse_warnings
    assert [e.text for e in batch.events] == ["q", "a"]

    cut = planner(1, "an answer cut sho", truncated_fields=["content"])
    app.transcript(cid(1), [user(0, "q"), cut], variant="full")
    batch = adapter.read_delta(one(adapter), None)
    assert batch.events[1].type == "assistant_progress" and batch.events[1].flags == ["truncated"]

    app.transcript(cid(1), qa(0, "q", "a"))
    with (app.logs(cid(1)) / "transcript_full.jsonl").open("a", encoding="utf-8") as fh:
        fh.write('{"step_index": 2, "type": "PLANNER_RESPONSE", "content": "half wri')
    batch = adapter.read_delta(one(adapter), None)
    assert batch.completeness == "partial" and [e.text for e in batch.events] == ["q", "a"]


def test_unreadable_index_is_fail_closed_for_reads(app, repo):
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "question", "answer"))
    adapter = AntigravityAdapter()
    ref = one(adapter)
    Path(str(app.db) + "-wal").write_bytes(b"pending frames")
    batch = adapter.read_delta(ref, None)
    assert [e.text for e in batch.events] == ["question", "answer"]
    assert batch.completeness == "partial" and batch.has_unverified_origin
    assert batch.parse_warnings[0] == "index_unavailable:pending_wal_unreadable"
    assert app.sidecars() == [app.db.name + "-wal"]


# ---------------------------------------------------------------------------
# Artifacts
# ---------------------------------------------------------------------------


def test_managed_artifacts(sandbox, app, repo):
    app.conversation(cid(1), uris(repo))
    app.transcript(cid(1), qa(0, "question", "answer"))
    app.forbidden_files(cid(1))
    plan = app.artifact(cid(1), "implementation_plan.md", b"# plan\n")
    app.artifact(cid(1), "diagram.png", b"\x89PNG\r\n")
    app.artifact(cid(1), ".hidden", b"x")
    app.artifact(cid(1), ".env", b"TOKEN=x")
    app.artifact(cid(1), "id_rsa", b"key")
    base = app.brain_dir(cid(1))
    (base / "nested").mkdir()
    (base / "nested" / "deep.md").write_text("deep", encoding="utf-8")
    (base / ".user_uploaded").mkdir()
    (base / ".user_uploaded" / "shot.png").write_bytes(b"x")
    secret = sandbox / "secret.txt"
    secret.write_text("outside", encoding="utf-8")
    (base / "link.md").symlink_to(secret)

    adapter = AntigravityAdapter()
    batch = adapter.read_delta(one(adapter), None)
    artifacts = {a.display_name: a for a in batch.attachments}
    assert set(artifacts) == {"implementation_plan.md", "diagram.png"}
    ref = artifacts["implementation_plan.md"]
    assert (ref.origin, ref.logical_path_hint, ref.mime) == (
        "artifact",
        "artifacts/implementation_plan.md",
        "text/markdown",
    )
    assert ref.local_path == str(Path(os.path.realpath(app.root)) / "brain" / cid(1) / "implementation_plan.md")
    assert ref.ref_id == f"artifact:{cid(1)}:implementation_plan.md"
    assert "artifact_withheld:2" in batch.parse_warnings and not leaked(batch)

    resolved = adapter.resolve_file(ref)
    assert resolved.exists and resolved.error is None and resolved.bytes_size == len(plan.read_bytes())
    for target, error in [
        (base / "link.md", "symlink"),
        (base / "scratch" / "notes.md", "outside_antigravity_roots"),
        (base / "state.pb", "not_an_artifact"),
        (base / "scratch", "not_an_artifact"),
        (base / ".env", "blacklisted"),
        (base / "nested" / "deep.md", "outside_antigravity_roots"),
        (secret, "outside_antigravity_roots"),
        (app.root / "brain" / cid(2) / "missing.md", "missing"),
    ]:
        forged = RawAttachmentRef("x", target.name, local_path=str(target), origin="artifact")
        assert adapter.resolve_file(forged).error == error, target
    relative = RawAttachmentRef("x", "plan.md", local_path="brain/plan.md", origin="artifact")
    assert adapter.resolve_file(relative).error == "no_local_original"
