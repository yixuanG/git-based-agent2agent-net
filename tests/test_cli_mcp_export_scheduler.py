"""S01/S02/S05/S06. Real CLI and FastMCP calls, isolated local transport, no OS installation."""

import asyncio
import html
import json
import plistlib
import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from uuid import uuid4

import pytest
from fixtures import Turn, git, stamp

from team_git import cli, export_static, mcp_server, scheduler
from team_git.delta import BundleView
from team_git.models import EventRecord, FileRecord, RevisionManifest, StreamRecord
from team_git.service import TeamGitService

EXPECTED = {"status", "data", "error_code", "retryable", "request_id"}
TOOLS = {"team_feed", "team_search", "team_read", "team_stage", "team_sync", "team_fork"}


def envelope(result, status):
    assert set(result) == EXPECTED
    assert result["status"] in ([status] if isinstance(status, str) else status), result
    assert type(result["retryable"]) is bool and isinstance(result["data"], dict)
    for name in ("error_code", "request_id"):
        assert result[name] is None or isinstance(result[name], str)
    return result


@pytest.fixture
def invoke(capsys):
    def run(*args, status="ok", suffix=False):
        argv = list(map(str, args))
        argv.insert(len(argv) if suffix else 0, "--json")
        code = cli.main(argv)
        out = capsys.readouterr()
        assert not out.err and len(out.out.splitlines()) == 1
        data = envelope(json.loads(out.out), status)
        assert code == {"error": 1, "held": 2}.get(data["status"], 0)
        return data

    return run


@pytest.fixture
def initialized(invoke, team_home, workspace, t3_store, fake_gitleaks, tmp_path):
    remote = tmp_path / "local origin.git"
    remote.mkdir()
    git(remote, "init", "--bare", "--initial-branch=main")
    args = ["init", "--author", "qa", "--device-id", "mac", "--team-repo-url", remote, "--bootstrap"]
    init = invoke(*args)["data"]
    assert init["push"]["ok"] and init["bootstrapped"]
    # OpenSSH's optional trailing comment is not part of the device identity.
    assert invoke(*args)["data"]["public_key"].split()[:2] == init["public_key"].split()[:2]
    reg = invoke(
        "register", "bid", "--root", workspace, "--t3-project-id", "proj", "--enabled-at", stamp(-1), "--source", "t3"
    )
    assert reg["data"]["project"]["enabled_sources"] == ["t3"]
    t3_store.thread("session", title="Office relay")
    t3_store.qa("session", 1, "文书接力", "answerword", attachments=[t3_store.attach("note.txt", b"offline document")])
    return remote


def publish(invoke):
    args = ["stage", "--thread", "session", "--now", "--request-id", "write-1"]
    result = invoke(*args, status="published")
    assert result["request_id"] == "write-1"
    assert result["data"]["pushed"]
    repeat = invoke(*args, status="published")
    assert repeat["data"]["commit"] == result["data"]["commit"] and repeat["request_id"] == "write-1"
    return result["data"]["share_id"], result["data"]["revision_id"]


def test_S01_cli_workflow(initialized, invoke, team_home, t3_store, tmp_path):
    assert invoke("doctor")["data"]["healthy"]
    assert invoke("discover")["data"]["queued"] == 0  # v1.3: locked until the user unlocks the thread
    assert invoke("unlock", "--thread", "session")["data"]["thread_status"]["auto_sync"]
    later = "2099-01-01T00:00:00.000Z"
    t3_store.message("session", 31, "user", "after the unlock", at=later)
    assert invoke("discover")["data"]["queued"] == 1
    assert invoke("triage", "list")["data"]["items"] == []
    (item,) = invoke("queue")["data"]["items"]
    assert item["status"] == "queued"
    assert invoke("cancel", item["request_id"])["data"]["cancelled"] == 1
    assert not invoke("process-due")["data"]["processed"]
    sid, rid = publish(invoke)
    result = invoke("push", "--thread", "session", "--request-id", "write-2", status="published")
    assert result["data"]["unchanged"] and result["data"]["revision_id"] == rid
    assert invoke("sync", suffix=True)["data"]["push"]["push"]["ok"]
    assert not invoke("sync", "--pull")["data"]["fetch_errors"]
    assert git(initialized, "rev-list", "--count", "members/qa/mac") == "1"
    assert invoke("feed", "--unread")["data"] == {"items": [], "unread": 0}  # U1: own publishes are never unread
    (item,) = invoke("feed")["data"]["items"]
    assert item["share_id"] == sid and item["revision_id"] == rid
    assert invoke("search", "answerword", "--share", sid)["data"]["hits"][0]["revision_id"] == rid
    read = invoke("read", sid, "--rev", rid)["data"]
    assert read["verification"]["signed"] and read["files"][0]["available"]
    assert invoke("mark-read", item["branch"], sid, rid)["data"]["last_seen_revision_id"] == rid
    assert not invoke("feed", "--unread")["data"]["items"]
    out = tmp_path / "offline"
    result = invoke("export", sid, "--rev", rid, "--out", out)["data"]
    assert {"index.html", "transcript.md", "HANDOFF.md", "note.txt"} <= set(result["files"])
    assert next(out.rglob("note.txt")).read_bytes() == b"offline document"
    before = t3_store.db.read_bytes()
    args = ["fork", sid, "--relay", "--rev", rid, "--request-id", "fork-1"]
    f = invoke(*args, status="prepared")
    assert invoke(*args, status="prepared") == f
    assert not f["data"].get("t3_thread_id") and f["request_id"] == "fork-1"
    assert t3_store.db.read_bytes() == before
    assert invoke("private", "--thread", "session")["data"]["already_published_share_id"] == sid
    assert invoke("push", "--thread", "session", status="held")["error_code"] == "private"
    assert invoke("unshare", sid)["data"]["push"]["ok"]
    assert not invoke("feed")["data"]["items"] and not invoke("search", "answerword")["data"]["hits"]
    assert invoke("read", sid, status="error")["error_code"] == "withdrawn"


def test_S01_cli_failures(invoke):
    assert invoke("doctor", status="error")["error_code"] == "not_initialized"
    assert invoke("read", "missing", status="error")["error_code"] == "not_initialized"
    assert invoke("stage", status="error")["error_code"] == "not_initialized"
    assert (
        invoke("schedule", "--platform", "windows", "--interval-hours", "3", status="error")["error_code"]
        == "invalid_schedule"
    )


def test_S01_cli_triage(initialized, invoke, workspace, claude_store):
    invoke(
        "register",
        "bid",
        "--replace",
        "--root",
        workspace,
        "--source",
        "claude_code",
        "--enabled-at",
        "2020-01-01T00:00:00Z",
    )
    for i in range(2):
        claude_store.session(str(uuid4()), workspace, [Turn(1, "draft", f"answer {i}")])
    assert invoke("discover")["data"]["triage_items"] == 2
    first, second = invoke("triage", "list")["data"]["items"]
    assert invoke("triage", "dismiss", first["conversation_id"])["data"]["dismissed"] == 1
    cid = second["conversation_id"]
    assert invoke("triage", "bind", cid, "--project", "bid")["data"]["project_slug"] == "bid"
    assert invoke("triage", "approve", cid, "--project", "bid", status="published")["data"]["pushed"]
    assert not invoke("triage", "list")["data"]["items"]


def test_S01_S02_six_real_mcp_tools(initialized, invoke, team_home, t3_store, monkeypatch):
    sid, rid = publish(invoke)
    t3_store.thread("next")
    t3_store.qa("next", 1, "new", "pending")
    server = mcp_server.build_server(config_path=team_home / "config.toml")
    before = git(initialized, "show-ref")
    source = t3_store.db.read_bytes()

    def no_publish(*args, **kwargs):
        pytest.fail("read or queue tool entered publication")

    monkeypatch.setattr(TeamGitService, "_publish", no_publish)

    def call(name, status="ok", **kwargs):
        response = asyncio.run(server.call_tool(name, kwargs))
        if isinstance(response, tuple):
            response = response[1]
        if isinstance(response, list):
            response = json.loads(response[0].text)
        return envelope(response, status)

    tools = asyncio.run(server.list_tools())
    assert len(tools) == 6 and {t.name for t in tools} == TOOLS
    assert "now" not in next(t for t in tools if t.name == "team_stage").inputSchema["properties"]
    assert call("team_feed") == invoke("feed")
    assert call("team_search", query="answerword") == invoke("search", "answerword")
    assert call("team_read", share_id=sid, revision_id=rid) == invoke("read", sid, "--rev", rid)
    assert call("team_feed", unread_only=True)["data"]["unread"] == 0  # U1: the only share is our own
    with TeamGitService() as s:
        assert not s.state.list_forks()
    params = dict(conversation_ref="thread:next", trigger="manual", request_id="mcp-request")
    staged = call("team_stage", status="held", **params)  # F3: waits for the user instead of a queue it never leaves
    assert staged["error_code"] == "mcp_requires_user_approval"
    assert staged["request_id"] == "mcp-request" and call("team_stage", status="held", **params) == staged
    assert call("team_stage", status="held", conversation_ref="absent")["error_code"]
    assert call("team_stage", status=("queued", "held"), conversation_ref="session", request_id="write-1")
    assert call("team_sync") == invoke("sync", "--pull")
    assert len(invoke("queue")["data"]["items"]) == 1
    fork_args = dict(share_id=sid, revision_id=rid, request_id="mcp-fork")
    forked = call("team_fork", status="prepared", **fork_args)
    assert not forked["data"].get("t3_thread_id") and Path(forked["data"]["source_dir"]).is_dir()
    assert call("team_fork", status="prepared", **fork_args) == forked
    with TeamGitService() as s:
        assert len(s.state.list_forks()) == 1
    assert git(initialized, "show-ref") == before and t3_store.db.read_bytes() == source


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.elements = []
        self.text = []

    def handle_starttag(self, tag, attrs):
        self.elements.append((tag, dict(attrs)))

    def handle_data(self, data):
        self.text.append(data)


@pytest.mark.parametrize(
    "payload",
    [
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(2)>",
        "https://evil.example/track.png",
        "![load](https://evil.example/track.png)",
    ],
)
def test_S05_export_text_only(tmp_path, payload):
    names = {name: f"{name}:{payload}" for name in ("title", "summary", "body", "tool", "filename")}
    m = RevisionManifest(
        "bid",
        "share",
        "rev",
        "author",
        "device",
        "key",
        stamp(),
        title=names["title"],
        summary=names["summary"],
        streams=[StreamRecord("main", "main")],
        attachments=[FileRecord(names["filename"], names["filename"], 1, "a" * 64, 5, "text/plain", "reference")],
    )
    events = [
        EventRecord("e1", "main", 1, "user_message", text=names["body"]),
        EventRecord("e2", "main", 2, "tool_summary", text=names["tool"]),
    ]
    written = export_static.export_revision(BundleView(m, events), {"HANDOFF.md": names["summary"].encode()}, tmp_path)
    pages = {p.name: p.read_text(encoding="utf8") for p in written}
    assert set(pages) == {"HANDOFF.md", "index.html", "transcript.md"}
    page = Page()
    page.feed(pages["index.html"])
    page.close()
    csp = [
        attrs.get("content")
        for tag, attrs in page.elements
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"
    ]
    assert csp == ["default-src 'none'; style-src 'unsafe-inline'; img-src data:;"]
    for tag, attrs in page.elements:
        assert tag not in {"script", "img", "iframe", "a", "link", "object", "embed", "svg", "base", "form"}
        assert not any(k.startswith("on") or k in ("src", "srcset", "href", "action", "poster", "data") for k in attrs)
    for key in ("title", "body", "tool", "filename"):
        assert names[key] in page.text
    assert not re.search(r"url\s*\(|@import", pages["index.html"], re.I)
    for name in ("transcript.md", "HANDOFF.md"):
        markdown = pages[name]
        assert not re.search(r"<(?:img|script)\b|!\[|\]\(", markdown, re.I)
        plain = html.unescape(re.sub(r"\\(.)", r"\1", markdown))
        expected = ["summary"] if name == "HANDOFF.md" else ["title", "body", "tool", "filename"]
        assert all(names[field] in plain for field in expected)


@pytest.mark.parametrize("platform", ["darwin", "windows"])
@pytest.mark.parametrize("hours", [4, 5, 6])
def test_S06_schedule_only(platform, hours, sandbox, monkeypatch, invoke):
    def forbid(*args, **kw):
        pytest.fail("attempted to install a real task")

    monkeypatch.setattr(scheduler.subprocess, "run", forbid)
    exe = "C:/QA & Test/team-git.exe" if platform == "windows" else "/QA Team/bin/team-git"
    data = invoke("schedule", "--platform", platform, "--interval-hours", str(hours), "--bin", exe)["data"]
    assert data["dry_run"] and not data["installed"]
    plan = data["plan"]
    target = Path(plan["target_path"])
    assert target.is_relative_to(sandbox) and not target.exists()
    assert plan["program"] == [exe, "sync", "--json"]
    commands = plan["install_commands"]
    if platform == "darwin":
        p = plistlib.loads(plan["content"].encode())
        assert p["ProgramArguments"] == plan["program"] and p["RunAtLoad"] and not p.get("KeepAlive")
        assert p["StartInterval"] == hours * 3600 and "/Library/Preferences/SystemConfiguration" in p["WatchPaths"]
        assert p["StandardOutPath"] == p["StandardErrorPath"] == "/dev/null"
        assert [cmd[:2] for cmd in commands] == [["launchctl", "bootout"], ["launchctl", "bootstrap"]]
        assert all(cmd[-1] == str(target) for cmd in commands)
    else:
        root = ET.fromstring(plan["content"].encode("utf-16"))
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}

        def value(path):
            return root.findtext(".//t:" + path.replace("/", "/t:"), namespaces=ns)

        for trigger in ("LogonTrigger", "EventTrigger", "TimeTrigger"):
            assert value(trigger + "/Enabled") == "true"
        assert value("BootTrigger") is None  # U5: only an administrator may register a boot trigger
        assert "EventID=10000" in ET.fromstring(value("EventTrigger/Subscription")).findtext(".//Select")
        assert value("Repetition/Interval") == f"PT{hours}H" and value("StartWhenAvailable") == "true"
        assert value("RunOnlyIfNetworkAvailable") == "true" and value("MultipleInstancesPolicy") == "IgnoreNew"
        assert value("Exec/Command") == exe and value("Exec/Arguments") == "sync --json"
        assert commands == [["schtasks", "/Create", "/F", "/TN", "team-git-sync", "/XML", str(target)]]


@pytest.mark.parametrize("hours", [3, 7])
def test_S06_invalid_intervals(hours):
    for platform in ("darwin", "windows"):
        with pytest.raises(ValueError):
            scheduler.plan(platform=platform, interval_hours=hours)
