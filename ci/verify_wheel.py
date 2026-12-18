#!/usr/bin/env python3
"""Verify an installed `team-git` wheel outside the source checkout.

Checks:
  1. Distribution metadata: version match, Apache-2.0 license expression, LICENSE & NOTICE in .dist-info.
  2. CLI entrypoint: `team-git --version` and `team-git --help`.
  3. Isolated temporary HOME smoke (non-T3): `init`, `register --source claude_code`, `projects`,
     `doctor`, `discover`, `triage list`, `feed` with `sys.addaudithook` asserting ZERO `.t3` filesystem access.
  4. MCP stdio JSON-RPC 2.0 handshake: `initialize`, `tools/list` (exact 6 tools), and `team_feed` call.
  5. Optional `team-git demo` live smoke (enabled via `--require-demo` or when `demo` + `gitleaks` are available).
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

EXPECTED_MCP_TOOLS = frozenset({"team_feed", "team_search", "team_read", "team_fork", "team_stage", "team_sync"})
CORE_HELP_COMMANDS = ("init", "register", "discover", "triage", "sync", "feed", "read", "fork", "doctor", "mcp")


def _find_cli_cmd(*, require_installed_wheel: bool = False) -> list[str]:
    # Do NOT call .resolve() on sys.executable: in a venv it is a symlink to the base interpreter,
    # whereas console scripts live alongside the venv's sys.executable (under sys.prefix).
    exe_dir = Path(sys.executable).parent
    for name in ("team-git", "team-git.exe"):
        candidate = exe_dir / name
        if candidate.is_file():
            return [str(candidate)]
    if require_installed_wheel:
        raise AssertionError(f"console script team-git not found next to venv interpreter: {exe_dir}")
    found = shutil.which("team-git")
    if found:
        return [found]
    return [sys.executable, "-m", "team_git.cli"]


def _scrubbed_env(fake_home: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("TEAM_GIT_", "GIT_")) and k not in ("SSH_AUTH_SOCK", "T3_DATA_DIR")
    }
    if "PATH" in env:
        clean_path = [
            entry
            for entry in env["PATH"].split(os.pathsep)
            if ".t3" not in [p.lower() for p in entry.replace("\\", "/").split("/")]
        ]
        env["PATH"] = os.pathsep.join(clean_path)
    env["HOME"] = str(fake_home)
    env["USERPROFILE"] = str(fake_home)
    env["TEAM_GIT_HOME"] = str(fake_home / ".team-git")
    env["CLAUDE_CONFIG_DIR"] = str(fake_home / ".claude")
    env["CODEX_HOME"] = str(fake_home / ".codex")
    env["ANTIGRAVITY_ROOTS"] = str(fake_home / ".gemini" / "antigravity")
    env["XDG_CONFIG_HOME"] = str(fake_home / ".config")
    env["APPDATA"] = str(fake_home / "AppData" / "Roaming")
    env["LOCALAPPDATA"] = str(fake_home / "AppData" / "Local")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ALLOW_PROTOCOL"] = "file"
    env["PYTHONUTF8"] = "1"
    return env


def verify_metadata(*, require_installed_wheel: bool, expected_version: str | None) -> str:
    import team_git

    dist = importlib.metadata.distribution("team-git")
    pkg_file = Path(team_git.__file__).resolve()

    if require_installed_wheel:
        parts_lower = [p.lower() for p in pkg_file.parts]
        if "site-packages" not in parts_lower and "dist-packages" not in parts_lower:
            raise AssertionError(f"team_git imported outside site-packages: {pkg_file}")

    if team_git.__version__ != dist.version:
        raise AssertionError(f"version mismatch: __version__={team_git.__version__!r} vs dist={dist.version!r}")
    if expected_version and dist.version != expected_version:
        raise AssertionError(f"expected version {expected_version!r}, got {dist.version!r}")

    meta = dist.metadata
    lic_expr = (meta.get("License-Expression") or "").strip()
    lic_legacy = (meta.get("License") or "").strip()
    if "Apache-2.0" not in lic_expr and "Apache-2.0" not in lic_legacy:
        raise AssertionError(f"expected Apache-2.0 license metadata, got {lic_expr!r} / {lic_legacy!r}")

    files = list(dist.files or [])
    dist_info_files = [f for f in files if any(part.endswith(".dist-info") for part in f.parts)]

    def _find_notice_file(filename: str) -> Path:
        for entry in dist_info_files:
            if entry.name == filename:
                located = Path(dist.locate_file(entry))
                if located.is_file():
                    return located
        raise AssertionError(f"{filename} not found inside installed .dist-info metadata")

    license_path = _find_notice_file("LICENSE")
    notice_path = _find_notice_file("NOTICE")
    if "Apache License" not in license_path.read_text(encoding="utf-8"):
        raise AssertionError("installed LICENSE does not contain Apache License text")
    notice_text = notice_path.read_text(encoding="utf-8")
    if "team-git" not in notice_text or "Apache License" not in notice_text:
        raise AssertionError("installed NOTICE is missing expected attribution/license text")

    print(f"OK [metadata]: team-git {dist.version} (Apache-2.0, LICENSE & NOTICE present at {pkg_file.parent})")
    return dist.version


def verify_cli_basics(cli_cmd: list[str], version: str, env: dict[str, str], cwd: Path) -> str:
    ver_proc = subprocess.run([*cli_cmd, "--version"], cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    if ver_proc.returncode != 0 or f"team-git {version}" not in ver_proc.stdout:
        raise AssertionError(f"--version failed (rc={ver_proc.returncode}): {ver_proc.stdout!r} {ver_proc.stderr!r}")

    help_proc = subprocess.run([*cli_cmd, "--help"], cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    if help_proc.returncode != 0:
        raise AssertionError(f"--help failed (rc={help_proc.returncode}): {help_proc.stderr!r}")
    for cmd_name in CORE_HELP_COMMANDS:
        if cmd_name not in help_proc.stdout:
            raise AssertionError(f"missing command {cmd_name!r} in `team-git --help`")

    print("OK [cli]: --version and --help verified")
    return help_proc.stdout


def _seed_three_sources(fake_home: Path, project_dir: Path) -> None:
    """Create minimal synthetic sessions for claude_code, codex, and antigravity."""
    ts = "2099-01-01T00:00:00Z"
    cwd = str(project_dir)

    # 1. Claude Code JSONL
    claude_slug = re.sub(r"[^a-zA-Z0-9]", "-", cwd)
    claude_dir = fake_home / ".claude" / "projects" / claude_slug
    claude_dir.mkdir(parents=True, exist_ok=True)
    claude_sid = "11111111-1111-4111-8111-111111111111"
    (claude_dir / f"{claude_sid}.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "type": "user",
                        "uuid": "u-1",
                        "sessionId": claude_sid,
                        "cwd": cwd,
                        "timestamp": ts,
                        "message": {"role": "user", "content": "Smoke test prompt from Claude"},
                    }
                ),
                json.dumps(
                    {
                        "type": "assistant",
                        "uuid": "a-1",
                        "parentUuid": "u-1",
                        "sessionId": claude_sid,
                        "cwd": cwd,
                        "timestamp": ts,
                        "message": {
                            "id": "msg_smoke_1",
                            "role": "assistant",
                            "content": [{"type": "text", "text": "Smoke test reply from Claude"}],
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # 2. Codex rollout JSONL
    codex_dir = fake_home / ".codex" / "sessions" / "2099" / "01" / "01"
    codex_dir.mkdir(parents=True, exist_ok=True)
    codex_sid = "22222222-2222-4222-8222-222222222222"
    (codex_dir / f"rollout-2099-01-01T00-00-00-{codex_sid}.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "timestamp": ts,
                        "type": "session_meta",
                        "payload": {"id": codex_sid, "timestamp": ts, "cwd": cwd, "originator": "codex_cli_rs"},
                    }
                ),
                json.dumps(
                    {
                        "timestamp": ts,
                        "type": "response_item",
                        "payload": {
                            "type": "message",
                            "role": "user",
                            "content": [{"type": "input_text", "text": "Smoke test prompt from Codex"}],
                        },
                    }
                ),
                json.dumps(
                    {
                        "timestamp": ts,
                        "type": "response_item",
                        "payload": {
                            "type": "message",
                            "role": "assistant",
                            "phase": "final_answer",
                            "content": [{"type": "output_text", "text": "Smoke test reply from Codex"}],
                        },
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    # Claude Code and Codex take a session's `updated_at` from the file mtime. Sessions older than the project's
    # `enabled_at` are history (only `discover --include-history` lists them), and these files are written before
    # `register`, so pin their mtime to the in-content 2099 timestamp; otherwise the check depends on the clock second.
    future = datetime(2099, 1, 1, tzinfo=UTC).timestamp()
    for session_file in (*claude_dir.glob("*.jsonl"), *codex_dir.glob("*.jsonl")):
        os.utime(session_file, (future, future))

    # 3. Antigravity conversation_summaries.db + transcript_full.jsonl
    ag_root = fake_home / ".gemini" / "antigravity"
    ag_cid = "33333333-3333-4333-8333-333333333333"
    ag_logs = ag_root / "brain" / ag_cid / ".system_generated" / "logs"
    ag_logs.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(ag_root / "conversation_summaries.db")
    try:
        conn.execute(
            "CREATE TABLE conversation_summaries ("
            "conversation_id TEXT PRIMARY KEY, workspace_uris TEXT, last_modified_time TEXT, title TEXT)"
        )
        conn.execute(
            "INSERT INTO conversation_summaries (conversation_id, workspace_uris, last_modified_time, title) "
            "VALUES (?, ?, ?, ?)",
            (ag_cid, json.dumps([project_dir.resolve().as_uri()]), "2099-01-01 00:00:00.000000+00:00", "AG Smoke"),
        )
        conn.commit()
    finally:
        conn.close()
    (ag_logs / "transcript_full.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "step_index": 0,
                        "source": "USER_EXPLICIT",
                        "type": "USER_INPUT",
                        "status": "DONE",
                        "created_at": ts,
                        "content": "Smoke test prompt from Antigravity",
                    }
                ),
                json.dumps(
                    {
                        "step_index": 1,
                        "source": "MODEL",
                        "type": "PLANNER_RESPONSE",
                        "status": "DONE",
                        "created_at": ts,
                        "content": "Smoke test reply from Antigravity",
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def verify_isolated_non_t3_and_zero_t3_access(fake_home: Path, env: dict[str, str]) -> None:
    project_dir = fake_home / "projects" / "smoke-app"
    project_dir.mkdir(parents=True, exist_ok=True)
    _seed_three_sources(fake_home, project_dir)
    # Create a sentinel ~/.t3 tree: any stat/scandir/open/sqlite probe touching it must be caught.
    sentinel_t3 = fake_home / ".t3" / "userdata"
    sentinel_t3.mkdir(parents=True, exist_ok=True)
    (sentinel_t3 / "sentinel.txt").write_text("do-not-touch\n", encoding="utf-8")

    probe_script = r"""
import io
import json
import os
import sys
from contextlib import redirect_stdout

t3_hits = []
WATCHED_AUDIT = {
    "open",
    "os.scandir",
    "os.listdir",
    "os.mkdir",
    "os.makedirs",
    "glob.glob",
    "sqlite3.connect",
}

def _is_t3_path(val):
    if isinstance(val, (str, bytes, os.PathLike)):
        try:
            s = os.fsdecode(val)
        except Exception:
            return False
        parts = [p.lower() for p in s.replace("\\", "/").split("/")]
        return ".t3" in parts
    return False

def _record(kind, path):
    if _is_t3_path(path):
        t3_hits.append((kind, os.fsdecode(path)))

def _audit(event, args):
    if event in WATCHED_AUDIT:
        for arg in args[:2]:
            if _is_t3_path(arg):
                _record(f"audit:{event}", arg)

for _fn_name in ("stat", "lstat", "scandir", "listdir", "access"):
    _orig = getattr(os, _fn_name, None)
    if _orig is None:
        continue
    def _make_wrapper(name, orig):
        def _wrapped(path=".", *args, **kwargs):
            _record(f"os.{name}", path)
            return orig(path, *args, **kwargs)
        return _wrapped
    setattr(os, _fn_name, _make_wrapper(_fn_name, _orig))

sys.addaudithook(_audit)

from team_git import cli

def run(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli.main(["--json", *argv])
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    if len(lines) != 1:
        raise AssertionError(f"expected single JSON line for {argv}, got {lines!r}")
    env_obj = json.loads(lines[0])
    if set(env_obj) != {"status", "data", "error_code", "retryable", "request_id"}:
        raise AssertionError(f"invalid ResponseEnvelope keys for {argv}: {set(env_obj)}")
    return rc, env_obj

project_root = sys.argv[1]
rc, env_obj = run("init", "--author", "alice", "--device-id", "smoke-a")
assert rc == 0 and env_obj["status"] == "ok", env_obj

rc, env_obj = run(
    "register",
    "smoke-app",
    "--root",
    project_root,
    "--source",
    "claude_code",
    "--source",
    "codex",
    "--source",
    "antigravity",
)
assert rc == 0 and env_obj["status"] == "ok", env_obj

for cmd in (["projects"], ["doctor"], ["discover"], ["triage", "list"], ["feed"]):
    rc, env_obj = run(*cmd)
    assert rc == 0 and env_obj["status"] == "ok", (cmd, rc, env_obj)
    if cmd == ["triage", "list"]:
        adapters = {item.get("adapter") for item in env_obj["data"].get("items", [])}
        if adapters != {"claude_code", "codex", "antigravity"}:
            raise AssertionError(f"expected all 3 native sources in triage list, got {sorted(adapters)}")

if t3_hits:
    raise AssertionError(f"unexpected filesystem access under ~/.t3 when t3 is disabled: {t3_hits[:10]}")
print("ZERO_T3_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-c", probe_script, str(project_dir)],
        cwd=fake_home,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0 or "ZERO_T3_OK" not in proc.stdout:
        raise AssertionError(
            f"isolated non-T3 / zero-T3 audit failed (rc={proc.returncode}):\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    print("OK [non-t3]: init/register/projects/doctor/discover/triage/feed passed with ZERO ~/.t3 filesystem access")


def verify_mcp_stdio_handshake(cli_cmd: list[str], fake_home: Path, env: dict[str, str]) -> None:
    proc = subprocess.Popen(
        [*cli_cmd, "mcp"],
        cwd=fake_home,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

    def send(msg: dict[str, object]) -> None:
        assert proc.stdin is not None
        proc.stdin.write(json.dumps(msg, separators=(",", ":")) + "\n")
        proc.stdin.flush()

    def recv(expected_id: int) -> dict[str, object]:
        assert proc.stdout is not None
        for _ in range(20):
            line = proc.stdout.readline()
            if not line:
                stderr_tail = proc.stderr.read() if proc.stderr else ""
                raise AssertionError(f"MCP server closed stdout before id={expected_id}; stderr={stderr_tail!r}")
            line = line.strip()
            if not line:
                continue
            payload = json.loads(line)
            if payload.get("id") == expected_id:
                return payload
        raise AssertionError(f"did not receive JSON-RPC response for id={expected_id}")

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "verify-wheel", "version": "1.0.0"},
                },
            }
        )
        init_resp = recv(1)
        result = init_resp.get("result")
        if not isinstance(result, dict) or "serverInfo" not in result:
            raise AssertionError(f"unexpected MCP initialize response: {init_resp}")

        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        tools_resp = recv(2)
        tools_result = tools_resp.get("result")
        if not isinstance(tools_result, dict) or not isinstance(tools_result.get("tools"), list):
            raise AssertionError(f"unexpected MCP tools/list response: {tools_resp}")
        names = {t["name"] for t in tools_result["tools"] if isinstance(t, dict) and "name" in t}
        if names != EXPECTED_MCP_TOOLS:
            raise AssertionError(f"MCP tool set mismatch: got {sorted(names)}, expected {sorted(EXPECTED_MCP_TOOLS)}")

        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "team_feed", "arguments": {}}})
        call_resp = recv(3)
        if "error" in call_resp or "result" not in call_resp:
            raise AssertionError(f"MCP tools/call(team_feed) failed: {call_resp}")
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    print(f"OK [mcp]: stdio handshake & tools/list verified ({len(EXPECTED_MCP_TOOLS)} tools)")


def verify_demo(cli_cmd: list[str], help_output: str, fake_home: Path, env: dict[str, str], *, required: bool) -> None:
    has_demo = "demo" in help_output
    has_gitleaks = shutil.which("gitleaks") is not None
    if not has_demo or not has_gitleaks:
        msg = f"demo check skipped (demo_cmd={has_demo}, gitleaks={has_gitleaks})"
        if required:
            raise AssertionError(f"--require-demo set but {msg}")
        print(f"NOTE [demo]: {msg}")
        return

    proc = subprocess.run([*cli_cmd, "demo"], cwd=fake_home, env=env, capture_output=True, text=True, timeout=180)
    if proc.returncode != 0:
        raise AssertionError(
            f"`team-git demo` failed (rc={proc.returncode}):\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    print("OK [demo]: isolated 60-second end-to-end demo passed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Smoke-test an installed team-git wheel.")
    parser.add_argument(
        "--require-installed-wheel",
        action="store_true",
        help="Fail unless team_git is imported from site-packages / dist-packages",
    )
    parser.add_argument("--expected-version", help="Assert exact installed version string")
    parser.add_argument("--require-demo", action="store_true", help="Fail if `team-git demo` cannot run")
    parser.add_argument("--skip-demo", action="store_true", help="Skip running `team-git demo`")
    args = parser.parse_args(argv)

    version = verify_metadata(
        require_installed_wheel=args.require_installed_wheel,
        expected_version=args.expected_version,
    )
    cli_cmd = _find_cli_cmd(require_installed_wheel=args.require_installed_wheel)

    # Place the smoke sandbox under the real user home rather than $TMPDIR / /tmp, because team-git
    # intentionally refuses temp directories as registered project roots.
    smoke_root = Path.home() / f"team-git-wheel-smoke-{secrets.token_hex(4)}"
    fake_home = smoke_root / "home"
    fake_home.mkdir(parents=True, exist_ok=True)
    try:
        env = _scrubbed_env(fake_home)

        help_output = verify_cli_basics(cli_cmd, version, env, fake_home)
        verify_isolated_non_t3_and_zero_t3_access(fake_home, env)
        verify_mcp_stdio_handshake(cli_cmd, fake_home, env)
        if not args.skip_demo:
            verify_demo(cli_cmd, help_output, fake_home, env, required=args.require_demo)
    finally:

        def _chmod_and_retry(func: object, path: str, _exc: BaseException) -> None:
            try:
                os.chmod(path, 0o700)
                if callable(func):
                    func(path)
            except OSError:
                pass

        shutil.rmtree(smoke_root, onexc=_chmod_and_retry)

    print("ALL WHEEL VERIFICATION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
