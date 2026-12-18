"""``team-git demo``: the whole v1.4 loop in about a minute, inside a throw-away sandbox.

Two devices (Alice and Bob) share one local bare repository. Every step runs the real ``team-git`` CLI in a
subprocess whose environment points only into the sandbox, so the user's ``~/.team-git``, ``~/TeamShare`` and
``~/.t3`` are never read or written. The security gate is not bypassed: a working ``gitleaks`` is a prerequisite.

The sandbox lives under the home directory (``~/team-git-demo-<6 hex>``) because temporary directories are refused
as project roots. It carries a ``.team-git-demo`` marker and is removed afterwards unless ``--keep`` is given;
``--clean`` removes leftovers of earlier runs (marked directories only).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from team_git.models import ResponseEnvelope

MARKER = ".team-git-demo"
PREFIX = "team-git-demo-"
STEP_TIMEOUT_SECONDS = 120
INSTALL_HINTS = {
    "git": {
        "darwin": "xcode-select --install  (or: brew install git)",
        "linux": "sudo apt install git  (or your distribution's package manager)",
        "windows": "winget install --id Git.Git -e",
    },
    "gitleaks": {
        "darwin": "brew install gitleaks",
        "linux": "download a release from https://github.com/gitleaks/gitleaks/releases (>= 8.19.0)",
        "windows": "winget install --id Gitleaks.Gitleaks -e",
    },
}


class DemoError(RuntimeError):
    def __init__(self, step: str, code: str, data: dict[str, Any] | None = None) -> None:
        super().__init__(f"{step}: {code}")
        self.step = step
        self.code = code
        self.data = data or {}


def _platform() -> str:
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("win"):
        return "windows"
    return "linux"


def _env(code: str, data: dict[str, Any] | None = None, status: str = "error") -> ResponseEnvelope:
    return ResponseEnvelope(status=status, data=data or {}, error_code=code if status == "error" else None)  # type: ignore[arg-type]


def _remove(path: Path) -> bool:
    """Delete a sandbox, including the read-only ``source/`` copies a fork makes. Links are removed, never followed."""

    top = os.path.abspath(path)

    def retry(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
        try:
            parent = os.path.abspath(os.path.dirname(target))
            if parent == top or parent.startswith(top.rstrip(os.sep) + os.sep):
                os.chmod(parent, 0o700)  # only ever inside the sandbox: never its parent (e.g. the home directory)
            if not os.path.islink(target):
                os.chmod(target, 0o700)
            func(target)
        except OSError:
            pass

    if path.is_symlink():
        path.unlink(missing_ok=True)
    elif path.exists():
        shutil.rmtree(path, onexc=retry)
    return not os.path.lexists(path)


def _is_marked(path: Path) -> bool:
    marker = path / MARKER
    return path.is_dir() and not path.is_symlink() and not marker.is_symlink() and marker.is_file()


def clean(home: Path | None = None) -> ResponseEnvelope:
    """Remove leftover ``~/team-git-demo-*`` sandboxes that carry the demo marker (nothing else is touched)."""
    base = home or Path.home()
    removed: list[str] = []
    skipped = 0
    for entry in sorted(base.glob(PREFIX + "*")):
        if not re.fullmatch(re.escape(PREFIX) + r"[0-9a-f]{6}", entry.name):
            skipped += 1
            continue
        if _is_marked(entry):
            if _remove(entry):
                removed.append(entry.name)
            else:
                skipped += 1
        else:
            skipped += 1
    return _env("", {"removed": removed, "count": len(removed), "skipped_unmarked": skipped}, status="ok")


def _prerequisites() -> dict[str, Any] | None:
    """``None`` when git and a compatible gitleaks are available, else what is missing and how to install it."""
    from team_git.service import probe_gitleaks

    missing: list[str] = []
    if shutil.which("git") is None:
        missing.append("git")
    scanner = probe_gitleaks("gitleaks")
    if not (scanner["available"] and scanner["compatible"]):
        missing.append("gitleaks")
    if not missing:
        return None
    plat = _platform()
    return {
        "missing": missing,
        "gitleaks": {k: scanner[k] for k in ("available", "version", "compatible", "min_version")},
        "install": {name: INSTALL_HINTS[name][plat] for name in missing},
    }


def _scrubbed_env(home: Path, claude_home: Path) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(("TEAM_GIT_", "GIT_", "GITLEAKS"))
        and k
        not in ("T3_DATA_DIR", "SSH_AUTH_SOCK", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "ANTIGRAVITY_ROOTS", "PYTHONSTARTUP")
    }
    env.update(
        {
            "HOME": str(home),
            "USERPROFILE": str(home),
            "TEAM_GIT_HOME": str(home / ".team-git"),
            "CLAUDE_CONFIG_DIR": str(claude_home),
            "CODEX_HOME": str(home / ".codex"),
            "ANTIGRAVITY_ROOTS": str(home / ".gemini" / "antigravity"),
            "T3_DATA_DIR": str(home / ".t3" / "userdata"),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "APPDATA": str(home / "AppData" / "Roaming"),
            "LOCALAPPDATA": str(home / "AppData" / "Local"),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "file",
            "PYTHONUTF8": "1",
        }
    )
    return env


class _Sandbox:
    def __init__(self, root: Path, log: Callable[[str], None] | None) -> None:
        self.root = root
        self.remote = root / "remote.git"
        self.project = root / "project"
        self.claude_home = root / "claude_home"
        self.forks = root / "forks"
        self.alice = root / "alice"
        self.bob = root / "bob"
        self.log = log
        self.steps: list[dict[str, Any]] = []
        self.cli = [sys.executable, "-m", "team_git.cli"]
        self.created = False  # True from the moment the sandbox directory exists: it is ours to remove

    def create(self) -> None:
        self.root.mkdir(parents=True, exist_ok=False)
        self.created = True
        (self.root / MARKER).write_text("team-git demo sandbox (safe to delete)\n", encoding="utf-8")
        for d in (self.project, self.claude_home / "projects", self.forks, self.alice, self.bob):
            d.mkdir(parents=True, exist_ok=True)
        (self.project / "README.md").write_text("# Demo project\n\nA tiny project for the team-git demo.\n")
        proc = subprocess.run(
            ["git", "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote)],
            env=_scrubbed_env(self.alice, self.claude_home),
            capture_output=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            raise DemoError("create_remote", "git_failed")

    def run(self, actor: Path, step: str, *args: str, expect: tuple[str, ...] = ("ok",)) -> dict[str, Any]:
        started = time.monotonic()
        proc = subprocess.run(
            [*self.cli, "--json", *args],
            cwd=actor,
            env=_scrubbed_env(actor, self.claude_home),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=STEP_TIMEOUT_SECONDS,
            check=False,
        )
        lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
        try:
            env = json.loads(lines[-1]) if lines else {}
        except ValueError:
            env = {}
        ms = int((time.monotonic() - started) * 1000)
        status = env.get("status")
        self.steps.append({"step": step, "status": status, "error_code": env.get("error_code"), "ms": ms})
        if self.log is not None:
            self.log(
                f"  {'ok ' if status in expect else 'ERR'} {step:<28} {status}{'' if not env.get('error_code') else ' [' + str(env.get('error_code')) + ']'} ({ms} ms)"
            )
        if status not in expect:
            raise DemoError(step, str(env.get("error_code") or "unexpected_status"), {"status": status})
        return env

    def set_forks_root(self, actor: Path) -> None:
        import tomli_w

        cfg = actor / ".team-git" / "config.toml"
        text = cfg.read_text(encoding="utf-8")
        # A real TOML string (backslashes, quotes and control characters escaped), inserted by a function so that
        # re.subn never interprets the backslashes of a Windows path as escapes of its own.
        line = tomli_w.dumps({"forks_root": str(self.forks)}).strip()
        new, n = re.subn(r'(?m)^forks_root = ".*"$', lambda _m: line, text)
        if n != 1:
            raise DemoError("configure_forks_root", "config_unexpected")
        cfg.write_text(new, encoding="utf-8")

    def write_session(self, started: datetime) -> str:
        """A synthetic Claude Code session (two turns) in the sandbox's Claude config directory."""
        sid = str(uuid.uuid4())
        cwd = str(self.project)
        folder = self.claude_home / "projects" / re.sub(r"[^a-zA-Z0-9]", "-", cwd)
        folder.mkdir(parents=True, exist_ok=True)
        turns = [
            ("How should we structure the onboarding checklist?", "Start with access, then a first small task."),
            ("Add a section for the review process.", "Added: every change gets one reviewer and a short summary."),
        ]
        rows, parent, n = [], None, 0
        for question, answer in turns:
            for role, text in (("user", question), ("assistant", answer)):
                n += 1
                uid = str(uuid.uuid4())
                message: dict[str, Any] = {"role": role, "content": text}
                if role == "assistant":
                    message = {
                        "role": role,
                        "id": "msg_" + uid.replace("-", ""),
                        "content": [{"type": "text", "text": text}],
                        "stop_reason": "end_turn",
                    }
                stamp = (started + timedelta(seconds=n)).isoformat(timespec="milliseconds").replace("+00:00", "Z")
                rows.append(
                    {
                        "type": role,
                        "uuid": uid,
                        "parentUuid": parent,
                        "sessionId": sid,
                        "cwd": cwd,
                        "entrypoint": "cli",
                        "isSidechain": False,
                        "timestamp": stamp,
                        "message": message,
                    }
                )
                parent = uid
        (folder / f"{sid}.jsonl").write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8"
        )
        return sid


def _flow(box: _Sandbox) -> dict[str, Any]:
    remote = str(box.remote)
    alice = box.run(
        box.alice,
        "alice: init --bootstrap",
        "init",
        "--author",
        "alice",
        "--device-id",
        "laptop-a",
        "--team-repo-url",
        remote,
        "--team-name",
        "demo-team",
        "--bootstrap",
    )
    admin_fp = alice["data"]["fingerprints"]["short"]
    box.run(box.alice, "alice: register", "register", "demo", "--root", str(box.project), "--source", "claude_code")
    bob = box.run(
        box.bob,
        "bob: join --trust-admin",
        "join",
        remote,
        "--author",
        "bob",
        "--device-id",
        "laptop-b",
        "--trust-admin",
        admin_fp,
    )
    if bob["data"].get("state") not in ("pending", "already_pending"):
        raise DemoError("bob: join --trust-admin", "join_not_pending")
    bob_fp = bob["data"]["fingerprint_short"]
    box.set_forks_root(box.bob)
    pending = box.run(box.alice, "alice: members pending", "members", "pending")
    if not any(r.get("uid") == "bob" and r.get("valid") for r in pending["data"]["requests"]):
        raise DemoError("alice: members pending", "join_request_missing")
    box.run(box.alice, "alice: members approve", "members", "approve", "bob/laptop-b", "--fingerprint", bob_fp)
    box.write_session(datetime.now(UTC) + timedelta(seconds=1))
    time.sleep(0.05)
    found = box.run(box.alice, "alice: discover", "discover")
    if not found["data"].get("triage_items"):
        raise DemoError("alice: discover", "nothing_discovered")
    items = box.run(box.alice, "alice: triage list", "triage", "list")["data"]["items"]
    cid = items[0]["conversation_id"]
    published = box.run(
        box.alice, "alice: triage approve", "triage", "approve", cid, "--project", "demo", expect=("published",)
    )
    if not published["data"].get("pushed"):
        raise DemoError("alice: triage approve", "not_pushed")
    box.run(box.bob, "bob: sync --pull", "sync", "--pull")
    feed = box.run(box.bob, "bob: feed", "feed")
    share = next((i for i in feed["data"]["items"] if i.get("author") == "alice"), None)
    if share is None:
        raise DemoError("bob: feed", "share_missing")
    read = box.run(box.bob, "bob: read", "read", share["share_id"])
    if not read["data"].get("total_events"):
        raise DemoError("bob: read", "empty_revision")
    fork = box.run(box.bob, "bob: fork --relay", "fork", share["share_id"], "--relay", expect=("prepared",))
    steps_path = fork["data"].get("next_steps_path")
    first = fork["data"].get("first_message") or ""
    if not steps_path or not Path(steps_path).is_file() or not first:
        raise DemoError("bob: fork --relay", "next_steps_missing")
    if not Path(steps_path).resolve().is_relative_to(box.forks.resolve()):
        raise DemoError("bob: fork --relay", "fork_outside_sandbox")
    return {
        "share_id": share["share_id"],
        "revision_id": share["revision_id"],
        "fork_dir": fork["data"].get("target_dir"),
        "next_steps_path": steps_path,
    }


def run_demo(
    *,
    keep: bool = False,
    directory: Path | None = None,
    log: Callable[[str], None] | None = None,
) -> ResponseEnvelope:
    """Run the isolated end-to-end demo; the sandbox is removed afterwards unless ``keep``."""
    from team_git.config import forbidden_root_reason

    if directory is not None:
        root = Path(directory).expanduser().absolute()
        reason = forbidden_root_reason(root) or forbidden_root_reason(root / "project")
        if reason:
            return _env("demo_dir_forbidden", {"reason": reason})
        if os.path.lexists(root) and (root.is_symlink() or not root.is_dir()):
            return _env("demo_dir_invalid", {"message": "--dir must be a new or empty directory (not a file or link)"})
        if root.exists() and any(root.iterdir()):
            return _env("demo_dir_not_empty", {"message": "choose an empty or new directory"})
    else:
        root = Path.home() / f"{PREFIX}{secrets.token_hex(3)}"
    missing = _prerequisites()
    if missing is not None:
        return _env("demo_prerequisite_missing", missing)
    if root.is_dir() and not root.is_symlink() and not any(root.iterdir()):
        root.rmdir()  # an empty directory named by --dir becomes the sandbox itself
    box = _Sandbox(root, log)
    started = time.monotonic()
    result: dict[str, Any] = {}
    failure: DemoError | None = None
    try:
        box.create()
        if log is not None:
            log(f"team-git demo: sandbox {root}")
        result = _flow(box)
    except DemoError as exc:
        failure = exc
    except subprocess.TimeoutExpired:
        failure = DemoError(box.steps[-1]["step"] if box.steps else "start", "step_timeout")
    except FileExistsError:
        failure = DemoError("create_sandbox", "demo_dir_exists")
    finally:
        created = box.created  # also when create() itself failed half-way or was interrupted
        if created and not keep:
            _remove(root)
    data: dict[str, Any] = {
        "steps": box.steps,
        "elapsed_ms": int((time.monotonic() - started) * 1000),
        "sandbox": str(root),
        "kept": bool(keep and created),
        "cleaned": bool(created and not keep and not root.exists()),
    }
    if failure is not None:
        return _env("demo_failed", {**data, "failed_step": failure.step, "step_error_code": failure.code})
    return _env("", {**data, **result}, status="ok")


__all__ = ["MARKER", "clean", "run_demo"]
