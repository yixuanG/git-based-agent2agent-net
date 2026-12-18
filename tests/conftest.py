"""Function-scoped stores. Run pytest with the project's default prepend import mode."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest
from fixtures import (
    ClaudeStore,
    CodexStore,
    GitTeam,
    ScannerMode,
    T3Store,
    documents,
    make_gitleaks,
    make_team,
)


@pytest.fixture(autouse=True)
def sandbox(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Redirect discovery and local Git subprocesses away from developer state."""
    root = tmp_path / "profile"
    root.mkdir()
    monkeypatch.chdir(root)
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: root))
    for name in tuple(os.environ):
        if name.startswith(("TEAM_GIT_", "GIT_")) or name == "SSH_AUTH_SOCK":
            monkeypatch.delenv(name)
    for name, path in {
        "TEAM_GIT_HOME": root / ".team-git",
        "T3_DATA_DIR": root / ".t3" / "userdata",
        "CLAUDE_CONFIG_DIR": root / ".claude",
        "CODEX_HOME": root / ".codex",
        "APPDATA": root / "AppData" / "Roaming",
        "LOCALAPPDATA": root / "AppData" / "Local",
        "XDG_CONFIG_HOME": root / ".config",
    }.items():
        path.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv(name, str(path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_TERMINAL_PROMPT", "0")
    monkeypatch.setenv("GIT_ALLOW_PROTOCOL", "file")
    return root


@pytest.fixture
def team_home(sandbox: Path) -> Path:
    return sandbox / ".team-git"


@pytest.fixture
def workspace(sandbox: Path) -> Path:
    path = sandbox / "projects" / "bid"
    path.mkdir(parents=True)
    return path


@pytest.fixture
def t3_store(sandbox: Path, workspace: Path) -> T3Store:
    store = T3Store(sandbox / ".t3" / "userdata")
    store.project(workspace)
    return store


@pytest.fixture
def t3_graph(t3_store: T3Store) -> T3Store:
    t3_store.relay_graph()
    return t3_store


@pytest.fixture
def claude_store(sandbox: Path) -> ClaudeStore:
    support = sandbox / "Library" / "Application Support" if sys.platform == "darwin" else Path(os.environ["APPDATA"])
    return ClaudeStore(sandbox / ".claude", support)


@pytest.fixture
def codex_store(sandbox: Path) -> CodexStore:
    return CodexStore(sandbox / ".codex")


@pytest.fixture
def attachments(workspace: Path) -> dict[str, Path]:
    return documents(workspace / "附件")


@pytest.fixture
def gitleaks_factory(tmp_path: Path) -> Callable[[ScannerMode], Path]:
    return lambda mode: make_gitleaks(tmp_path / "scanners" / mode, mode)


@pytest.fixture
def fake_gitleaks(
    request: pytest.FixtureRequest, gitleaks_factory: Callable[[ScannerMode], Path], monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Explicit opt-in only; indirect parametrization selects pass/leak/crash/timeout."""
    exe = gitleaks_factory(getattr(request, "param", "pass"))
    monkeypatch.setenv("PATH", str(exe.parent) + os.pathsep + os.environ.get("PATH", ""))
    return exe


@pytest.fixture
def git_team(tmp_path: Path, request: pytest.FixtureRequest) -> GitTeam:
    """Use @pytest.mark.parametrize('git_team', [3], indirect=True) for three devices."""
    return make_team(tmp_path / "team", getattr(request, "param", 2))
