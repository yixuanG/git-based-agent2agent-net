"""Low-resource catch-up scheduling: macOS ``launchd`` plist / Windows ``schtasks`` XML / Linux ``systemd --user``.

No resident daemon: the OS runs ``team-git sync --json`` at login, on network changes and every N hours
(4-6 by default). Everything is generated as text first (``dry_run`` is the default) so tests can parse and verify
the configuration without touching the machine's scheduled tasks. Output of the job is discarded (no content logs).
On Linux the plan is a ``team-git-sync.service`` (oneshot) plus a ``team-git-sync.timer`` in
``~/.config/systemd/user/``, installed with ``systemctl --user`` (no root, no resident daemon).
"""

from __future__ import annotations

import configparser
import os
import plistlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

LABEL = "dev.team-git.sync"
TASK_NAME = "team-git-sync"
SYSTEMD_SERVICE = f"{TASK_NAME}.service"
SYSTEMD_TIMER = f"{TASK_NAME}.timer"
PLATFORMS = ("darwin", "windows", "linux")
MIN_HOURS, MAX_HOURS = 4, 6


@dataclass
class SchedulePlan:
    platform: str
    interval_hours: int
    program: list[str]
    target_path: str
    content: str
    install_commands: list[list[str]] = field(default_factory=list)
    # Further files written next to ``target_path`` (Linux: the ``.service`` unit the timer starts): path -> text.
    extra_files: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "platform": self.platform,
            "interval_hours": self.interval_hours,
            "program": self.program,
            "target_path": self.target_path,
            "content": self.content,
            "install_commands": self.install_commands,
        }
        if self.extra_files:
            out["extra_files"] = dict(self.extra_files)
        return out


def current_platform() -> str:
    """``darwin`` / ``windows`` / ``linux`` (other POSIX systems are reported as they are, and refused by ``plan``)."""
    if sys.platform == "win32":
        return "windows"
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform


def _is_absolute_for(platform: str, p: str) -> bool:
    """Strict per-platform absolute path: no drive-relative ``C:x.exe``, no relative ``bin\\x``."""
    if platform == "windows":
        drive_abs = len(p) >= 3 and p[0].isalpha() and p[1] == ":" and p[2] in ("\\", "/")
        return drive_abs or p.startswith("\\\\")
    return p.startswith("/")


def _has_control(text: str) -> bool:
    """C0 controls and DEL: invalid in XML 1.0, refused by systemd, never part of a sane program path."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def _program(team_git_bin: str | None, platform: str | None = None) -> list[str]:
    """Absolute program path only: launchd / schtasks never resolve PATH the way a shell does."""
    plat = platform or current_platform()
    if team_git_bin:
        if _has_control(team_git_bin):
            raise ValueError("--bin must not contain control characters")
        if not _is_absolute_for(plat, team_git_bin):
            raise ValueError("--bin must be an absolute path")
        return [team_git_bin, "sync", "--json"]
    found = shutil.which("team-git")
    prog = (
        [os.path.abspath(found), "sync", "--json"]
        if found
        else [os.path.abspath(sys.executable), "-m", "team_git.cli", "sync", "--json"]
    )
    if _has_control(prog[0]):
        raise ValueError("the team-git program path contains control characters: pass --bin")
    return prog


def _hours(interval_hours: int) -> int:
    if not MIN_HOURS <= int(interval_hours) <= MAX_HOURS:
        raise ValueError(f"interval_hours must be within {MIN_HOURS}-{MAX_HOURS}")
    return int(interval_hours)


def launchd_plist(
    *, interval_hours: int = 4, team_git_bin: str | None = None, environment: dict[str, str] | None = None
) -> bytes:
    data: dict[str, Any] = {
        "Label": LABEL,
        "ProgramArguments": _program(team_git_bin, "darwin"),
        "RunAtLoad": True,  # login / boot catch-up
        "StartInterval": _hours(interval_hours) * 3600,
        # Network configuration changes touch this directory: run a catch-up when coming back online.
        "WatchPaths": ["/Library/Preferences/SystemConfiguration"],
        "ThrottleInterval": 300,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "Nice": 10,
        "StandardOutPath": "/dev/null",
        "StandardErrorPath": "/dev/null",
    }
    if environment:
        data["EnvironmentVariables"] = dict(environment)
    return plistlib.dumps(data, sort_keys=True)


def schtasks_xml(*, interval_hours: int = 4, team_git_bin: str | None = None, user_id: str | None = None) -> str:
    prog = _program(team_git_bin, "windows")
    hours = _hours(interval_hours)
    # Everything here must be installable by a standard user: a boot trigger, or a logon trigger for "any user", needs
    # an administrator. Nothing is lost without the boot trigger: the task runs with the user's interactive token, so it
    # could not run before logon anyway, and StartWhenAvailable catches up on intervals missed while powered off.
    domain, name = os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")
    user = escape(user_id or (f"{domain}\\{name}" if domain and name else name))
    principal = f"<UserId>{user}</UserId>" if user else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>team-git catch-up sync (no resident daemon)</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled>{principal}<Delay>PT1M</Delay></LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
      <Delay>PT1M</Delay>
    </EventTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Repetition><Interval>PT{hours}H</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author">{principal}<LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Priority>7</Priority>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{escape(prog[0])}</Command><Arguments>{escape(" ".join(prog[1:]))}</Arguments></Exec>
  </Actions>
</Task>
"""


def _systemd_arg(arg: str) -> str:
    """Quote one ``ExecStart=`` word: specifiers (``%``) and variables (``$``) are escaped, never expanded."""
    if _has_control(arg):
        raise ValueError("program arguments must not contain control characters")
    escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def _systemd_unquote(line: str) -> list[str]:
    return shlex.split(line.replace("%%", "%").replace("$$", "$"), posix=True)


def systemd_units(*, interval_hours: int = 4, team_git_bin: str | None = None) -> tuple[str, str]:
    """``(service, timer)`` unit texts for ``systemd --user``: catch-up at login and every N hours, no daemon."""
    prog = _program(team_git_bin, "linux")
    hours = _hours(interval_hours)
    service = (
        "[Unit]\n"
        "Description=team-git catch-up sync (no resident daemon)\n"
        "Wants=network-online.target\n"
        "After=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={' '.join(_systemd_arg(a) for a in prog)}\n"
        "Nice=10\n"
        "IOSchedulingClass=idle\n"
        "TimeoutStartSec=30min\n"
        "StandardOutput=null\n"
        "StandardError=null\n"
    )
    timer = (
        "[Unit]\n"
        f"Description=Run team-git catch-up sync every {hours}h\n"
        "\n"
        "[Timer]\n"
        "OnStartupSec=1min\n"
        f"OnUnitActiveSec={hours}h\n"
        "AccuracySec=5min\n"
        "RandomizedDelaySec=5min\n"
        f"Unit={SYSTEMD_SERVICE}\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return service, timer


def _units(text: str) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
    parser.optionxform = str  # type: ignore[assignment,method-assign]
    parser.read_string(text)
    return parser


def plan(
    *, platform: str | None = None, interval_hours: int = 4, team_git_bin: str | None = None, home: Path | None = None
) -> SchedulePlan:
    plat = platform or current_platform()
    h = home or Path.home()
    extra: dict[str, str] = {}
    if plat in PLATFORMS:
        _program(team_git_bin, plat)  # validate the binary for the TARGET platform before rendering anything
    if plat == "darwin":
        target = h / "Library" / "LaunchAgents" / f"{LABEL}.plist"
        content = launchd_plist(interval_hours=interval_hours, team_git_bin=team_git_bin).decode("utf-8")
        uid = os.getuid() if hasattr(os, "getuid") else 0
        cmds = [
            ["launchctl", "bootout", f"gui/{uid}", str(target)],
            ["launchctl", "bootstrap", f"gui/{uid}", str(target)],
        ]
    elif plat == "windows":
        target = h / "AppData" / "Local" / "team-git" / f"{TASK_NAME}.xml"
        content = schtasks_xml(interval_hours=interval_hours, team_git_bin=team_git_bin)
        cmds = [["schtasks", "/Create", "/F", "/TN", TASK_NAME, "/XML", str(target)]]
    elif plat == "linux":
        unit_dir = h / ".config" / "systemd" / "user"
        target = unit_dir / SYSTEMD_TIMER
        service, content = systemd_units(interval_hours=interval_hours, team_git_bin=team_git_bin)
        extra[str(unit_dir / SYSTEMD_SERVICE)] = service
        cmds = [
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", SYSTEMD_TIMER],
        ]
    else:
        raise ValueError(f"unsupported platform for scheduling: {plat}")
    return SchedulePlan(
        platform=plat,
        interval_hours=_hours(interval_hours),
        program=_program(team_git_bin, plat),
        target_path=str(target),
        content=content,
        install_commands=cmds,
        extra_files=extra,
    )


def validate(p: SchedulePlan) -> list[str]:
    """Parse the generated configuration back; returns problems (empty == valid)."""
    problems: list[str] = []
    if p.platform == "darwin":
        try:
            data = plistlib.loads(p.content.encode("utf-8"))
        except (plistlib.InvalidFileException, ValueError, ET.ParseError):
            return ["plist_unparseable"]
        if data.get("ProgramArguments") != p.program:
            problems.append("program_mismatch")
        if not MIN_HOURS * 3600 <= int(data.get("StartInterval", 0)) <= MAX_HOURS * 3600:
            problems.append("interval_out_of_range")
        if data.get("KeepAlive"):
            problems.append("resident_daemon")
    elif p.platform == "linux":
        problems.extend(_validate_systemd(p))
    elif p.platform == "windows":
        try:
            root = ET.fromstring(p.content.replace('encoding="UTF-16"', 'encoding="UTF-8"').encode("utf-8"))
        except ET.ParseError:
            return ["xml_unparseable"]
        ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
        interval = root.find(".//t:Repetition/t:Interval", ns)
        if interval is None or interval.text != f"PT{p.interval_hours}H":
            problems.append("interval_missing")
        if root.find(".//t:Exec/t:Command", ns) is None:
            problems.append("command_missing")
    else:
        problems.append("unsupported_platform")
    return problems


def _validate_systemd(p: SchedulePlan) -> list[str]:
    problems: list[str] = []
    try:
        timer = _units(p.content)
    except configparser.Error:
        return ["timer_unparseable"]
    if timer.get("Timer", "OnUnitActiveSec", fallback="") != f"{p.interval_hours}h" or not (
        MIN_HOURS <= p.interval_hours <= MAX_HOURS
    ):
        problems.append("interval_out_of_range")
    if timer.get("Timer", "Unit", fallback="") != SYSTEMD_SERVICE:
        problems.append("timer_unit_mismatch")
    if timer.get("Install", "WantedBy", fallback="") != "timers.target":
        problems.append("timer_not_installable")
    services = [text for path, text in p.extra_files.items() if Path(path).name == SYSTEMD_SERVICE]
    if len(services) != 1:
        return [*problems, "service_missing"]
    try:
        service = _units(services[0])
    except configparser.Error:
        return [*problems, "service_unparseable"]
    if service.get("Service", "Type", fallback="") != "oneshot":
        problems.append("resident_daemon")
    if service.get("Service", "Restart", fallback="no") not in ("no", ""):
        problems.append("resident_daemon")
    try:
        program = _systemd_unquote(service.get("Service", "ExecStart", fallback=""))
    except ValueError:
        program = []
    if program != p.program:
        problems.append("program_mismatch")
    return problems


def install(p: SchedulePlan, *, dry_run: bool = True) -> dict[str, Any]:
    """Write + register the task. ``dry_run`` (default) only returns what would happen."""
    problems = validate(p)
    if problems:
        return {"installed": False, "problems": problems}
    if dry_run:
        return {"installed": False, "dry_run": True, "plan": p.to_dict()}
    target = Path(p.target_path)
    try:
        for extra_path, text in p.extra_files.items():  # the unit a timer starts must exist before the timer
            _replace_file(Path(extra_path), text.encode("utf-8"))
        _replace_file(target, p.content.encode("utf-16" if p.platform == "windows" else "utf-8"))
    except OSError as exc:
        return {"installed": False, "problems": ["write_failed"], "error": type(exc).__name__}
    results: list[dict[str, Any]] = []
    for cmd in p.install_commands:
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        except FileNotFoundError:
            results.append({"cmd": cmd[0], "returncode": None, "error": "command_not_found"})
            break
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append({"cmd": cmd[0], "returncode": None, "error": type(exc).__name__})
            break
        results.append({"cmd": cmd[0], "returncode": proc.returncode})
    # launchd: ``bootout`` of a job that is not loaded yet fails harmlessly; every other step must succeed.
    required = results[1:] if p.platform == "darwin" else results
    ok = len(results) == len(p.install_commands) and bool(required) and all(r["returncode"] == 0 for r in required)
    return {"installed": ok, "results": results}


def _replace_file(path: Path, data: bytes) -> None:
    """Write through a fresh temporary file and rename it over ``path``: a planted link is replaced, never followed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


__all__ = [
    "LABEL",
    "PLATFORMS",
    "SYSTEMD_SERVICE",
    "SYSTEMD_TIMER",
    "TASK_NAME",
    "SchedulePlan",
    "current_platform",
    "install",
    "launchd_plist",
    "plan",
    "schtasks_xml",
    "systemd_units",
    "validate",
]
