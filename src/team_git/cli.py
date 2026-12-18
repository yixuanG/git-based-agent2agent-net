"""``team-git`` command line. Every command returns a ``ResponseEnvelope``; ``--json`` prints it verbatim.

Exit codes: 0 = ok / queued / published / prepared / launched, 2 = held, 1 = error.
The CLI never launches a model thread (it cannot guarantee ``approval-required``): ``fork`` only prepares.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from team_git import __version__
from team_git.models import ResponseEnvelope


def _env(status: str, data: dict[str, Any] | None = None, code: str | None = None) -> ResponseEnvelope:
    return ResponseEnvelope(status=status, data=data or {}, error_code=code)  # type: ignore[arg-type]


def _service(args: argparse.Namespace) -> Any:
    from team_git.config import default_config_path
    from team_git.service import TeamGitService

    path = Path(args.config) if args.config else default_config_path()
    if not path.exists():
        raise FileNotFoundError("not_initialized")
    return TeamGitService(config_path=path, include_t3=bool(getattr(args, "include_t3", False)))


def _repo_map(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items or []:
        alias, sep, path = item.partition("=")
        if not sep or not alias or not path:
            raise ValueError("--repo expects alias=/path/to/repo")
        out[alias] = path
    return out


# ---------------------------------------------------------------------------
# command handlers
# ---------------------------------------------------------------------------


def _interactive(a: argparse.Namespace) -> bool:
    """A person at a terminal (and no ``--json``): only then may a command ask a question."""
    if getattr(a, "json", False):
        return False
    try:
        return sys.stdin.isatty() and sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _ask(prompt: str) -> str:
    sys.stderr.write(prompt)
    sys.stderr.flush()
    try:
        return input().strip()
    except EOFError:
        return ""


_CROCKFORD_ALIASES = str.maketrans({"O": "0", "I": "1", "L": "1"})


def _fp_norm(text: str) -> str:
    """Short-fingerprint spelling as ``fingerprints_match`` reads it: any case, no hyphens, O=0, I/L=1."""
    return "".join(text.split()).replace("-", "").upper().translate(_CROCKFORD_ALIASES)


def _fp_answer_matches(answer: str, full: str, short: str) -> bool:
    """An interactive answer names this key: the full fingerprint, the whole short one, or its last group."""
    answer = (answer or "").strip()
    if not answer or not short:
        return False
    if full and answer == full:
        return True
    typed = _fp_norm(answer)
    return typed in (_fp_norm(short), _fp_norm(short.rsplit("-", 1)[-1]))


def _confirm_fingerprint(fps: dict[str, Any]) -> bool:
    """Interactive check of a requester's key: the full fingerprint, the short one, or its last group."""
    full, short = str(fps.get("fingerprint") or ""), str(fps.get("fingerprint_short") or "")
    sys.stderr.write(f"Requesting key:\n  fingerprint        {full}\n  fingerprint_short  {short}\n")
    answer = _ask("Verify it with the requester out of band, then type the full fingerprint or the last 4 characters: ")
    return _fp_answer_matches(answer, full, short)


def cmd_init(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git.service import initialize

    return initialize(
        a.author,
        device_id=a.device_id,
        team_repo_url=a.team_repo_url or "",
        team_name=a.team_name,
        config_path=Path(a.config) if a.config else None,
        bootstrap_team=a.bootstrap,
    )


def cmd_register(a: argparse.Namespace) -> ResponseEnvelope:
    sources = a.source
    with _service(a) as s:
        if not a.replace and not sources and _interactive(a) and s.config.get_project(a.slug) is None:
            from team_git.adapters.registry import NATIVE_SOURCES, probe_installed_sources

            probe = probe_installed_sources(s.config, include_t3=False)
            sys.stderr.write("Detected clients (existence check only, nothing was read):\n")
            for kind in NATIVE_SOURCES:
                sys.stderr.write(f"  {kind:<12} {'installed' if probe[kind]['installed'] else 'not found'}\n")
            answer = _ask(
                "Enable which sources for this project? (comma-separated, e.g. claude_code,codex; empty cancels): "
            )
            picked = [x.strip() for x in answer.replace(" ", ",").split(",") if x.strip()]
            bad = [x for x in picked if x not in (*NATIVE_SOURCES, "t3")]
            if bad:
                return _env("error", {"message": f"unknown source(s): {', '.join(bad)}"}, "invalid_argument")
            sources = picked or None
        given = {
            "t3_project_ids": a.t3_project_id,
            "allowed_roots": a.root,
            "trusted_repositories": _repo_map(a.repo) if a.repo else None,
            "enabled_sources": sources,
            "enabled_at": a.enabled_at,
            "binary_policy": a.binary_policy,
            "auto_publish": a.auto,
            "cooldown_seconds": a.cooldown,
            "tracked_files": a.track,
        }
        # Options left out stay UNSET: --replace keeps their current values (including the enabled sources).
        return s.register(
            a.slug,
            replace=a.replace,
            require_explicit_sources=not a.replace,
            **{k: v for k, v in given.items() if v is not None},
        )


def cmd_projects(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.list_projects(include_t3=bool(getattr(a, "include_t3", False)))


def cmd_unregister(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.unregister(a.slug)


def cmd_member(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.add_member(a.uid, a.did, a.key_id, a.public_key, role=a.role)


def cmd_revoke_member(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.revoke_member(a.uid, a.did)


def _device(parts: list[str]) -> tuple[str, str]:
    if len(parts) == 1 and parts[0].count("/") == 1:
        uid, did = parts[0].split("/")
    elif len(parts) == 2 and "/" not in parts[0] and "/" not in parts[1]:
        uid, did = parts
    else:
        raise ValueError("name the device as uid/did or as uid did")
    if not uid or not did:
        raise ValueError("name the device as uid/did or as uid did")
    return uid, did


def cmd_join(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git.service import join

    confirm = None
    if _interactive(a) and not a.trust_admin:

        def confirm(info: dict[str, Any]) -> bool:
            sys.stderr.write(
                f"Team:            {info.get('team_name')}\n"
                f"Genesis commit:  {str(info.get('genesis_oid') or '')[:12]}\n"
                "Admins who signed it:\n"
            )
            signers = []
            for adm in info.get("admin_signers") or []:
                full, short = str(adm.get("fingerprint") or ""), str(adm.get("fingerprint_short") or "")
                signers.append((full, short))
                sys.stderr.write(f"  {adm.get('uid')}/{adm.get('did')}  {short}\n")
            answer = _ask(
                "Compare with what the admin told you, then type that fingerprint (full, short or its last 4 characters): "
            )
            return any(_fp_answer_matches(answer, full, short) for full, short in signers)

    return join(
        a.repo,
        author=a.author,
        device_id=a.device_id,
        trust_admin=a.trust_admin,
        replace=a.replace,
        offline=a.offline,
        out=Path(a.out) if a.out else None,
        status=a.status,
        confirm_trust=confirm,
        config_path=Path(a.config) if a.config else None,
    )


def _read_join_file(name: str) -> bytes | ResponseEnvelope:
    """The bytes of a ``.team-git-join.json`` (or stdin for ``-``), read with a hard cap and fixed error codes."""
    import os
    import stat

    from team_git.security.join_signing import MAX_JOIN_BUNDLE_BYTES

    limit = MAX_JOIN_BUNDLE_BYTES + 1  # one byte more than allowed: the verifier reports it as too large
    if name == "-":
        return sys.stdin.buffer.read(limit)
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
    except OSError:
        return _env("error", {"message": "the join file cannot be read"}, "join_file_unreadable")
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return _env("error", {"message": "the join file is not a regular file"}, "join_file_unreadable")
        chunks: list[bytes] = []
        size = 0
        while size < limit and (chunk := os.read(fd, limit - size)):
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks)
    except OSError:
        return _env("error", {"message": "the join file cannot be read"}, "join_file_unreadable")
    finally:
        os.close(fd)


def cmd_members(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        cmd = a.members_cmd
        if cmd == "list":
            return s.list_members()
        if cmd == "invite":
            return s.invite_member()
        if cmd == "pending":
            return s.pending_members(fetch=not a.no_fetch, limit=a.limit)
        confirm = _confirm_fingerprint if _interactive(a) else None
        if cmd == "approve":
            uid, did = _device(a.device)
            return s.approve_member(
                uid, did, fingerprint=a.fingerprint, expected_oid=a.expected_oid, role=a.role, confirm=confirm
            )
        if cmd == "reject":
            uid, did = _device(a.device)
            return s.reject_member(uid, did, expected_oid=a.expected_oid)
        if cmd == "add":
            data = _read_join_file(a.from_file)
            if isinstance(data, ResponseEnvelope):
                return data
            return s.add_member_from_bundle(data, fingerprint=a.fingerprint, role=a.role, confirm=confirm)
        if cmd == "revoke":
            uid, did = _device(a.device)
            return s.revoke_member(uid, did, explicit_admin=True)
    return _env("error", code="unknown_members_command")


def cmd_discover(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.discover_and_triage(
            include_history=a.include_history,
            project=a.project,
            source=a.source,
            since=a.since,
            limit=a.limit if a.include_history else None,
        )


def cmd_triage(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        if a.triage_cmd == "list":
            return s.triage_list(origin=a.origin)
        if a.triage_cmd == "approve":
            return s.approve_triage(
                a.conversation_id,
                project_slug=a.project,
                follow=bool(a.follow),
                turn_range=a.turns,
                all_turns=a.all_turns,
            )
        if a.triage_cmd == "dismiss":
            if a.history == bool(a.conversation_id):
                return _env("error", {"message": "pass a conversation id or --history"}, "invalid_argument")
            return s.dismiss_history_triage() if a.history else s.dismiss_triage(a.conversation_id)
        if a.triage_cmd == "bind":
            return s.bind_triage_project(a.conversation_id, a.project)
    return _env("error", code="unknown_triage_command")


def _conversation_ref(a: argparse.Namespace) -> str:
    if getattr(a, "thread", None):
        return "thread:" + a.thread  # --thread sugar => T3 SourceRef
    if getattr(a, "ref", None):
        return a.ref
    raise ValueError("conversation reference required (REF or --thread)")


def cmd_stage(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.stage(
            _conversation_ref(a),
            trigger=a.trigger,
            actor=a.actor,
            project_slug=a.project,
            now=a.now,
            turn_range=a.turns,
            confirmed_binary_paths=a.confirm_binary or [],
            request_id=a.request_id,
            unlock=a.unlock,
            expect_generation=a.expect_generation,
        )


def cmd_thread_status(a: argparse.Namespace) -> ResponseEnvelope:
    """Read-only by construction: no service, no StateDB, no conversation binding."""
    from team_git.config import default_config_path
    from team_git.thread_status import run_thread_status

    return run_thread_status(
        Path(a.config) if a.config else default_config_path(),
        thread_id=a.thread,
        previously_shared=a.previously_shared,
        include_t3=bool(getattr(a, "include_t3", False)),
    )


def cmd_unlock(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.unlock_thread(_conversation_ref(a), via=a.via)


def cmd_lock(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.lock_thread(_conversation_ref(a))


def cmd_push(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        if a.ref or a.thread:
            return s.stage(
                _conversation_ref(a),
                trigger="manual",
                actor="cli",
                now=True,
                confirmed_binary_paths=a.confirm_binary or [],
                request_id=a.request_id,
                unlock=a.unlock,
            )
        return s.sync(pull=False, push=True)


def cmd_cancel(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.cancel_queued(a.target)


def cmd_queue(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.queue_status(a.ref)


def cmd_process_due(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.process_due()


def cmd_sync(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        if a.pull and not a.push:
            return s.sync_pull()
        if a.push and not a.pull:
            return s.sync(pull=False, push=True)
        return s.sync()


def cmd_feed(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        if a.html:
            return s.export_feed_inbox(
                project=a.project,
                author=a.author,
                unread_only=a.unread,
                limit=a.limit,
                out_dir=Path(a.out) if a.out else None,
            )
        return s.feed(project=a.project, author=a.author, unread_only=a.unread, limit=a.limit)


def cmd_search(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.search(a.query, project=a.project, author=a.author, share_id=a.share, revision_id=a.rev, limit=a.limit)


def cmd_read(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.read(a.share_id, revision_id=a.rev, since_revision_id=a.since, offset=a.offset, limit=a.limit)


def cmd_mark_read(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.mark_read(a.branch, a.share_id, a.revision_id)


def cmd_fork(a: argparse.Namespace) -> ResponseEnvelope:
    mode = "dev" if a.dev else "relay" if a.relay else None
    with _service(a) as s:
        # No launcher: the CLI path cannot verify approval-required => prepared only (SEC-FORK-01).
        return s.fork(
            a.share_id,
            a.rev,
            mode=mode,
            confirm_gaps=a.confirm_gaps,
            request_id=a.request_id,
            title=a.title,
            launcher=None,
        )


def cmd_link_fork(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.link_fork_thread(a.fork_id, a.thread_id)


def cmd_private(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.mark_private(_conversation_ref(a))


def cmd_unprivate(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.unprivate(_conversation_ref(a), confirm=a.confirm)


def cmd_unshare(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.unshare(a.share_id, a.rev, reason=a.reason or "")


def cmd_export(a: argparse.Namespace) -> ResponseEnvelope:
    with _service(a) as s:
        return s.export(
            a.share_id, Path(a.out) if a.out else None, revision_id=a.rev, formats=a.format or ["md", "html"]
        )


def cmd_doctor(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git.config import ConfigError

    try:
        with _service(a) as s:
            if a.dump_schema:
                return s.dump_schema(a.source)
            if a.source:
                return _env("error", {"message": "--source only goes with --dump-schema"}, "invalid_argument")
            env = s.doctor()
            if a.exit_code and not env.data.get("can_publish"):
                a.exit_override = 1
            return env
    except FileNotFoundError:
        return _env("error", {"checks": [{"name": "config", "status": "fail", "code": "missing"}]}, "not_initialized")
    except (ConfigError, Exception):  # fixed codes only: never echo paths or parser messages
        return _env("error", {"checks": [{"name": "config", "status": "fail", "code": "malformed"}]}, "config_invalid")


def cmd_schedule(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git.scheduler import install, plan

    try:
        p = plan(platform=a.platform, interval_hours=a.interval_hours, team_git_bin=a.bin)
    except ValueError as exc:
        return _env("error", {"message": str(exc)}, "invalid_schedule")
    res = install(p, dry_run=not a.install)
    status = "ok" if (res.get("installed") or res.get("dry_run")) else "error"
    return _env(status, res, None if status == "ok" else "schedule_install_failed")


def cmd_demo(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git import demo

    if a.clean:
        return demo.clean()
    log = None if a.json else (lambda line: sys.stderr.write(line + "\n"))
    return demo.run_demo(keep=a.keep, directory=Path(a.dir) if a.dir else None, log=log)


def cmd_mcp(a: argparse.Namespace) -> ResponseEnvelope:
    from team_git.mcp_server import run_stdio

    try:
        run_stdio(config_path=Path(a.config) if a.config else None)
    except Exception as exc:
        sys.stderr.write(f"team-git mcp: {type(exc).__name__}\n")
        return _env("error", {}, "mcp_failed")
    return _env("ok")


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """Argument errors exit 1 (never 2, which means ``held``); with ``--json`` they are a ResponseEnvelope."""

    def error(self, message: str) -> None:  # type: ignore[override]
        if "--json" in sys.argv[1:] or _JSON_MODE[0]:
            env = _env("error", {}, "invalid_argument")
            sys.stdout.write(json.dumps(env.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
            raise SystemExit(1)
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(1)


_JSON_MODE = [False]


def build_parser() -> argparse.ArgumentParser:
    p = _Parser(prog="team-git", description="Git-backed async team AI conversation relay")
    p.add_argument("--json", action="store_true", help="print the ResponseEnvelope as JSON")
    p.add_argument("--debug", action="store_true", help="log structured diagnostics (codes and timings only)")
    p.add_argument("--config", help="path to config.toml (default: $TEAM_GIT_HOME/config.toml)")
    p.add_argument(
        "--include-t3",
        action="store_true",
        help="allow this command to read the local T3 data directory although no project enables T3",
    )
    p.add_argument("--version", action="version", version=f"team-git {__version__}")
    sub = p.add_subparsers(dest="command", required=True, parser_class=_Parser)

    def add(name: str, fn: Any, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        sp.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        # Accepted before or after the subcommand; SUPPRESS keeps a global ``--config`` from being overwritten.
        sp.add_argument("--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sp.add_argument("--include-t3", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        sp.set_defaults(fn=fn)
        return sp

    sp = add("init", cmd_init, "create config, device key and local bare repo")
    sp.add_argument("--author", required=True)
    sp.add_argument("--device-id")
    sp.add_argument("--team-repo-url")
    sp.add_argument("--team-name", default="team")
    sp.add_argument("--bootstrap", action="store_true", help="first admin: write main:TEAM.toml")

    sp = add("register", cmd_register, "register a team project (unregistered = 100%% private)")
    sp.add_argument("slug")
    sp.add_argument("--t3-project-id", action="append")
    sp.add_argument("--root", action="append", help="allowed root (forbidden roots are refused)")
    sp.add_argument("--repo", action="append", help="trusted repository alias=/path")
    sp.add_argument(
        "--source",
        action="append",
        choices=["claude_code", "codex", "antigravity", "t3"],
        help="enable a source (repeatable; required for a new project)",
    )
    sp.add_argument("--enabled-at")
    sp.add_argument("--binary-policy", choices=["confirm", "auto"], help="default: confirm")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--auto", dest="auto", action="store_true", default=None, help="sync unlocked threads (default)")
    g.add_argument("--no-auto", dest="auto", action="store_false", help="publish only on an explicit push")
    sp.add_argument("--cooldown", type=int, help="seconds, default: 60")
    sp.add_argument("--track", action="append")
    sp.add_argument("--replace", action="store_true", help="update; options left out keep their current value")

    sp = add("projects", cmd_projects, "list registered projects (and local T3 projects when T3 is in use)")

    sp = add("unregister", cmd_unregister, "stop future publishing for a registered project (keeps history)")
    sp.add_argument("slug")

    sp = add("join", cmd_join, "ask to join a team: trust its admin explicitly, then send a signed request")
    sp.add_argument("repo", help="the team repository URL")
    sp.add_argument("--author", help="your user id (sets this device up when it is new)")
    sp.add_argument("--device-id")
    sp.add_argument("--trust-admin", help="admin fingerprint you verified out of band (full or short form)")
    sp.add_argument("--replace", action="store_true", help="replace your own pending request")
    sp.add_argument("--offline", action="store_true", help="write .team-git-join.json instead of pushing")
    sp.add_argument("--out", help="where to write the join file (default: ./.team-git-join.json)")
    sp.add_argument("--status", action="store_true", help="show whether this device has joined")

    sp = add("members", cmd_members, "team members and join requests")
    msub = sp.add_subparsers(dest="members_cmd", required=True, parser_class=_Parser)
    for name, help_ in (
        ("list", "devices in the trusted TEAM.toml"),
        ("invite", "admin: print the join command for a newcomer"),
        ("pending", "admin: verified join requests waiting on the remote"),
        ("approve", "admin: admit a join request (atomic, compare-and-swap)"),
        ("reject", "admin: delete a pending join request"),
        ("add", "admin: admit a device from an offline .team-git-join.json"),
        ("revoke", "admin: revoke a device"),
    ):
        m = msub.add_parser(name, help=help_)
        m.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        m.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        m.add_argument("--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        if name == "pending":
            m.add_argument("--no-fetch", action="store_true")
            m.add_argument("--limit", type=int, default=100)
        if name in ("approve", "reject", "revoke"):
            m.add_argument("device", nargs="+", metavar="uid/did")
        if name in ("approve", "reject"):
            m.add_argument("--expected-oid")
        if name in ("approve", "add"):
            m.add_argument("--fingerprint", help="the requester's full or short fingerprint, verified out of band")
            m.add_argument("--role", choices=["member", "admin"], default="member")
        if name == "add":
            m.add_argument("--from", dest="from_file", required=True, help="join file, or - for stdin")

    sp = add("member", cmd_member, "admin (legacy): add a device to main:TEAM.toml")
    sp.add_argument("uid")
    sp.add_argument("did")
    sp.add_argument("key_id")
    sp.add_argument("public_key")
    sp.add_argument("--role", choices=["member", "admin"], default="member")

    sp = add("revoke-member", cmd_revoke_member, "admin (legacy): revoke a device in main:TEAM.toml")
    sp.add_argument("uid")
    sp.add_argument("did")

    sp = add("discover", cmd_discover, "discover candidates (non-T3: metadata-only triage)")
    sp.add_argument("--include-history", action="store_true", help="import sessions from before enabled_at")
    sp.add_argument("--project")
    sp.add_argument("--source", choices=["claude_code", "codex", "antigravity", "t3"])
    sp.add_argument("--since", help="history only: sessions changed on or after this date")
    sp.add_argument("--limit", type=int, default=20, help="history only: at most this many (default 20)")

    sp = add("triage", cmd_triage, "conversations waiting for your decision")
    tsub = sp.add_subparsers(dest="triage_cmd", required=True, parser_class=_Parser)

    def tparser(name: str) -> argparse.ArgumentParser:
        t = tsub.add_parser(name)
        t.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
        t.add_argument("--debug", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        t.add_argument("--config", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
        return t

    t = tparser("list")
    t.add_argument("--origin", choices=["live", "history", "all"], default="all")
    t = tparser("approve")
    t.add_argument("conversation_id")
    t.add_argument("--project", required=True)
    g = t.add_mutually_exclusive_group()
    g.add_argument("--follow", dest="follow", action="store_true", default=False, help="keep publishing new turns")
    g.add_argument("--no-follow", dest="follow", action="store_false", help="(default) publish once")
    g = t.add_mutually_exclusive_group()
    g.add_argument("--turns", help="N or N-M main-chat turns")
    g.add_argument("--all-turns", action="store_true", help="all turns (required for history items without --turns)")
    t = tparser("dismiss")
    t.add_argument("conversation_id", nargs="?")
    t.add_argument("--history", action="store_true", help="dismiss every pending history item")
    t = tparser("bind")
    t.add_argument("conversation_id")
    t.add_argument("--project", required=True)

    def stage_args(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("ref", nargs="?", help="conversation id / share id / source key")
        sp.add_argument("--thread", help="T3 thread id (sugar for a T3 SourceRef)")
        sp.add_argument("--confirm-binary", action="append", help="explicitly authorize a binary original")
        sp.add_argument("--request-id")
        sp.add_argument("--unlock", action="store_true", help="also unlock the T3 thread once it is published")

    sp = add("stage", cmd_stage, "queue (cooldown) or, with --now, publish immediately")
    stage_args(sp)
    sp.add_argument("--now", action="store_true")
    sp.add_argument("--turns", help="N or N-M main-chat turns (switches the conversation to manual)")
    sp.add_argument("--project")
    sp.add_argument("--trigger", default="manual")
    sp.add_argument("--actor", default="cli", choices=["cli", "user", "t3x", "scheduler"])
    sp.add_argument("--expect-generation", type=int, help="hold (grant_stale) if the thread was locked since")

    sp = add("push", cmd_push, "publish a conversation now, or push this device's branch")
    stage_args(sp)

    sp = add("cancel", cmd_cancel, "undo a queued publish (request id or conversation)")
    sp.add_argument("target")
    sp = add("queue", cmd_queue, "show pending publish queue")
    sp.add_argument("ref", nargs="?")
    add("process-due", cmd_process_due, "run cooldown-expired queue items")

    sp = add("sync", cmd_sync, "discover changes, send what is due, pull verified teammates")
    sp.add_argument("--pull", action="store_true")
    sp.add_argument("--push", action="store_true")

    sp = add("feed", cmd_feed, "teammates' shares with unread deltas")
    sp.add_argument("--project")
    sp.add_argument("--author")
    sp.add_argument("--unread", action="store_true")
    sp.add_argument("--limit", type=int, default=50)
    sp.add_argument("--html", action="store_true", help="write a static HTML inbox (read state unchanged)")
    sp.add_argument("--out", help="inbox directory (default: ~/TeamShare/exports/inbox)")

    sp = add("search", cmd_search, "full-text search over verified revisions")
    sp.add_argument("query")
    sp.add_argument("--project")
    sp.add_argument("--author")
    sp.add_argument("--share")
    sp.add_argument("--rev")
    sp.add_argument("--limit", type=int, default=20)

    sp = add("read", cmd_read, "read a revision with its delta")
    sp.add_argument("share_id")
    sp.add_argument("--rev")
    sp.add_argument("--since")
    sp.add_argument("--offset", type=int, default=0)
    sp.add_argument("--limit", type=int, default=500)

    sp = add("mark-read", cmd_mark_read, "advance the read baseline")
    sp.add_argument("branch")
    sp.add_argument("share_id")
    sp.add_argument("revision_id")

    sp = add("fork", cmd_fork, "prepare a relay/dev fork (never launches a model from the CLI)")
    sp.add_argument("share_id")
    sp.add_argument("--rev")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true")
    g.add_argument("--relay", action="store_true")
    sp.add_argument("--confirm-gaps", action="store_true")
    sp.add_argument("--request-id")
    sp.add_argument("--title")

    sp = add("link-fork", cmd_link_fork, "bind your new T3 thread to a prepared fork")
    sp.add_argument("fork_id")
    sp.add_argument("thread_id")

    sp = add("thread-status", cmd_thread_status, "share state of a T3 thread (strictly read-only)")
    sp.add_argument("--thread")
    sp.add_argument("--previously-shared", action="store_true", help="shared threads without automatic sync")

    sp = add("unlock", cmd_unlock, "allow a T3 thread to be shared (permission only: nothing is sent now)")
    sp.add_argument("ref", nargs="?")
    sp.add_argument("--thread")
    sp.add_argument("--via", choices=["unlock", "resume"], default="unlock")

    sp = add("lock", cmd_lock, "stop sharing a T3 thread and cancel everything pending or running for it")
    sp.add_argument("ref", nargs="?")
    sp.add_argument("--thread")

    sp = add("private", cmd_private, "mark a conversation private (also cancels queued items)")
    sp.add_argument("ref", nargs="?")
    sp.add_argument("--thread")

    sp = add("unprivate", cmd_unprivate, "lift a private mark (the thread stays locked; nothing is published)")
    sp.add_argument("ref", nargs="?")
    sp.add_argument("--thread")
    sp.add_argument("--confirm", action="store_true", help="required: the conversation may be published afterwards")

    sp = add("unshare", cmd_unshare, "withdraw a share (or one revision)")
    sp.add_argument("share_id")
    sp.add_argument("--rev")
    sp.add_argument("--reason")

    sp = add("export", cmd_export, "offline Markdown/HTML export (no scripts, strict CSP)")
    sp.add_argument("share_id")
    sp.add_argument("--rev")
    sp.add_argument("--out", help="default: ~/TeamShare/exports")
    sp.add_argument("--format", action="append", choices=["md", "html"])

    sp = add("doctor", cmd_doctor, "health check (codes only, no content)")
    sp.add_argument("--exit-code", action="store_true", help="exit 1 when publishing is not possible")
    sp.add_argument("--dump-schema", action="store_true", help="redacted structure of local client stores")
    sp.add_argument("--source", choices=["claude_code", "codex", "antigravity", "t3"], help="with --dump-schema")

    sp = add("schedule", cmd_schedule, "generate (default dry-run) or --install launchd/schtasks/systemd catch-up")
    sp.add_argument("--platform", choices=["darwin", "windows", "linux"])
    sp.add_argument("--interval-hours", type=int, default=4)
    sp.add_argument("--bin")
    sp.add_argument("--install", action="store_true")

    sp = add("demo", cmd_demo, "60-second end-to-end demo in an isolated sandbox")
    sp.add_argument("--keep", action="store_true", help="keep the sandbox afterwards")
    sp.add_argument("--dir", help="sandbox directory (default: ~/team-git-demo-<random>)")
    sp.add_argument("--clean", action="store_true", help="remove leftover demo sandboxes")

    add("mcp", cmd_mcp, "run the stdio MCP server (6 tools)")
    return p


def _text(v: Any) -> str:
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def _table(rows: list[list[str]], indent: str = "  ") -> list[str]:
    if not rows:
        return []
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return [indent + "  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip() for r in rows]


def _render(command: str, sub: str | None, env: ResponseEnvelope) -> list[str] | None:
    """Readable plain text for the commands people read most; ``None`` falls back to ``key: value`` lines."""
    d = env.data
    if command == "feed" and "index_path" in d and not isinstance(d.get("items"), list):
        return [
            f"  inbox: {d['index_path']}",
            f"  items: {d.get('items')} (withdrawn excluded: {d.get('excluded_withdrawn')})",
        ]
    if command == "discover":
        out = [f"  {k.replace('_', ' ')}: {_text(v)}" for k, v in d.items() if not k.startswith("history_available")]
        total = d.get("history_available_total")
        if isinstance(total, int) and total > 0:
            per = ", ".join(f"{k}: {v}" for k, v in sorted((d.get("history_available") or {}).items()))
            out.append(f"  {total} older session(s) from before their project's enabled_at ({per}).")
            out.append("  To review them, run: team-git discover --include-history")
        return out
    if command == "feed" and isinstance(d.get("items"), list):
        out = [f"  {d.get('unread', 0)} unread"]
        for i in d["items"]:
            delta = i.get("delta") or {}
            mark = "" if i.get("is_own") or delta.get("up_to_date") else "* "
            new = delta.get("new_turns")
            out.append(
                f"  {mark}{i.get('title') or '(untitled)'}  —  {i.get('author')}/{i.get('device_id')}"
                f" · {i.get('project')} · {i.get('created_at')}"
            )
            out.append(
                f"      share {i.get('share_id')} rev {i.get('revision_id')}"
                + (f" · {new} new turn(s)" if isinstance(new, int) and new else "")
            )
        if "index_path" in d:
            out.append(f"  inbox: {d['index_path']}")
        return out
    if command == "triage" and sub == "list":
        rows = [["CONVERSATION", "SOURCE", "ORIGIN", "SUGGESTED", "REASON", "TITLE"]]
        for i in d.get("items") or []:
            rows.append(
                [
                    _text(i.get("conversation_id")),
                    _text(i.get("adapter")),
                    _text(i.get("origin")),
                    _text(i.get("suggested_project")),
                    _text(i.get("reason")),
                    _text(i.get("title")),
                ]
            )
        return _table(rows) if len(rows) > 1 else ["  nothing waiting"]
    if command == "read" and "events" in d:
        m = d.get("manifest") or {}
        out = [
            f"  {m.get('title') or '(untitled)'}",
            f"  project {m.get('project')} · {m.get('author')}/{m.get('device_id')} · share {d.get('share_id')}"
            f" rev {d.get('revision_id')} · {d.get('total_events')} event(s)",
            "",
        ]
        for e in d["events"]:
            out.append(f"  [{e.get('type')}] {e.get('created_at') or ''}")
            out.extend("    " + line for line in str(e.get("text") or "").splitlines() or [""])
        if d.get("handoff"):
            out += ["", "  --- handoff ---", *("  " + line for line in str(d["handoff"]).splitlines())]
        return out
    if command == "fork" and ("first_message" in d or "next_steps" in d):
        out = [f"  {k}: {_text(d.get(k))}" for k in ("fork_id", "mode", "target_dir", "work_dir") if d.get(k)]
        if d.get("next_steps"):
            out.append("  next steps:")
            out.extend(f"    {n}. {step}" for n, step in enumerate(d["next_steps"], 1))
        if d.get("next_steps_path"):
            out.append(f"  written to: {d['next_steps_path']}")
        if d.get("first_message"):
            out += ["  first message:", *("    " + line for line in str(d["first_message"]).splitlines())]
        return out
    if command == "doctor" and "checks" in d:
        rows = [["CHECK", "STATUS", "CODE"]] + [[c["name"], c["status"], c.get("code", "")] for c in d["checks"]]
        out = [f"  version {d.get('version')} · can_read={d.get('can_read')} · can_publish={d.get('can_publish')}"]
        out += _table(rows)
        for kind in ("read", "publish"):
            if (d.get("blockers") or {}).get(kind):
                out.append(f"  {kind} blocked by: {', '.join(d['blockers'][kind])}")
        return out
    if command == "members" and sub == "list" and "members" in d:
        rows = [["DEVICE", "ROLE", "STATE", "FINGERPRINT"]]
        for m in d["members"]:
            rows.append(
                [
                    f"{m['uid']}/{m['did']}" + (" (this device)" if m.get("this_device") else ""),
                    _text(m.get("role")),
                    "revoked" if m.get("revoked") else "active",
                    _text(m.get("fingerprint_short")),
                ]
            )
        return [f"  team {d.get('team_name')}", *_table(rows)]
    if command == "members" and sub == "pending" and "requests" in d:
        rows = [["DEVICE", "STATE", "FINGERPRINT", "OID", "CREATED"]]
        for r in d["requests"]:
            rows.append(
                [
                    f"{r.get('uid')}/{r.get('did')}",
                    _text(r.get("state")) + (f" ({r['code']})" if r.get("code") else ""),
                    _text(r.get("fingerprint_short")),
                    _text(r.get("oid"))[:12],
                    _text(r.get("created_at")),
                ]
            )
        tail = [f"  {d.get('total')} request(s)" + (" (truncated)" if d.get("truncated") else "")]
        return (_table(rows) if len(rows) > 1 else ["  no pending join requests"]) + tail
    if command == "members" and sub == "invite" and "command" in d:
        return [
            f"  team {d.get('team_name')} · admin {d.get('admin')}",
            f"  admin fingerprint: {d.get('fingerprint')}",
            f"                     {d.get('fingerprint_short')}",
            "  send this command to the newcomer (and confirm the fingerprint by another channel):",
            f"    {d['command']}",
        ]
    if command == "projects" and "items" in d:
        rows = [["SLUG", "REGISTERED", "SOURCES", "ROOT"]]
        for i in d["items"]:
            rows.append(
                [
                    _text(i.get("slug") or i.get("suggested_slug")),
                    "yes" if i.get("registered") else "no",
                    ",".join(i.get("enabled_sources") or []),
                    _text(i.get("workspace_root")),
                ]
            )
        return _table(rows) if len(rows) > 1 else ["  no projects registered"]
    if command == "join":
        out = [f"  {k}: {_text(d.get(k))}" for k in ("state", "uid", "did", "team_name", "join_file") if d.get(k)]
        if d.get("fingerprint"):
            out += [f"  your fingerprint: {d['fingerprint']}", f"                    {d.get('fingerprint_short')}"]
        for adm in d.get("admin_signers") or []:
            out.append(f"  admin {adm.get('uid')}/{adm.get('did')}: {adm.get('fingerprint_short')}")
        if d.get("genesis_oid"):
            out.append(f"  genesis: {str(d['genesis_oid'])[:12]}")
        if d.get("message"):
            out.append(f"  {d['message']}")
        return out
    if command == "demo" and "steps" in d:
        # The steps were streamed to stderr while they ran: only the outcome is repeated here.
        out = [f"  {len(d['steps'])} step(s) in {d.get('elapsed_ms')} ms"]
        out.append(f"  sandbox {'kept at ' + d['sandbox'] if d.get('kept') else 'removed'}")
        if d.get("failed_step"):
            out.append(f"  failed at: {d['failed_step']} [{d.get('step_error_code')}]")
        return out
    return None


def _print_human(env: ResponseEnvelope, command: str = "", sub: str | None = None) -> None:
    """First line ``status [error_code]``, then readable text. Never truncated, never colored."""
    head = env.status + (f" [{env.error_code}]" if env.error_code else "")
    lines = [head]
    try:
        rendered = _render(command, sub, env)
    except (KeyError, TypeError, ValueError):
        rendered = None
    if rendered is None:
        rendered = [f"  {k}: {_text(v)}" for k, v in env.data.items()]
    lines.extend(rendered)
    sys.stdout.write("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# --debug
# ---------------------------------------------------------------------------

DEBUG_RETENTION_DAYS = 7


def _debug_dir(args: argparse.Namespace | None) -> Path:
    from team_git.config import default_team_git_home

    config = getattr(args, "config", None) if args is not None else None
    return (Path(config).parent if config else default_team_git_home()) / "logs"


def _debug_log(args: argparse.Namespace | None, event: dict[str, Any]) -> Path | None:
    """Append one structured event: fixed fields only (never arguments, paths, content or keys)."""
    import os
    import re
    import stat
    from datetime import UTC, datetime, timedelta

    try:
        folder = _debug_dir(args)
        if folder.is_symlink():
            return None  # never follow a planted link out of TEAM_GIT_HOME
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        st = os.lstat(folder)
        if not stat.S_ISDIR(st.st_mode):
            return None
        if hasattr(os, "getuid") and st.st_uid == os.getuid() and stat.S_IMODE(st.st_mode) & 0o077:
            os.chmod(folder, 0o700)
        now = datetime.now(UTC)
        path = folder / f"debug-{now:%Y-%m-%d}.log"
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            os.write(fd, (json.dumps({"ts": now.isoformat(timespec="milliseconds"), **event}) + "\n").encode())
        finally:
            os.close(fd)
        cutoff = (now - timedelta(days=DEBUG_RETENTION_DAYS)).strftime("%Y-%m-%d")
        for old in folder.iterdir():
            m = re.fullmatch(r"debug-(\d{4}-\d{2}-\d{2})\.log", old.name)
            if m and m.group(1) < cutoff and not old.is_symlink() and old.is_file():
                old.unlink(missing_ok=True)
        return path
    except OSError:
        return None


def _debug_event(args: argparse.Namespace, event: dict[str, Any], *, json_mode: bool) -> Path | None:
    """``--debug`` sink (PRD §5.6): with ``--json`` one JSON line on stderr (stdout stays exactly one envelope and no
    log file is written); otherwise the private log file under ``$TEAM_GIT_HOME/logs``."""
    if not json_mode:
        return _debug_log(args, event)
    from datetime import UTC, datetime

    try:
        line = json.dumps({"ts": datetime.now(UTC).isoformat(timespec="milliseconds"), **event}, sort_keys=True)
        sys.stderr.write(line + "\n")
        sys.stderr.flush()
    except (OSError, ValueError):
        pass
    return None


def _subcommand(args: argparse.Namespace) -> str | None:
    for name in ("members_cmd", "triage_cmd"):
        value = getattr(args, name, None)
        if isinstance(value, str):
            return value
    return None


def main(argv: Sequence[str] | None = None) -> int:
    import time

    from team_git.config import ConfigError

    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    _JSON_MODE[0] = "--json" in raw
    try:
        args = parser.parse_args(raw)
    except SystemExit as exc:
        return int(exc.code or 0) if isinstance(exc.code, int) else 1
    debug = bool(getattr(args, "debug", False))
    json_mode = bool(getattr(args, "json", False))
    started = time.monotonic()
    sub = _subcommand(args)
    if debug:
        _debug_event(args, {"command": args.command, "sub": sub, "phase": "start"}, json_mode=json_mode)
    failure: str | None = None
    try:
        env: ResponseEnvelope = args.fn(args)
    except ConfigError as exc:
        failure = type(exc).__name__
        env = _env("error", {}, "config_invalid")
    except FileNotFoundError as exc:
        failure = type(exc).__name__
        env = _env("error", {"message": "run `team-git init` first"}, "not_initialized")
    except ValueError as exc:
        failure = type(exc).__name__
        env = _env("error", {"message": str(exc)}, "invalid_argument")
    except Exception as exc:  # never dump tracebacks (could contain content) into JSON consumers
        failure = type(exc).__name__
        code = getattr(exc, "code", None)
        if type(exc).__name__ == "ServiceError" and isinstance(code, str):
            # A service refusal that escaped its envelope keeps its stable code (e.g. ``t3_not_enabled``).
            env = ResponseEnvelope(
                status="error", data={}, error_code=code, retryable=bool(getattr(exc, "retryable", False))
            )
        else:
            env = _env("error", {"message": type(exc).__name__}, "internal_error")
    if debug:
        path = _debug_event(
            args,
            {
                "command": args.command,
                "sub": sub,
                "phase": "end",
                "status": env.status,
                "error_code": env.error_code,
                "ms": int((time.monotonic() - started) * 1000),
                "exception": failure,
            },
            json_mode=json_mode,
        )
        if path is not None:
            sys.stderr.write(f"team-git: debug log {path}\n")
    if args.command == "mcp":
        return 1 if env.status == "error" else 0
    if json_mode:
        sys.stdout.write(json.dumps(env.to_dict(), ensure_ascii=False, sort_keys=True) + "\n")
    else:
        _print_human(env, args.command, sub)
    override = getattr(args, "exit_override", None)
    if isinstance(override, int):
        return override
    if env.status == "error":
        return 1
    if env.status == "held":
        return 2
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
