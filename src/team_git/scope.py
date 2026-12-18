"""Scope resolution: ``resolve_scope(config, candidate) -> ScopeDecision(allow | review | deny)``.

Order of evaluation (first hit wins where noted):

1. **Privacy contagion -> deny** (blocks auto publish immediately): private conversation, inherited from a
   private context, restricted cross-thread reference, unverifiable origin.
   Use :func:`check_privacy_contagion` to aggregate these signals from ``state.py``.
2. **Attribution**: explicit user binding > T3 ``t3_project_ids`` exact match (T3 source ONLY; an unregistered T3
   project never falls back to cwd) > unique longest ``cwd`` prefix match over ``allowed_roots`` (non-T3 sources,
   requires ``adapter in project.enabled_sources``). Multi-workspace sources (Antigravity ``workspace_paths``) are
   evaluated as a whole: every workspace must resolve to the same single project (different projects =>
   ``ambiguous_workspace``; some unmatched => ``workspace_unverified``); a forbidden workspace is never attributed.
3. **Hard-forbidden cwd** (``~``, ``Downloads``, ``Desktop``, ``Documents``, ``Documents/Codex/<date>``,
   temp dirs, filesystem/drive roots, credential dirs) -> never ``allow``; ``review`` (unattributed) when not private.
4. **cwd outside the bound project's roots** (single cwd or mid-session escape) -> ``review``.
5. **Non-T3 sources** need an explicit approval -> else ``review``: either lasting ``follow_approved`` (continuous
   follow) or ``explicit_publish_approved`` (one approved publish of the current content). The one-shot approval
   carries the ``one_shot_publish`` warning, which keeps the decision out of every automatic publish path.
6. **``enabled_at``** boundary: conversations that began before registration (or at an unknown time) are never
   auto-published. For T3 that is the creation time of the root thread, not of its latest message (C01).
   ``history_approved`` (the user pushed or unlocked exactly this thread) lifts the age check and nothing else.

The second half holds the rules around per-thread sharing consent that the service and the read-only
``thread-status`` command have to answer identically.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from team_git.config import expand_home, forbidden_root_reason, is_under, parse_iso, path_keys
from team_git.models import LocalConfig, ProjectBinding, ScopeDecision

# Warnings that must keep a decision out of the automatic publish path.
BLOCKING_WARNINGS = frozenset(
    {
        "manual_publish_mode",
        "unattributed",
        "no_auto_publish",
        "no_batch_publish",
        "cwd_outside_allowed_roots",
        "one_shot_publish",
    }
)


@dataclass
class ScopeCandidate:
    """Everything ``resolve_scope`` needs to know about one conversation / change."""

    adapter: str
    t3_project_id: str | None = None
    cwds: list[str] = field(default_factory=list)
    explicit_project_slug: str | None = None
    is_private: bool = False
    inherited_private: bool = False
    has_restricted_ref: bool = False
    has_unverified_origin: bool = False
    created_at: str | None = None
    follow_approved: bool = False
    history_approved: bool = False
    # One approved publish of the current content (``triage approve`` without ``--follow``). Unlike
    # ``follow_approved`` it never authorizes later turns: the decision is flagged ``one_shot_publish``.
    explicit_publish_approved: bool = False
    # Every workspace a multi-root session declares (Antigravity ``workspace_uris``, already decoded to paths).
    workspace_paths: list[str] = field(default_factory=list)


@dataclass
class ContagionResult:
    is_private: bool = False
    inherited_private: bool = False
    has_restricted_ref: bool = False
    has_unverified_origin: bool = False
    reasons: list[str] = field(default_factory=list)

    @property
    def blocked(self) -> bool:
        return self.is_private or self.inherited_private or self.has_restricted_ref or self.has_unverified_origin

    def as_scope_kwargs(self) -> dict[str, bool]:
        return {
            "is_private": self.is_private,
            "inherited_private": self.inherited_private,
            "has_restricted_ref": self.has_restricted_ref,
            "has_unverified_origin": self.has_unverified_origin,
        }


def check_privacy_contagion(
    state: Any,
    conversation_id: str | None,
    *,
    cited_thread_ids: Iterable[str] = (),
    source_aliases: Iterable[str] = (),
    inherited_from_thread_ids: Iterable[str] = (),
    adapter_restricted_refs: Iterable[str] = (),
    adapter_unverified_origin: bool = False,
    unknown_cited_is_unverified: bool = False,
) -> ContagionResult:
    """Aggregate privacy contagion across the logical conversation, its aliases, derived ancestors,
    cross-thread references and inherited context. Unknown conversation / inherited source => unverified.
    """
    res = ContagionResult()
    if not conversation_id or state is None:
        res.has_unverified_origin = True
        res.reasons.append("unknown_conversation")
        return res
    ps = state.privacy_state_of(conversation_id)
    if ps is None:
        res.has_unverified_origin = True
        res.reasons.append("unknown_conversation")
        return res
    conv = state.get_conversation(conversation_id) or {}
    own_private = conv.get("privacy_state") == "private"
    if own_private:
        res.is_private = True
        res.reasons.append("conversation_private")
    elif ps == "private":
        res.inherited_private = True
        res.reasons.append("derived_from_private")
    for sk in source_aliases:
        other = state.get_conversation_for_source(sk)
        if other is None:
            continue
        if other != conversation_id and state.is_private(other):
            res.is_private = True
            res.reasons.append("alias_private")
    for tid in inherited_from_thread_ids:
        convs = state.conversations_for_native_id(str(tid))
        if not convs:
            res.has_unverified_origin = True
            res.reasons.append("inherited_unknown_origin")
        elif any(state.is_private(c) for c in convs):
            res.inherited_private = True
            res.reasons.append("inherited_private")
    for tid in cited_thread_ids:
        convs = state.conversations_for_native_id(str(tid))
        if not convs:
            if unknown_cited_is_unverified:
                res.has_unverified_origin = True
                res.reasons.append("cited_unknown_origin")
        elif any(state.is_private(c) for c in convs):
            res.has_restricted_ref = True
            res.reasons.append("cited_private")
    if list(adapter_restricted_refs):
        res.has_restricted_ref = True
        res.reasons.append("adapter_restricted_ref")
    if adapter_unverified_origin:
        res.has_unverified_origin = True
        res.reasons.append("adapter_unverified_origin")
    res.reasons = sorted(set(res.reasons))
    return res


_ABSOLUTE_RE = re.compile(r"^(?:[/\\]|[A-Za-z]:[/\\])")


def is_absolute_location(path: str | os.PathLike[str], *, home: Path | None = None) -> bool:
    """POSIX-absolute, ``~``-anchored, drive-rooted (``C:/``) or UNC. ``Users/alice/app`` and ``C:app`` are not.

    ``path_key`` gives a relative path a leading ``/``; without this check ``Users/alice/app`` would be compared as
    ``/users/alice/app`` and could match a registered project it has nothing to do with.
    """
    try:
        return bool(_ABSOLUTE_RE.match(expand_home(path, home=home)))
    except (TypeError, ValueError):
        return False


def location_key(path: str | os.PathLike[str], *, home: Path | None = None) -> str | None:
    """The one key that decides where an observed location *is*: its realpath key. ``None`` for a relative path.

    ``path_keys`` returns ``[lexical, realpath]``. Matching either of them lets ``<project>/link`` (a link that
    leaves the project) pass on its lexical key alone, so only the resolved key counts here. A project root that is
    itself a link still matches, because the root side keeps both of its keys.
    """
    if not is_absolute_location(path, home=home):
        return None
    return path_keys(path, home=home)[-1]


def location_inside(path: str | os.PathLike[str], root_keys: Iterable[str], *, home: Path | None = None) -> bool:
    """``path`` resolves to a place equal to or below one of ``root_keys`` (keys from ``path_keys`` of the roots)."""
    key = location_key(path, home=home)
    return key is not None and any(is_under(key, rk) for rk in root_keys)


def _root_keys(project: ProjectBinding, home: Path | None) -> list[tuple[str, list[str]]]:
    return [(r, path_keys(r, home=home)) for r in project.allowed_roots if is_absolute_location(r, home=home)]


def _cwd_keys(cwd: str, home: Path | None) -> list[str]:
    key = location_key(cwd, home=home)
    return [] if key is None else [key]


def _under_any(cwd_keys: list[str], root_keys: list[str]) -> int:
    """Length of the longest root key containing the resolved cwd key (-1 if none).

    Only the last cwd key - the realpath one - is compared: see :func:`location_key`.
    """
    best = -1
    for ck in cwd_keys[-1:]:
        for rk in root_keys:
            if is_under(ck, rk) and len(rk) > best:
                best = len(rk)
    return best


def _match_cwd(
    projects: Iterable[ProjectBinding], cwd: str, *, adapter: str, home: Path | None
) -> list[tuple[ProjectBinding, str]]:
    """Projects whose root is the longest prefix of the resolved ``cwd``; more than one => ambiguous."""
    ckeys = _cwd_keys(cwd, home)
    best_len = -1
    best: list[tuple[ProjectBinding, str]] = []
    for p in projects:
        if adapter not in p.enabled_sources:
            continue
        for root, rkeys in _root_keys(p, home):
            n = _under_any(ckeys, rkeys)
            if n < 0:
                continue
            if n > best_len:
                best_len, best = n, [(p, root)]
            elif n == best_len and all(bp.slug != p.slug for bp, _ in best):
                best.append((p, root))
    return best


def cwd_inside_project(project: ProjectBinding, cwd: str, *, home: Path | None = None) -> bool:
    ckeys = _cwd_keys(cwd, home)
    return any(_under_any(ckeys, rkeys) >= 0 for _r, rkeys in _root_keys(project, home))


def resolve_scope(
    config: LocalConfig,
    candidate: ScopeCandidate | dict[str, Any] | None = None,
    *,
    adapter: str | None = None,
    t3_project_id: str | None = None,
    cwds: list[str] | None = None,
    explicit_project_slug: str | None = None,
    is_private: bool = False,
    inherited_private: bool = False,
    has_restricted_ref: bool = False,
    has_unverified_origin: bool = False,
    created_at: str | None = None,
    follow_approved: bool = False,
    history_approved: bool = False,
    explicit_publish_approved: bool = False,
    workspace_paths: list[str] | None = None,
    home: Path | None = None,
) -> ScopeDecision:
    """Decide ``allow`` / ``review`` / ``deny`` for a conversation candidate.

    Accepts either a :class:`ScopeCandidate` (or dict of its fields) or the equivalent keyword arguments.
    """
    if candidate is not None:
        c = candidate if isinstance(candidate, ScopeCandidate) else ScopeCandidate(**candidate)
    else:
        if not adapter:
            raise ValueError("resolve_scope requires a candidate or adapter=")
        c = ScopeCandidate(
            adapter=adapter,
            t3_project_id=t3_project_id,
            cwds=list(cwds or []),
            explicit_project_slug=explicit_project_slug,
            is_private=is_private,
            inherited_private=inherited_private,
            has_restricted_ref=has_restricted_ref,
            has_unverified_origin=has_unverified_origin,
            created_at=created_at,
            follow_approved=follow_approved,
            history_approved=history_approved,
            explicit_publish_approved=explicit_publish_approved,
            workspace_paths=list(workspace_paths or []),
        )

    # 1. Privacy contagion: deny outright, reveal nothing else (no project suggestion either).
    if c.is_private:
        return ScopeDecision(verdict="deny", reason="private")
    if c.inherited_private:
        return ScopeDecision(verdict="deny", reason="inherited_private_context")
    if c.has_restricted_ref:
        return ScopeDecision(verdict="deny", reason="restricted_cross_thread_ref")
    if c.has_unverified_origin:
        return ScopeDecision(verdict="deny", reason="unverified_origin")

    warnings: list[str] = []
    workspaces = [x for x in dict.fromkeys(str(p) for p in c.workspace_paths if p)]
    # Workspaces are observed locations like cwds: every later check (forbidden, outside roots) covers them too.
    cwd_list = [x for x in dict.fromkeys([*(str(p) for p in c.cwds if p), *workspaces])]
    forbidden = [(cwd, r) for cwd in cwd_list if (r := forbidden_root_reason(cwd, home=home))]

    # 2. Attribution.
    project: ProjectBinding | None = None
    matched_root: str | None = None
    via = ""
    if c.explicit_project_slug:
        project = config.get_project(c.explicit_project_slug)
        if project is None:
            return ScopeDecision(verdict="review", reason="unknown_explicit_project", needs_review=True)
        via = "explicit"
    elif c.adapter == "t3":
        hits = [p for p in config.projects if c.t3_project_id and c.t3_project_id in p.t3_project_ids]
        if len(hits) > 1:
            return ScopeDecision(verdict="review", reason="ambiguous_t3_project_binding", needs_review=True)
        if not hits:
            # B1: an unregistered T3 project is 100% private-by-default: never borrow another project via cwd.
            return ScopeDecision(
                verdict="review",
                reason="unregistered_t3_project",
                needs_review=True,
                warnings=["unattributed", *(["forbidden_root"] if forbidden else [])],
            )
        project, via = hits[0], "t3_project_id"
    elif workspaces and not forbidden:
        # Multi-workspace attribution: all-or-nothing over EVERY declared workspace (never just the first one).
        found: set[str] = set()
        unmatched = 0
        ambiguous = False
        for loc in cwd_list:
            best = _match_cwd(config.projects, loc, adapter=c.adapter, home=home)
            if len(best) > 1:
                ambiguous = True
            elif best:
                found.add(best[0][0].slug)
                matched_root = matched_root or best[0][1]
            elif loc in workspaces:
                unmatched += 1
        if ambiguous or len(found) > 1:
            return ScopeDecision(
                verdict="review", reason="ambiguous_workspace", needs_review=True, warnings=sorted(found)
            )
        if found and unmatched:
            return ScopeDecision(
                verdict="review",
                project_slug=next(iter(found)),
                reason="workspace_unverified",
                matched_root=matched_root,
                needs_review=True,
                warnings=["unattributed", f"workspaces_unmatched:{unmatched}"],
            )
        if found:
            project, via = config.get_project(next(iter(found))), "workspace"
    else:
        slugs: set[str] = set()
        ambiguous = False
        for cwd in cwd_list:
            if forbidden_root_reason(cwd, home=home):
                continue
            best = _match_cwd(config.projects, cwd, adapter=c.adapter, home=home)
            if len(best) > 1:
                ambiguous = True
            elif best:
                slugs.add(best[0][0].slug)
                matched_root = matched_root or best[0][1]
        if ambiguous or len(slugs) > 1:
            return ScopeDecision(
                verdict="review", reason="ambiguous_cwd_attribution", needs_review=True, warnings=sorted(slugs)
            )
        if slugs:
            project, via = config.get_project(next(iter(slugs))), "cwd"

    if project is not None and matched_root is None:
        for cwd in cwd_list:
            ckeys = _cwd_keys(cwd, home)
            for root, rkeys in _root_keys(project, home):
                if _under_any(ckeys, rkeys) >= 0:
                    matched_root = root
                    break
            if matched_root:
                break

    # 3. Hard-forbidden cwd / workspace: never allow, never a project root, never auto / batch publish.
    if forbidden:
        return ScopeDecision(
            verdict="review",
            project_slug=project.slug if (project and via == "explicit") else None,
            reason="forbidden_root:" + forbidden[0][1],
            needs_review=True,
            warnings=[
                "unattributed",
                "no_auto_publish",
                "no_batch_publish",
                *(["forbidden_root"] if any(cwd in workspaces for cwd, _r in forbidden) else []),
            ],
        )

    if project is None:
        return ScopeDecision(verdict="review", reason="unattributed", needs_review=True, warnings=["unattributed"])

    # 4. Any observed cwd outside the bound project's roots => review (H1; covers mid-session escapes).
    if project.allowed_roots and cwd_list:
        outside = [cwd for cwd in cwd_list if not cwd_inside_project(project, cwd, home=home)]
        if outside:
            return ScopeDecision(
                verdict="review",
                project_slug=project.slug,
                reason="mid_session_cwd_escape" if len(cwd_list) > 1 else "cwd_outside_allowed_roots",
                matched_root=matched_root,
                needs_review=True,
                warnings=[*warnings, "cwd_outside_allowed_roots", f"cwds_outside:{len(outside)}"],
            )

    # 5. Source must be enabled; non-T3 sources additionally need an explicit per-conversation approval.
    if c.adapter not in project.enabled_sources:
        return ScopeDecision(
            verdict="review",
            project_slug=project.slug,
            reason="source_not_enabled",
            matched_root=matched_root,
            needs_review=True,
            warnings=warnings,
        )
    if c.adapter != "t3" and not c.follow_approved:
        if not c.explicit_publish_approved:
            return ScopeDecision(
                verdict="review",
                project_slug=project.slug,
                reason="pending_triage_approval",
                matched_root=matched_root,
                needs_review=True,
                warnings=warnings,
            )
        # Approved once, for the content at hand: never a lasting grant for later turns.
        warnings.append("one_shot_publish")

    # 6. enabled_at boundary (explicit user binding may opt older history in).
    if via != "explicit":
        enabled = parse_iso(project.enabled_at)
        changed = parse_iso(c.created_at)
        if enabled is not None and (changed is None or (changed < enabled and not c.history_approved)):
            return ScopeDecision(
                verdict="review",
                project_slug=project.slug,
                reason="before_enabled_at" if changed is not None else "change_time_unknown",
                matched_root=matched_root,
                needs_review=True,
                warnings=warnings,
            )

    if not project.auto_publish:
        warnings.append("manual_publish_mode")
    return ScopeDecision(
        verdict="allow",
        project_slug=project.slug,
        reason=f"matched_by_{via}",
        matched_root=matched_root,
        needs_review=False,
        warnings=warnings,
    )


def is_auto_publishable(decision: ScopeDecision, project: ProjectBinding | None = None) -> bool:
    """Only a clean ``allow`` (no review, no blocking warning, project auto_publish on) may enter the cooldown."""
    if decision.verdict != "allow" or decision.needs_review:
        return False
    if any(w in BLOCKING_WARNINGS or w.startswith("forbidden_root") for w in decision.warnings):
        return False
    if project is not None and not project.auto_publish:
        return False
    return True


# ---------------------------------------------------------------------------
# per-thread sharing consent
# ---------------------------------------------------------------------------


def effective_config(
    config: LocalConfig,
    conversation: dict[str, Any] | None,
    adapter: str,
    t3_project_id: str | None,
    *,
    trust_worktrees: bool = True,
) -> LocalConfig:
    """Extend roots for scope checks: T3 managed worktrees (exact T3 id match only), trusted repos, fork dirs."""
    conv = conversation or {}
    meta = conv.get("metadata") or {}
    fork_roots = [x for x in (meta.get("work_dir"), meta.get("worktree_dir")) if x]
    projects: list[ProjectBinding] = []
    for p in config.projects:
        p2 = replace(p, allowed_roots=list(p.allowed_roots))
        if adapter == "t3" and t3_project_id and t3_project_id in p.t3_project_ids:
            if trust_worktrees and config.t3_data_dir:
                p2.allowed_roots.append(str(Path(config.t3_data_dir).parent / "worktrees"))
            p2.allowed_roots.extend(p.trusted_repositories.values())
        if conv.get("binding_slug") == p.slug:
            p2.allowed_roots.extend(fork_roots)
        projects.append(p2)
    return replace(config, projects=projects)


def project_for_thread(config: LocalConfig, slug: str | None, t3_project_id: str | None) -> ProjectBinding | None:
    """Registered project of a T3 thread: explicit binding, else the only project naming its T3 project."""
    if slug:
        return config.get_project(slug)
    hits = [p for p in config.projects if t3_project_id and t3_project_id in p.t3_project_ids]
    return hits[0] if len(hits) == 1 else None


def grant_is_valid(grant: dict[str, Any] | None, conversation_id: str, project: ProjectBinding | None) -> bool:
    """Consent counts only for the conversation, project and registration it was given for."""
    return bool(
        grant
        and project is not None
        and grant.get("active")
        and grant.get("conversation_id") == conversation_id
        and grant.get("project_slug") == project.slug
        and (grant.get("binding_epoch") or "") == (project.enabled_at or "")
        and (not grant.get("t3_project_id") or grant["t3_project_id"] in project.t3_project_ids)
    )


def independent_roots(thread_ids: Iterable[str], lineage: Callable[[str], dict[str, Any] | None]) -> list[str]:
    """T3 threads of one conversation that need consent of their own.

    A side chat or subagent of another thread in the list travels with that thread. ``lineage`` returns the metadata of
    :meth:`T3ProjectionAdapter.describe_thread`; an unknown thread counts as independent (fail-closed).
    """
    ids = list(dict.fromkeys(thread_ids))
    if len(ids) < 2:
        return ids
    above: dict[str, set[str]] = {}
    for tid in ids:
        seen, cur = {tid}, lineage(tid)
        while cur and cur["is_child"] and cur["parent_thread_id"] and cur["parent_thread_id"] not in seen:
            seen.add(cur["parent_thread_id"])
            cur = lineage(cur["parent_thread_id"])
        above[tid] = (seen - {tid}) & set(ids)
    roots = {tid for tid in ids if not above[tid]}
    # A cyclic lineage has no top: none of its members may escape the consent check.
    return [tid for tid in ids if tid in roots or not above[tid] & roots]


__all__ = [
    "BLOCKING_WARNINGS",
    "ContagionResult",
    "ScopeCandidate",
    "check_privacy_contagion",
    "cwd_inside_project",
    "effective_config",
    "grant_is_valid",
    "independent_roots",
    "is_absolute_location",
    "is_auto_publishable",
    "location_inside",
    "location_key",
    "project_for_thread",
    "resolve_scope",
]
