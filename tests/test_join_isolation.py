"""Join requests on the wire: create-only and leased pushes, the isolated admin fetch, compare-and-swap cleanup.

The join namespace is written by people the team has not accepted. These tests fill it with hostile branches and check
that ordinary sync never learns of them. All identities are synthetic (``alice``/``bob``).
"""

import base64
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from fixtures import git

from team_git.git_sync import join as jn
from team_git.git_sync import plumbing as pl
from team_git.git_sync.verify import main_genesis_oid, verify_main_chain, verify_member_branch
from team_git.models import TeamMemberDevice, TeamRegistry
from team_git.security import join_signing as js
from team_git.security import signing

BOB_REF = "refs/heads/join/bob/win"


@pytest.fixture
def team(git_team):
    """alice administers a team on the shared origin; bob's device is not part of it."""
    alice, bob = git_team.members
    for member in git_team.members:  # the configuration real devices have: no default fetch refspec
        pl.init_bare_repo(member.repo, str(git_team.remote))
    registry = TeamRegistry(members=[TeamMemberDevice("alice", "mac", "alice-mac", alice.public_key, role="admin")])
    tip = pl.init_or_update_team_toml(alice.repo, registry, signing_key_path=alice.key)
    assert pl.push_main_branch(alice.repo)["ok"]
    assert main_genesis_oid(alice.repo, tip) == tip
    return git_team, tip, registry


def request(member, genesis, *, uid=None, did=None, **overrides):
    args = {
        "uid": uid or member.uid,
        "did": did or member.did,
        "key_id": f"{member.uid}-{member.did}",
        "public_key": member.public_key,
        "private_key_path": member.key,
        "genesis_oid": genesis,
    }
    return jn.create_join_commit(member.repo, **{**args, **overrides})


def push(member, oid, **kw):
    return jn.push_join_request(member.repo, uid=kw.pop("uid", "bob"), did=kw.pop("did", "win"), commit_oid=oid, **kw)


def commit_tree(member, files, *, key=None, parent=None, message="join: forged\n"):
    tree = pl._write_tree(member.repo, None, files)
    return pl._create_commit(
        member.repo, tree, parent, message, name=member.uid, email="qa@example.invalid", when=None, signing_key_path=key
    )


def plant(member, oid, ref):
    """Put a commit on the origin with plain git, the way anybody with push access could."""
    git(member.repo, "push", "--quiet", "--force", "origin", f"{oid}:{ref}")


def remote_refs(team):
    out = git(team.remote, "for-each-ref", "--format=%(refname) %(objectname)")
    return dict(line.split(" ") for line in out.splitlines())


def local_refs(repo, prefix=""):
    out = git(repo, "for-each-ref", "--format=%(refname) %(objectname)", *([prefix] if prefix else []))
    return dict(line.split(" ") for line in out.splitlines())


def has_object(repo, oid):
    return subprocess.run(["git", "-C", str(repo), "cat-file", "-e", oid], capture_output=True).returncode == 0


def pending(member, genesis, **kw):
    result = jn.fetch_and_verify_join_requests(member.repo, expected_genesis_oid=genesis, **kw)
    assert result["ok"], result
    return {r["ref"]: r for r in result["requests"]}, result


def resign(payload, key_path):
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    sig = signing.load_private_key(key_path).sign(js.JOIN_SIGNATURE_PREFIX + signing.canonical_json_bytes(unsigned))
    return {**unsigned, "signature": base64.b64encode(sig).decode()}


# ------------------------------------------------------------------------------------------------ requesting side


def test_create_only_push_then_already_pending(team):
    (_, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    first = push(bob, oid)
    assert (first["ok"], first["status"], first["state"], first["error_code"]) == (True, "pushed", "pending", None)
    assert first["ref"] == BOB_REF and first["oid"] == first["remote_oid"] == oid
    assert remote_refs(team[0])[BOB_REF] == oid

    again = push(bob, oid)  # the very same request
    assert (again["ok"], again["status"], again["state"], again["oid"]) == (
        True,
        "already_pending",
        "already_pending",
        oid,
    )
    newer, _ = request(bob, genesis)  # a fresh request by the same key does not overwrite the pending one
    same_key = push(bob, newer)
    assert (same_key["ok"], same_key["status"], same_key["state"]) == (True, "already_pending", "already_pending")
    assert same_key["oid"] == same_key["remote_oid"] == oid and same_key["remote_state"] == "valid"
    assert remote_refs(team[0])[BOB_REF] == oid
    assert BOB_REF not in local_refs(bob.repo) and not any(r.startswith("refs/heads/") for r in local_refs(bob.repo))


def test_request_by_another_key_on_the_branch_is_a_conflict(team):
    (alice, bob), genesis = team[0].members, team[1]
    squatter, _ = request(alice, genesis, uid="bob", did="win")  # alice's key claims to be bob/win
    assert push(alice, squatter)["ok"]
    oid, _ = request(bob, genesis)
    result = push(bob, oid)
    assert (result["ok"], result["status"], result["error_code"], result["state"]) == (
        False,
        "conflict",
        "join_conflict",
        None,
    )
    assert result["remote_oid"] == squatter and remote_refs(team[0])[BOB_REF] == squatter
    # not even with replace and the right lease: a replacement never resets the key
    forced = push(bob, oid, replace=True, expected_old_oid=squatter)
    assert (forced["ok"], forced["error_code"]) == (False, "join_conflict")
    assert remote_refs(team[0])[BOB_REF] == squatter

    # garbage on the branch is a conflict as well, never "already pending"
    junk = commit_tree(alice, {"join.json": b"{}", "x": b"y"})
    plant(alice, junk, BOB_REF)
    assert push(bob, oid)["error_code"] == "join_conflict"
    assert remote_refs(team[0])[BOB_REF] == junk


def test_replace_needs_the_observed_commit_as_lease(team):
    (_, bob), genesis = team[0].members, team[1]
    v1, _ = request(bob, genesis)
    assert push(bob, v1)["status"] == "pushed"
    v2, _ = request(bob, genesis)
    v3, _ = request(bob, genesis)

    for kwargs in (
        {"replace": True},
        {"replace": True, "expected_old_oid": ""},
        {"replace": True, "expected_old_oid": "main"},
    ):
        assert push(bob, v2, **kwargs)["error_code"] == "lease_required"
    assert push(bob, v2, expected_old_oid=v1)["error_code"] == "lease_requires_replace"
    stale = push(bob, v2, replace=True, expected_old_oid=v3)  # v3 was never on the remote
    assert (stale["ok"], stale["status"], stale["error_code"], stale["remote_oid"]) == (
        False,
        "stale",
        "join_changed",
        v1,
    )
    assert remote_refs(team[0])[BOB_REF] == v1

    replaced = push(bob, v2, replace=True, expected_old_oid=v1)
    assert (replaced["ok"], replaced["status"], replaced["state"]) == (True, "pushed", "pending")
    assert remote_refs(team[0])[BOB_REF] == v2
    late = push(bob, v3, replace=True, expected_old_oid=v1)  # the old lease is worthless now
    assert late["error_code"] == "join_changed" and remote_refs(team[0])[BOB_REF] == v2

    git(team[0].remote, "update-ref", "-d", BOB_REF)  # approved or rejected meanwhile
    gone = push(bob, v3, replace=True, expected_old_oid=v2)
    assert (gone["ok"], gone["error_code"], gone["remote_oid"]) == (False, "join_changed", None)
    assert BOB_REF not in remote_refs(team[0])


def test_push_refuses_what_is_not_this_devices_join_request(team):
    (_, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    assert push(bob, "HEAD")["error_code"] == "join_invalid"
    assert push(bob, "0" * 40)["error_code"] == "join_invalid"
    assert push(bob, oid, uid="alice", did="mac")["error_code"] == "join_invalid"  # somebody else's branch
    data = js.serialize_join_payload(payload)
    for bad in (
        commit_tree(bob, {"join.json": data}),  # unsigned
        commit_tree(bob, {"join.json": data, "extra": b"x"}, key=bob.key),
        commit_tree(bob, {"join.json": data}, key=bob.key, parent=oid),
        commit_tree(
            bob, {"join.json": js.serialize_join_payload(resign({**payload, "role": "admin"}, bob.key))}, key=bob.key
        ),
    ):
        assert push(bob, bad)["error_code"] == "join_invalid"
    with pytest.raises(pl.GitSyncError):
        push(bob, oid, uid="../main")
    assert not any(r.startswith("refs/heads/join/") for r in remote_refs(team[0]))


def stale_view(monkeypatch, answers):
    """Make the first looks at the remote return ``answers`` (what was true a moment ago), then the truth."""
    real, queue = jn.ls_remote_refs, list(answers)
    monkeypatch.setattr(
        jn, "ls_remote_refs", lambda bare, remote, patterns: queue.pop(0) if queue else real(bare, remote, patterns)
    )


def test_create_only_race_is_decided_by_the_remote(team, monkeypatch):
    (alice, bob), genesis = team[0].members, team[1]
    squatter, _ = request(alice, genesis, uid="bob", did="win")
    assert push(alice, squatter)["ok"]
    oid, _ = request(bob, genesis)
    stale_view(monkeypatch, [{}])  # bob looked while the branch did not exist yet
    lost = push(bob, oid)
    assert (lost["ok"], lost["status"], lost["error_code"]) == (False, "conflict", "join_conflict")
    assert remote_refs(team[0])[BOB_REF] == squatter  # the lease, not the look, protected it

    # the same race against bob's own earlier request ends as "already pending"
    git(team[0].remote, "update-ref", "-d", BOB_REF)
    monkeypatch.undo()
    assert push(bob, oid)["status"] == "pushed"
    newer, _ = request(bob, genesis)
    stale_view(monkeypatch, [{}])
    won = push(bob, newer)
    assert (won["ok"], won["status"], won["oid"]) == (True, "already_pending", oid)
    assert remote_refs(team[0])[BOB_REF] == oid


def test_replace_race_is_decided_by_the_remote(team, monkeypatch):
    (_, bob), genesis = team[0].members, team[1]
    v1, _ = request(bob, genesis)
    v2, _ = request(bob, genesis)
    v3, _ = request(bob, genesis)
    assert push(bob, v1)["ok"]
    plant(bob, v2, BOB_REF)  # another process of bob's replaced it meanwhile
    stale_view(monkeypatch, [{BOB_REF: v1}])
    lost = push(bob, v3, replace=True, expected_old_oid=v1)
    assert (lost["ok"], lost["status"], lost["error_code"], lost["remote_oid"]) == (False, "stale", "join_changed", v2)
    assert remote_refs(team[0])[BOB_REF] == v2


@pytest.mark.skipif(os.name == "nt", reason="needs an executable hook script")
def test_push_denied_falls_back_to_the_offline_bundle(team, tmp_path):
    (alice, bob), genesis = team[0].members, team[1]
    hook = team[0].remote / "hooks" / "pre-receive"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text("#!/bin/sh\necho 'no push permission for this account' >&2\nexit 1\n")
    hook.chmod(0o755)
    oid, payload = request(bob, genesis)
    denied = push(bob, oid)
    assert (denied["ok"], denied["status"], denied["error_code"], denied["retryable"]) == (
        False,
        "error",
        "push_rejected",
        False,
    )
    assert BOB_REF not in remote_refs(team[0])

    path = tmp_path / js.JOIN_BUNDLE_FILENAME
    path.write_bytes(js.dump_join_bundle(js.export_join_bundle(bob.repo, oid)))
    result = js.verify_join_bundle(path.read_bytes(), expected_genesis_oid=genesis)  # alice, from the file alone
    assert result.ok and result.payload == payload
    assert signing.fingerprints_match(result.fingerprint_short, bob.public_key)
    assert not has_object(alice.repo, oid)


def test_unreachable_remote_is_reported_not_raised(team):
    (_, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    git(bob.repo, "config", "remote.origin.url", str(team[0].remote) + "-gone")
    result = push(bob, oid)
    assert (result["ok"], result["error_code"], result["retryable"]) == (False, "remote_unavailable", True)
    listing = jn.fetch_and_verify_join_requests(bob.repo, expected_genesis_oid=genesis)
    assert (listing["ok"], listing["error_code"], listing["requests"]) == (False, "remote_unavailable", [])
    assert jn.delete_remote_join_branch(bob.repo, uid="bob", did="win", expected_oid=oid)["status"] == "unconfirmed"
    assert jn.push_main_cas(bob.repo, new_oid=oid, expected_old_oid=None)["status"] == "unconfirmed"


# ---------------------------------------------------------------------------------------------------- admin side


def hostile_branches(team):
    """A valid request by bob next to everything an outsider could put into the join namespace."""
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    assert push(bob, oid)["ok"]

    def forged(uid, did, **changes):
        base = js.build_and_sign_join_payload(
            uid=uid, did=did, key_id="k", public_key=bob.public_key, private_key_path=bob.key, genesis_oid=genesis
        )
        return js.serialize_join_payload(resign({**base, **changes}, bob.key))

    old = (datetime.now(UTC) - timedelta(days=8)).strftime("%Y-%m-%dT%H:%M:%SZ")
    cases = {
        "refs/heads/join/huge/x": (
            commit_tree(bob, {"join.json": b"{" + b" " * 2_000_000 + b"}"}, key=bob.key),
            "join_too_large",
        ),
        "refs/heads/join/multi/x": (
            commit_tree(bob, {"join.json": forged("multi", "x"), "payload.bin": b"\0" * 4096}, key=bob.key),
            "tree_invalid",
        ),
        "refs/heads/join/nested/x": (
            commit_tree(bob, {"dir/join.json": forged("nested", "x")}, key=bob.key),
            "tree_invalid",
        ),
        "refs/heads/join/deep/x": (
            commit_tree(bob, {"join.json": forged("deep", "x")}, key=bob.key, parent=oid),
            "commit_has_parents",
        ),
        "refs/heads/join/onmain/x": (genesis, "tree_invalid"),  # points at the team's real main commit
        "refs/heads/join/fat/x": (
            commit_tree(bob, {"join.json": forged("fat", "x")}, key=bob.key, message="x" * 40_000),
            "commit_too_large",
        ),
        "refs/heads/join/unsigned/x": (
            commit_tree(bob, {"join.json": forged("unsigned", "x")}),
            "commit_signature_invalid",
        ),
        "refs/heads/join/wrongkey/x": (
            commit_tree(alice, {"join.json": forged("wrongkey", "x")}, key=alice.key),
            "commit_signature_invalid",
        ),
        "refs/heads/join/boss/x": (
            commit_tree(bob, {"join.json": forged("boss", "x", role="admin")}, key=bob.key),
            "forbidden_field",
        ),
        "refs/heads/join/boss2/x": (
            commit_tree(bob, {"join.json": forged("boss2", "x", admin=True, revoked=False)}, key=bob.key),
            "forbidden_field",
        ),
        "refs/heads/join/copy/x": (oid, "identity_mismatch"),  # bob's valid request under another name
        "refs/heads/join/other/x": (
            commit_tree(
                bob,
                {
                    "join.json": forged(
                        "other", "x", repo_binding={"algorithm": "team-main-genesis-v1", "oid": "2e" * 20}
                    )
                },
                key=bob.key,
            ),
            "repo_binding_mismatch",
        ),
        "refs/heads/join/old/x": (
            commit_tree(bob, {"join.json": forged("old", "x", created_at=old)}, key=bob.key),
            "join_expired",
        ),
        "refs/heads/join/notjson/x": (
            commit_tree(bob, {"join.json": b"role = 'admin'\n"}, key=bob.key),
            "join_not_strict_json",
        ),
        "refs/heads/join/solo": (oid, "invalid_ref_name"),
        "refs/heads/join/a/b/c": (oid, "invalid_ref_name"),
        "refs/heads/join/-dash/x": (oid, "invalid_ref_name"),
    }
    for ref, (commit, _) in cases.items():
        plant(alice if commit == genesis or not has_object(bob.repo, commit) else bob, commit, ref)
    return oid, payload, cases


def test_pending_lists_every_request_and_one_bad_one_never_hides_the_others(team):
    (alice, bob), genesis = team[0].members, team[1]
    before = local_refs(alice.repo)
    oid, payload, cases = hostile_branches(team)
    got, result = pending(alice, genesis)

    assert set(got) == {BOB_REF, *cases} and result["total"] == len(cases) + 1 and not result["truncated"]
    good = got[BOB_REF]
    assert (good["ok"], good["state"], good["code"]) == (True, "valid", None)
    assert (good["uid"], good["did"], good["oid"], good["local_ref"]) == ("bob", "win", oid, "refs/team-join/bob/win")
    assert good["payload"] == payload and good["public_key"] == bob.public_key and good["key_id"] == "bob-win"
    assert good["fingerprint"] == signing.public_key_fingerprint(bob.public_key)
    assert good["fingerprint_short"] == signing.public_key_short_fingerprint(bob.public_key)
    for ref, (commit, code) in cases.items():
        entry = got[ref]
        assert (entry["ok"], entry["code"], entry["oid"]) == (False, code, commit), (ref, entry)
        assert entry["state"] == ("expired" if code == "join_expired" else "invalid")
        if entry["state"] == "invalid":  # nothing of an invalid request is handed on
            assert entry["payload"] is None and entry["fingerprint"] is None and entry["public_key"] is None
    assert got["refs/heads/join/old/x"]["fingerprint_short"] == good["fingerprint_short"]

    # The team repository gained refs/team-join/* for requests that at least have the shape of one, and nothing else.
    after = local_refs(alice.repo)
    added = {r: o for r, o in after.items() if r not in before}
    assert all(r.startswith("refs/team-join/") for r in added) and {r: after[r] for r in before} == before
    assert added["refs/team-join/bob/win"] == oid
    for ref in ("huge", "multi", "nested", "deep", "fat", "onmain", "solo", "a", "-dash"):
        assert not any(r.startswith(f"refs/team-join/{ref}") for r in after), ref
    for ref in ("huge", "multi", "nested", "deep", "fat"):  # their objects never reached the team repository
        assert not has_object(alice.repo, cases[f"refs/heads/join/{ref}/x"][0]), ref
    # A shallow download would have recorded ``main``'s own commit as a history cut-off in alice's repository.
    assert not (alice.repo / "shallow").exists()
    assert verify_main_chain(alice.repo, candidate_oid=genesis, trusted_tip_oid=None)["ok"]

    # Re-verifying offline gives the same verdict for what was kept, and time moves requests to expired.
    offline, _ = pending(alice, genesis, fetch=False)
    assert offline[BOB_REF] == good and set(offline) == {"refs/heads/" + r[len("refs/team-") :] for r in added}
    late, _ = pending(alice, genesis, fetch=False, now=datetime.now(UTC) + timedelta(days=8))
    assert (late[BOB_REF]["state"], late[BOB_REF]["code"]) == ("expired", "join_expired")
    rebound, _ = pending(alice, "2e" * 20, fetch=False)
    assert rebound[BOB_REF]["code"] == "repo_binding_mismatch"


def test_hostile_join_branches_never_reach_ordinary_sync(team, monkeypatch):
    (alice, bob), genesis, registry = team[0].members, team[1], team[2]
    oid, _, cases = hostile_branches(team)
    # Names built to slip through git's tail matching of ls-remote patterns.
    plant(bob, oid, "refs/heads/join/x/refs/heads/main")
    plant(bob, oid, "refs/heads/join/x/refs/heads/members/alice/mac")
    plant(bob, oid, "refs/heads/joiners")
    assert sum(r.startswith("refs/heads/join/") for r in remote_refs(team[0])) == len(cases) + 3

    foreign = {c for c, _ in cases.values() if not has_object(alice.repo, c)}  # made outside alice's repository
    assert len(foreign) >= len(cases) - 6
    calls = []
    real = pl.run_git
    monkeypatch.setattr(pl, "run_git", lambda bare, args, **kw: calls.append(list(args)) or real(bare, args, **kw))
    before = local_refs(alice.repo)
    assert pl._ls_remote(alice.repo, "origin") == {"refs/heads/main": genesis}
    fetched = pl.fetch_team_refs(alice.repo, registry)
    assert dict(fetched) == {"refs/team-remote/main": genesis} and fetched.errors == {}
    accepted = pl.fetch_team_refs(alice.repo, registry, accept_main=lambda _oid: registry)
    assert dict(accepted) == {"refs/team-remote/main": genesis} and accepted.errors == {}
    assert pl.remote_member_tip(alice.repo, "alice", "mac") is None
    assert pl.push_main_branch(alice.repo)["status"] == "up_to_date"
    monkeypatch.undo()

    assert not any("join" in arg for args in calls for arg in args), "sync must not even name the join namespace"
    listed = [args for args in calls if args[0] == "ls-remote"]
    assert listed and all(args[-2:] == ["refs/heads/main", "refs/heads/members/*"] for args in listed)
    after = local_refs(alice.repo)
    assert not any("join" in ref for ref in after) and {r for r in after if r not in before} <= {
        "refs/team-remote/main"
    }
    assert not any(has_object(alice.repo, commit) for commit in foreign)
    assert not (alice.repo / "shallow").exists()

    # A member registered under the names of a join branch still only gets its own members/ branch.
    registry.members.append(TeamMemberDevice("boss", "x", "boss-x", bob.public_key, role="admin"))
    registry.members.append(TeamMemberDevice("bob", "win", "bob-win", bob.public_key))
    assert dict(pl.fetch_team_refs(alice.repo, registry)) == {"refs/team-remote/main": genesis}
    assert not any("join" in ref for ref in local_refs(alice.repo))


def test_verify_member_branch_rejects_every_join_ref(team):
    (alice, bob), genesis, registry = team[0].members, team[1], team[2]
    oid, _ = request(bob, genesis)
    assert push(bob, oid)["ok"]
    pending(alice, genesis)
    registry.members.append(TeamMemberDevice("bob", "win", "bob-win", bob.public_key))
    git(alice.repo, "update-ref", "refs/team-remote/join/bob/win", oid)  # even if something planted it there
    for repo, ref in (
        (alice.repo, "refs/team-join/bob/win"),
        (alice.repo, "refs/heads/join/bob/win"),
        (alice.repo, "refs/team-remote/join/bob/win"),
        (bob.repo, "refs/team-join-local/bob/win"),
    ):
        result = verify_member_branch(
            repo, uid="bob", did="win", candidate_ref=ref, trusted_tip_oid=None, registry=registry
        )
        assert not result["ok"] and result["verified_tip"] is None and not result["revisions"], ref
        assert result["errors"] == ["branch_mismatch: ref does not belong to this member device"], ref
    # and a join commit that somehow sits on the member branch is not a share
    git(alice.repo, "update-ref", "refs/team-remote/members/bob/win", oid)
    result = verify_member_branch(
        alice.repo,
        uid="bob",
        did="win",
        candidate_ref="refs/team-remote/members/bob/win",
        trusted_tip_oid=None,
        registry=registry,
    )
    assert not result["ok"] and result["verified_tip"] is None and result["errors"][0].startswith("control_file")
    assert pl.list_branch_revisions(alice.repo, "refs/team-join/bob/win") == []


def test_request_that_changes_while_it_is_read_is_join_changed(team, monkeypatch):
    (alice, bob), genesis = team[0].members, team[1]
    v1, _ = request(bob, genesis)
    assert push(bob, v1)["ok"]
    v2, _ = request(bob, genesis)
    plant(bob, v2, BOB_REF)  # replaced between alice's listing and her download
    stale_view(monkeypatch, [{BOB_REF: v1}])
    got, _ = pending(alice, genesis)
    assert (got[BOB_REF]["ok"], got[BOB_REF]["state"], got[BOB_REF]["code"], got[BOB_REF]["oid"]) == (
        False,
        "invalid",
        "join_changed",
        v1,
    )
    assert got[BOB_REF]["payload"] is None and "refs/team-join/bob/win" not in local_refs(alice.repo)
    fresh, _ = pending(alice, genesis)  # the next look sees the new request
    assert (fresh[BOB_REF]["ok"], fresh[BOB_REF]["oid"]) == (True, v2)
    assert local_refs(alice.repo)["refs/team-join/bob/win"] == v2


def test_limit_only_and_pruning(team):
    (alice, bob), genesis = team[0].members, team[1]
    oids = {}
    for did in ("d1", "d2", "d3"):
        oids[did], _ = request(bob, genesis, did=did)
        assert push(bob, oids[did], did=did)["ok"]
    got, result = pending(alice, genesis, limit=2)
    assert list(got) == ["refs/heads/join/bob/d1", "refs/heads/join/bob/d2"] and all(r["ok"] for r in got.values())
    assert (result["total"], result["truncated"]) == (3, True)
    assert set(local_refs(alice.repo, "refs/team-join/")) == {"refs/team-join/bob/d1", "refs/team-join/bob/d2"}
    assert pending(alice, genesis, limit=10_000)[1]["truncated"] is False  # capped at MAX_PENDING_JOINS, 3 exist
    assert pending(alice, genesis, limit=0)[0] == {}

    one, result = pending(alice, genesis, only=("bob", "d3"))
    assert list(one) == ["refs/heads/join/bob/d3"] and one["refs/heads/join/bob/d3"]["oid"] == oids["d3"]
    assert result["total"] == 1 and len(local_refs(alice.repo, "refs/team-join/")) == 3  # the others stay
    assert list(pending(alice, genesis, only=("bob", "d3"), fetch=False)[0]) == ["refs/heads/join/bob/d3"]
    assert pending(alice, genesis, only=("carol", "desk"))[0] == {}

    git(team[0].remote, "update-ref", "-d", "refs/heads/join/bob/d2")  # withdrawn on the remote
    assert pending(alice, genesis, only=("bob", "d1"))[1]["total"] == 1
    assert "refs/team-join/bob/d2" in local_refs(alice.repo)  # a look at one request prunes nothing else
    got, _ = pending(alice, genesis)
    assert set(got) == {"refs/heads/join/bob/d1", "refs/heads/join/bob/d3"}
    assert set(local_refs(alice.repo, "refs/team-join/")) == {"refs/team-join/bob/d1", "refs/team-join/bob/d3"}


def test_case_colliding_join_branches_are_both_refused(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, _ = request(bob, genesis)
    assert push(bob, oid)["ok"]
    upper, _ = request(bob, genesis, uid="Bob")
    git(bob.repo, "push", "--quiet", "origin", f"{upper}:refs/heads/tmp-upper")
    git(team[0].remote, "pack-refs", "--all")  # packed refs keep both spellings apart on any filesystem
    packed = team[0].remote / "packed-refs"
    packed.write_text(packed.read_text().replace("refs/heads/tmp-upper", "refs/heads/join/Bob/win"))
    assert {BOB_REF, "refs/heads/join/Bob/win"} <= set(remote_refs(team[0]))
    got, _ = pending(alice, genesis)
    assert {r["code"] for r in got.values()} == {"case_collision"} and len(got) == 2
    assert not any(r["ok"] or r["payload"] for r in got.values())
    assert local_refs(alice.repo, "refs/team-join/") == {}


def test_delete_is_compare_and_swap_and_spares_a_newer_request(team):
    (alice, bob), genesis = team[0].members, team[1]
    v1, _ = request(bob, genesis)
    assert push(bob, v1)["ok"]
    validated = pending(alice, genesis)[0][BOB_REF]
    assert validated["ok"] and validated["oid"] == v1

    v2, _ = request(bob, genesis)  # bob replaces his request after alice validated the first one
    assert push(bob, v2, replace=True, expected_old_oid=v1)["ok"]
    stale = jn.delete_remote_join_branch(alice.repo, uid="bob", did="win", expected_oid=validated["oid"])
    assert (stale["ok"], stale["status"], stale["error_code"], stale["remote_oid"]) == (
        False,
        "stale",
        "join_changed",
        v2,
    )
    assert remote_refs(team[0])[BOB_REF] == v2  # the newer request survived

    for bad in ("", "main", None):
        refused = jn.delete_remote_join_branch(alice.repo, uid="bob", did="win", expected_oid=bad)
        assert refused["error_code"] == "lease_required"
    assert remote_refs(team[0])[BOB_REF] == v2

    assert pending(alice, genesis)[0][BOB_REF]["oid"] == v2
    done = jn.delete_remote_join_branch(alice.repo, uid="bob", did="win", expected_oid=v2)
    assert (done["ok"], done["status"], done["ref"], done["oid"]) == (True, "deleted", BOB_REF, v2)
    assert BOB_REF not in remote_refs(team[0]) and local_refs(alice.repo, "refs/team-join/") == {}
    again = jn.delete_remote_join_branch(alice.repo, uid="bob", did="win", expected_oid=v2)
    assert (again["ok"], again["status"]) == (True, "already_absent")
    assert "refs/heads/main" in remote_refs(team[0])


# ------------------------------------------------------------------------------------------------- main CAS push


def test_push_main_cas_moves_only_the_remote_and_only_from_the_expected_tip(team):
    (alice, _), genesis, registry = team[0].members, team[1], team[2]

    def candidate(parent, name):
        registry.team_name = name
        tree = pl._write_tree(alice.repo, parent, {pl.TEAM_TOML: pl._dump_team_toml(registry)})
        return pl._create_commit(
            alice.repo,
            tree,
            parent,
            "team: update TEAM.toml\n",
            name="alice",
            email="a@example.invalid",
            when=None,
            signing_key_path=alice.key,
        )

    new = candidate(genesis, "approved-bob")
    git(alice.repo, "update-ref", "refs/team-candidate/approve", new)
    before = local_refs(alice.repo)
    result = jn.push_main_cas(alice.repo, new_oid=new, expected_old_oid=genesis)
    assert (result["ok"], result["status"], result["ref"], result["oid"], result["remote_oid"]) == (
        True,
        "pushed",
        "refs/heads/main",
        new,
        new,
    )
    assert remote_refs(team[0])["refs/heads/main"] == new
    # Local main, its tracking ref and everything else are exactly where they were: the caller advances them.
    assert local_refs(alice.repo) == before and before["refs/heads/main"] == genesis

    # Another admin got there first: the old lease fails and nothing is overwritten.
    rival = candidate(genesis, "approved-carol")
    lost = jn.push_main_cas(alice.repo, new_oid=rival, expected_old_oid=genesis)
    assert (lost["ok"], lost["status"], lost["error_code"], lost["remote_oid"]) == (False, "stale", "main_changed", new)
    assert remote_refs(team[0])["refs/heads/main"] == new

    # A lease lifts git's fast-forward rule, so rewinds and sideways moves are refused before anything is sent.
    for new_oid, old in ((genesis, new), (rival, new)):
        refused = jn.push_main_cas(alice.repo, new_oid=new_oid, expected_old_oid=old)
        assert (refused["ok"], refused["error_code"]) == (False, "non_fast_forward")
    assert jn.push_main_cas(alice.repo, new_oid="0" * 40, expected_old_oid=new)["error_code"] == "commit_missing"
    assert jn.push_main_cas(alice.repo, new_oid="main", expected_old_oid=new)["error_code"] == "invalid_ref"
    assert jn.push_main_cas(alice.repo, new_oid=new, expected_old_oid="main")["error_code"] == "lease_required"
    # ``None`` means "the remote has no main yet": false here.
    assert jn.push_main_cas(alice.repo, new_oid=rival, expected_old_oid=None)["error_code"] == "main_changed"
    assert remote_refs(team[0])["refs/heads/main"] == new and local_refs(alice.repo) == before

    third = candidate(new, "approved-dan")
    assert jn.push_main_cas(alice.repo, new_oid=third, expected_old_oid=new)["ok"]
    assert jn.push_main_cas(alice.repo, new_oid=third, expected_old_oid=new)[
        "ok"
    ]  # already there: confirmed, not an error
    assert json.loads(json.dumps(result))  # results are plain JSON for the envelope's ``data``


def test_approval_sequence_end_to_end(team):
    """What ``members approve`` strings together: verify, CAS-push main, CAS-delete the request."""
    (alice, bob), genesis, registry = team[0].members, team[1], team[2]
    oid, _ = request(bob, genesis)
    assert push(bob, oid)["ok"]
    entry = pending(alice, genesis, only=("bob", "win"))[0][BOB_REF]
    assert entry["ok"] and signing.fingerprints_match(entry["fingerprint_short"], bob.public_key)

    registry.members.append(TeamMemberDevice(entry["uid"], entry["did"], entry["key_id"], entry["public_key"]))
    tree = pl._write_tree(alice.repo, genesis, {pl.TEAM_TOML: pl._dump_team_toml(registry)})
    new = pl._create_commit(
        alice.repo,
        tree,
        genesis,
        "team: approve bob/win\n",
        name="alice",
        email="a@example.invalid",
        when=None,
        signing_key_path=alice.key,
    )
    assert verify_main_chain(alice.repo, candidate_oid=new, trusted_tip_oid=genesis)["ok"]
    assert jn.push_main_cas(alice.repo, new_oid=new, expected_old_oid=genesis)["ok"]
    assert (
        jn.delete_remote_join_branch(alice.repo, uid="bob", did="win", expected_oid=entry["oid"])["status"] == "deleted"
    )
    assert remote_refs(team[0]) == {"refs/heads/main": new}
    assert main_genesis_oid(alice.repo, new) == genesis  # the binding of later requests does not move
    assert pending(alice, genesis)[0] == {}
