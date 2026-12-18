"""C18, C27–31, V01/V03: independent Git writers and real signed local refs."""

import hashlib
import json
import os
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest
from fixtures import git, stamp

from team_git import bundle
from team_git.git_sync import plumbing as pl
from team_git.git_sync.verify import verify_member_branch, verify_revision_at_commit
from team_git.models import (
    EventRecord,
    FileRecord,
    Origin,
    RevisionManifest,
    StreamRecord,
    TeamMemberDevice,
    TeamRegistry,
)
from team_git.security import signing


@pytest.fixture
def registry(git_team):
    return TeamRegistry(members=[TeamMemberDevice(m.uid, m.did, m.did, m.public_key) for m in git_team.members])


def revision(member, rid="r1", parent=None, *, handoff=None, origin=None, share="share"):
    manifest = RevisionManifest(
        "proj",
        share,
        rid,
        member.uid,
        member.did,
        member.did,
        stamp(),
        parent_revision_id=parent,
        title="交接",
        forked_from=origin,
        surfaces=["t3", "claude_cli"],
        extensions={"new_field": "future"},
    )
    blob = b"qa document"
    f = FileRecord("note.txt", "note.txt", 1, hashlib.sha256(blob).hexdigest(), len(blob), "text/plain", "original")
    b = bundle.build_bundle(
        manifest,
        streams=[StreamRecord("stream", "main")],
        tasks=[],
        events=[EventRecord("event", "stream", 1, "user_message", "turn", "测试\r\n内容")],
        file_records=[f],
        approved_file_bytes={f.logical_path: blob},
        handoff_md=handoff,
    )
    return bundle.with_signature(b, signing.sign_manifest(b.manifest, member.key))


def publish(member, b):
    return pl.commit_revision_to_bare_repo(
        member.repo,
        uid=member.uid,
        did=member.did,
        manifest=b.manifest,
        bundle_files=b.bundle_files,
        object_files=b.object_files,
        index_entry_path=b.index_entry_path,
        index_entry_bytes=b.index_entry_bytes,
        signing_key_path=member.key,
    )


def verify(repo, member, registry, ref=None, trusted=None):
    return verify_member_branch(
        repo,
        uid=member.uid,
        did=member.did,
        candidate_ref=ref or "refs/heads/" + member.branch,
        trusted_tip_oid=trusted,
        registry=registry,
    )


def rejected(result, reason, tip=None):
    assert not result["ok"] and result["verified_tip"] == tip and not result["revisions"], result
    assert any(err.startswith(reason) for err in result["errors"]), result["errors"]


def independent_commit(member, files, *, parents=(), key=None, mode=None):
    """Use Git's own index + commit-tree to test receipt independently of publish validation."""
    index = member.home / "qa.index"
    index.unlink(missing_ok=True)

    def run(*args, data=None):
        return (
            subprocess.run(
                ["git", "-C", str(member.repo), *args],
                env={**os.environ, "GIT_INDEX_FILE": str(index)},
                input=data,
                capture_output=True,
                check=True,
            )
            .stdout.decode()
            .strip()
        )

    if parents:
        run("read-tree", parents[0])
    for path, data in files.items():
        oid = run("hash-object", "-w", "--stdin", data=data)
        run("update-index", "--add", "--cacheinfo", "100644", oid, path)
    if mode:
        oid = parents[0] if mode == "160000" else run("hash-object", "-w", "--stdin", data=b"fixture")
        run("update-index", "--add", "--cacheinfo", mode, oid, "extra")
    tree = run("write-tree")
    config = ["-c", "gpg.format=ssh", "-c", f"user.signingkey={key}"] if key else []
    oid = run(
        *config, "commit-tree", tree, *(["-S"] if key else []), *(a for p in parents for a in ("-p", p)), "-m", "QA"
    )
    run("update-ref", "refs/heads/" + member.branch, oid)
    return oid


def test_C27_V01_V03_signed_roundtrip(git_team, registry):
    a, b = git_team.members
    main = pl.init_or_update_team_toml(a.repo, registry, signing_key_path=a.key)
    assert pl.push_main_branch(a.repo)["ok"]
    r1 = revision(a)
    assert signing.verify_manifest_signature(r1.manifest, a.public_key)
    assert not signing.verify_manifest_signature(r1.manifest, b.public_key)
    assert all(b"\r" not in body for body in r1.bundle_files.values())
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.map(lambda _: publish(a, r1), range(2))
    assert first == second
    assert signing.git_verify_commit(a.repo, first, registry.members[0]) is True
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    git(git_team.remote, "tag", "ignored", first)
    git(git_team.remote, "branch", "members/nobody/extra", first)
    refs = pl.fetch_team_refs(b.repo, registry)
    remote = "refs/team-remote/" + a.branch
    assert refs == {"refs/team-remote/main": main, remote: first} and not refs.errors
    assert not git(b.repo, "for-each-ref", "refs/tags", "refs/heads", "refs/team-remote/members/nobody")
    assert pl.read_team_toml_from_repo(b.repo, ref="refs/team-remote/main") == registry
    result = verify(b.repo, a, registry, remote)
    assert result["ok"] and result["verified_tip"] == first and len(result["revisions"]) == 1, result
    ok, m, errors = verify_revision_at_commit(
        b.repo,
        commit_oid=first,
        uid=a.uid,
        did=a.did,
        manifest_rel_path=r1.share_dir + "/manifest.json",
        registry=registry,
    )
    assert ok and m == r1.manifest, errors
    r2 = revision(a, "r2", "r1")
    second = publish(a, r2)
    assert git(a.repo, "rev-parse", second + "^") == first
    assert publish(a, r1) == first
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    assert pl.push_member_branch(a.repo, a.uid, a.did)["status"] == "up_to_date"
    pl.fetch_team_refs(b.repo, registry)
    result = verify(b.repo, a, registry, remote, first)
    assert result["ok"] and [r["revision_id"] for r in result["revisions"]] == ["r2"]
    assert git(a.repo, "rev-parse", "--is-bare-repository") == "true" and not (a.repo / "index").exists()
    rejected(verify(b.repo, a, registry, first, second), "rollback", second)
    rejected(verify(b.repo, b, registry, remote), "branch_mismatch")
    registry.members[0].revoked = True
    rejected(verify(b.repo, a, registry, remote), "device_revoked")


def test_V01_legacy_manifest(git_team):
    raw = json.loads(revision(git_team.members[0]).manifest_bytes())
    for field in ("surfaces", "completeness", "adapter_versions", "extensions"):
        raw.pop(field)
    m = RevisionManifest.from_dict(raw)
    assert m.schema_version == 1 and m.source == "t3" and m.surfaces == ["t3"]
    assert RevisionManifest.from_dict(dict(raw, surfaces=["future"])).surfaces == ["future"]


def test_C18_signed_snapshot_size(git_team):
    frozen = revision(git_team.members[0])
    actual = sum(map(len, frozen.bundle_files.values())) + sum(map(len, frozen.object_files.values()))
    reported = frozen.total_bytes
    assert reported == actual


def test_C18_final_signed_byte_limit(git_team):
    a = git_team.members[0]
    limit = 15 * 1024**2

    def padded(size):
        n = size - 4096
        for _ in range(3):
            b = revision(a, handoff="x" * n)
            actual = sum(map(len, b.bundle_files.values())) + sum(map(len, b.object_files.values()))
            if actual == size:
                return b
            n += size - actual
        pytest.fail("failed to size synthetic revision")

    with pytest.raises(pl.GitSyncError) as error:
        publish(a, padded(limit + 1))
    assert error.value.code == "bundle_too_large"
    assert publish(a, padded(limit))


def test_V03_C29_fetch_keeps_previous_candidate_on_rollback(git_team, registry):
    a, b = git_team.members
    first = publish(a, revision(a))
    latest = publish(a, revision(a, "r2", "r1"))
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    tracking = "refs/team-remote/" + a.branch
    assert pl.fetch_team_refs(b.repo, registry)[tracking] == latest
    # Simulate a reverted remote tip on this test's disposable origin.
    git(git_team.remote, "update-ref", "refs/heads/" + a.branch, first, latest)
    fetched = pl.fetch_team_refs(b.repo, registry)
    assert (fetched[tracking], tracking in fetched.errors) == (latest, True)
    assert git(b.repo, "rev-parse", tracking) == latest


def test_V03_divergence_halts(git_team):
    a = git_team.members[0]
    first = publish(a, revision(a))
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    local = publish(a, revision(a, "r2", "r1"))
    other = independent_commit(a, {"competing": b"QA"}, parents=(first,), key=a.key)
    git(a.repo, "push", "origin", other + ":refs/heads/" + a.branch)
    git(a.repo, "update-ref", "refs/heads/" + a.branch, local)
    result = pl.push_member_branch(a.repo, a.uid, a.did)
    assert not result["ok"] and result["status"] == "diverged"
    with pytest.raises(pl.GitSyncError) as e:
        publish(a, revision(a, "r3", "r2"))
    assert e.value.code == "branch_diverged"
    assert git(git_team.remote, "rev-parse", a.branch) == other


def test_C28_C34_cross_author_and_withdraw(git_team, registry):
    a, b = git_team.members
    first = publish(a, revision(a))
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    pl.fetch_team_refs(b.repo, registry)
    source = Origin(a.uid, a.did, "share", "r1", first)
    publish(b, revision(b, share="derived", origin=source))
    result = verify(b.repo, b, registry)
    assert result["ok"], result

    def withdraw():
        return pl.commit_withdrawal_to_bare_repo(
            a.repo, uid=a.uid, did=a.did, share_id="share", revision_id="*", reason="QA", signing_key_path=a.key
        )

    oid = withdraw()
    assert withdraw() == oid
    assert pl.push_member_branch(a.repo, a.uid, a.did)["ok"]
    pl.fetch_team_refs(b.repo, registry)
    r = verify(b.repo, a, registry, "refs/team-remote/" + a.branch, first)
    assert r["ok"] and r["verified_tip"] == oid and r["withdrawals"][0]["share_id"] == "share", r


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("ssh_missing", "commit_signature_invalid"),
        ("ssh_wrong", "commit_signature_invalid"),
        ("manifest_missing", "manifest_signature_invalid"),
        ("manifest_wrong", "manifest_signature_invalid"),
        ("author", "identity_mismatch"),
        ("device_id", "identity_mismatch"),
        ("signer_key_id", "identity_mismatch"),
        ("parent", "lineage_mismatch"),
        ("origin", "forked_from_unverified"),
        ("duplicate", "manifest_invalid"),
        ("entry_hash", "entry_hash_mismatch"),
        ("entry_size", "entry_size_mismatch"),
        ("attachment_hash", "attachment_invalid"),
        ("attachment_size", "attachment_size_mismatch"),
        ("attachment_blob", "attachment_hash_mismatch"),
        ("control", "control_file"),
        ("valid", None),
    ],
)
def test_C27_C28_C30_C31_receiver(git_team, registry, case, reason):
    a, b = git_team.members
    built = revision(a)
    m = built.manifest
    if case in ("author", "device_id", "signer_key_id"):
        setattr(m, case, "someone")
    if case == "parent":
        m.parent_revision_id = "absent"
    if case == "origin":
        m.forked_from = Origin(b.uid, b.did, "else", "r2", "1" * 40)
    if case == "entry_hash":
        m.entries[0].sha256 = "0" * 64
    if case == "entry_size":
        m.entries[0].bytes += 1
    if case == "attachment_hash":
        m.attachments[0].sha256 = "0" * 64
    if case == "attachment_size":
        m.attachments[0].bytes += 1
    signature = signing.sign_manifest(m, b.key if case == "manifest_wrong" else a.key)
    if case == "manifest_missing":
        signature = None
    files = bundle.with_signature(built, signature).repo_files()
    manifest_path = built.share_dir + "/manifest.json"
    if case == "duplicate":
        files[manifest_path] = b'{"author":"alice",' + files[manifest_path][1:]
    if case == "attachment_blob":
        files[m.attachments[0].object_path] = b"x" * m.attachments[0].bytes
    if case == "control":
        files["unlisted.txt"] = b"QA"
    key = {"ssh_missing": None, "ssh_wrong": b.key}.get(case, a.key)
    independent_commit(a, files, key=key)
    result = verify(a.repo, a, registry)
    if reason:
        rejected(result, reason)
    else:
        assert result["ok"], result


@pytest.mark.parametrize("mode", ["100755", "120000", "160000", "merge"])
def test_C29_C31_bad_tree_or_merge(git_team, registry, mode):
    a = git_team.members[0]
    first = publish(a, revision(a))
    if mode == "merge":
        second = publish(a, revision(a, "r2", "r1"))
        independent_commit(a, {}, parents=(second, first), key=a.key)
        tip = second
    else:
        independent_commit(a, {}, parents=(first,), mode=mode, key=a.key)
        tip = first
    rejected(verify(a.repo, a, registry, trusted=tip), "merge_commit" if mode == "merge" else "bad_mode", tip)
