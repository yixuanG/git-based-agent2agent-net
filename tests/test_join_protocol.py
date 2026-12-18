"""Join v1 wire format: short fingerprints, the eleven payload rules, dual signatures and offline bundles.

All identities are synthetic (``alice``/``bob``) with keys generated for the test run.
"""

import base64
import hashlib
import json
import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fixtures import git

from team_git.git_sync import join as jn
from team_git.git_sync import plumbing as pl
from team_git.git_sync.verify import (
    active_admins,
    explicit_active_admins,
    first_main_signers,
    main_genesis_oid,
    verify_main_chain,
)
from team_git.models import TeamMemberDevice, TeamRegistry
from team_git.security import join_signing as js
from team_git.security import signing

GENESIS = "1f" * 20
NOW = datetime(2026, 12, 18, 14, 0, 0, tzinfo=UTC)
CREATED = "2026-12-18T13:59:00Z"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def write_key(path, private):
    path.write_bytes(
        private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        )
    )
    path.chmod(0o600)
    return path


@pytest.fixture
def bob(tmp_path):
    """(private key path, canonical public key) of a device that wants to join."""
    private = Ed25519PrivateKey.generate()
    return write_key(tmp_path / "bob_ed25519", private), signing.openssh_public_key(private.public_key())


def build(bob, **overrides):
    args = {
        "uid": "bob",
        "did": "laptop-b",
        "key_id": "bob-laptop-b",
        "public_key": bob[1],
        "private_key_path": bob[0],
        "genesis_oid": GENESIS,
        "created_at": CREATED,
    }
    return js.build_and_sign_join_payload(**{**args, **overrides})


def resign(payload, key_path):
    """Sign a modified payload properly, so a test fails on the rule it is about and not on the signature."""
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    sig = signing.load_private_key(key_path).sign(js.JOIN_SIGNATURE_PREFIX + signing.canonical_json_bytes(unsigned))
    return {**unsigned, "signature": base64.b64encode(sig).decode()}


def validate(payload, *, uid="bob", did="laptop-b", genesis=GENESIS, now=NOW):
    raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
    return js.validate_join_payload(raw, expected_uid=uid, expected_did=did, expected_genesis_oid=genesis, now=now)


def rejected(result, code):
    assert (result.ok, result.state, result.code) == (False, "invalid", code), result
    assert result.payload is None and result.fingerprint is None and result.fingerprint_short is None


# ----------------------------------------------------------------------------------------------- short fingerprints


def test_short_fingerprint_is_the_first_100_bits_in_crockford_base32():
    public = signing.openssh_public_key(Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key())
    assert signing.public_key_fingerprint(public) == "SHA256:lbmsoA0yIEcEiVDRnMWuzm+nV+3ZEEpVIURqFoeSspg"
    assert signing.public_key_short_fingerprint(public) == "JPWT-S80D-68G4-E149-A38S"
    assert signing.CROCKFORD_BASE32_ALPHABET == ALPHABET

    for _ in range(20):  # independent bit-string implementation over the very digest the full fingerprint encodes
        key = signing.openssh_public_key(Ed25519PrivateKey.generate().public_key())
        full = signing.public_key_fingerprint(key)
        digest = base64.b64decode(full.removeprefix("SHA256:") + "=")
        assert digest == hashlib.sha256(base64.b64decode(key.split()[1])).digest()
        bits = "".join(f"{byte:08b}" for byte in digest)[:100]
        chars = "".join(ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, 100, 5))
        short = signing.public_key_short_fingerprint(key)
        assert short == "-".join(chars[i : i + 4] for i in range(0, 20, 4))
        assert re.fullmatch(r"(?:[0-9A-HJKMNP-TV-Z]{4}-){4}[0-9A-HJKMNP-TV-Z]{4}", short)
        # a comment on the key line changes neither fingerprint
        assert signing.public_key_short_fingerprint(key + " bob@laptop") == short


@pytest.mark.skipif(shutil.which("ssh-keygen") is None, reason="needs ssh-keygen")
def test_full_fingerprint_still_matches_ssh_keygen(tmp_path, bob):
    pub = tmp_path / "bob.pub"
    pub.write_text(bob[1] + "\n")
    out = subprocess.run(["ssh-keygen", "-lf", str(pub)], capture_output=True, text=True, check=True).stdout
    assert out.split()[1] == signing.public_key_fingerprint(bob[1])


def test_fingerprints_match_takes_only_complete_fingerprints(bob):
    public = bob[1]
    full, short = signing.public_key_fingerprint(public), signing.public_key_short_fingerprint(public)
    plain = short.replace("-", "")
    for accepted in (full, short, short.lower(), plain, plain.lower(), f"  {short}\n", plain[:7] + "-" + plain[7:]):
        assert signing.fingerprints_match(accepted, public), accepted
    aliased = short.replace("0", "o").replace("1", "L")  # Crockford: O reads as 0, I and L as 1
    assert signing.fingerprints_match(aliased, public)

    other = signing.openssh_public_key(Ed25519PrivateKey.generate().public_key())
    refused = [
        "",
        " ",
        "-",
        "----",
        short[:4],  # one group
        short[-4:],
        short[:19],  # one character short
        plain[:19],
        short + "0",
        short + "-" + short,
        full[:-1],
        full + "A",
        full.lower(),
        full.removeprefix("SHA256:"),
        "SHA256:",
        "sha256:" + full.removeprefix("SHA256:"),
        signing.public_key_fingerprint(other),
        signing.public_key_short_fingerprint(other),
        short.replace(short[0], "U"),  # U is not in the alphabet
    ]
    for candidate in refused:
        assert not signing.fingerprints_match(candidate, public), candidate
    assert not signing.fingerprints_match(None, public)  # type: ignore[arg-type]
    assert not signing.fingerprints_match(short, "ssh-ed25519 not-a-key")
    assert not signing.fingerprints_match(short, "")


# ------------------------------------------------------------------------------------------------- payload: valid


def test_built_payload_has_the_exact_wire_format_and_validates(bob):
    payload = build(bob, public_key=bob[1] + " bob@laptop")  # the comment is dropped
    assert set(payload) == {
        "schema_version",
        "kind",
        "uid",
        "did",
        "key_id",
        "public_key",
        "fingerprint",
        "repo_binding",
        "created_at",
        "nonce",
        "signature",
    }
    assert payload["schema_version"] == js.JOIN_SCHEMA_VERSION == 1 and payload["kind"] == "join_request"
    assert payload["public_key"] == bob[1] and payload["fingerprint"] == signing.public_key_fingerprint(bob[1])
    assert payload["repo_binding"] == {"algorithm": "team-main-genesis-v1", "oid": GENESIS}
    assert len(base64.urlsafe_b64decode(payload["nonce"] + "=")) == 32 and "=" not in payload["nonce"]
    assert len(base64.b64decode(payload["signature"])) == 64
    assert (js.JOIN_FILENAME, js.MAX_JOIN_JSON_BYTES, js.MAX_JOIN_COMMIT_BYTES) == ("join.json", 16384, 32768)
    assert (js.JOIN_MAX_AGE_SECONDS, js.JOIN_MAX_FUTURE_SKEW_SECONDS) == (7 * 86400, 300)

    # The signature is plain Ed25519 over the domain prefix and the canonical unsigned payload.
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    message = (
        b"team-git/join/v1\x00"
        + json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    )
    signing.load_public_key(bob[1]).verify(base64.b64decode(payload["signature"]), message)

    for raw in (json.dumps(payload).encode(), js.serialize_join_payload(payload)):
        result = validate(raw)
        assert (result.ok, result.state, result.code) == (True, "valid", None)
        assert result.payload == payload
        assert result.fingerprint == payload["fingerprint"]
        assert result.fingerprint_short == signing.public_key_short_fingerprint(bob[1])
        assert result.to_dict()["fingerprint_short"] == result.fingerprint_short
    assert build(bob)["nonce"] != payload["nonce"]  # fresh randomness per request


def test_build_refuses_what_could_never_validate(bob, tmp_path):
    other = write_key(tmp_path / "other", Ed25519PrivateKey.generate())
    bad = [
        {"private_key_path": other},  # key does not belong to public_key
        {"uid": "../bob"},
        {"did": "a/b"},
        {"key_id": "two words"},
        {"genesis_oid": "abc"},
        {"genesis_oid": GENESIS.upper()},
        {"nonce": b"short"},
        {"created_at": "2026-12-18 14:00:00"},
        {"public_key": "ssh-rsa AAAA"},
    ]
    for overrides in bad:
        with pytest.raises(signing.SigningError):
            build(bob, **overrides)


# ----------------------------------------------------------------------------------------- payload: the eleven rules


def test_rule_1_strict_json_and_exact_key_set(bob):
    payload = build(bob)
    text = json.dumps(payload)
    rejected(validate(b"{not json"), "join_not_strict_json")
    rejected(validate(b"\xef\xbb\xbf" + text.encode()), "join_not_strict_json")  # BOM
    rejected(validate(text.encode("utf-16")), "join_not_strict_json")
    rejected(validate(text[:-1].encode() + b', "uid": "bob"}'), "join_not_strict_json")  # duplicate key
    rejected(validate(text[:-1].encode() + b', "x": NaN}'), "join_not_strict_json")
    rejected(validate(b"[]"), "join_not_object")
    rejected(validate(json.dumps([payload]).encode()), "join_not_object")
    rejected(validate(resign({**payload, "note": "please add me"}, bob[0])), "unknown_field")
    rejected(validate(resign({**payload, "email": "bob@example.invalid"}, bob[0])), "unknown_field")
    for key in payload:
        rejected(validate({k: v for k, v in payload.items() if k != key}), "missing_field")
    rejected(validate(b" " * (js.MAX_JOIN_JSON_BYTES - len(text) + 1) + text.encode()), "join_too_large")
    assert validate(b" " * (js.MAX_JOIN_JSON_BYTES - len(text)) + text.encode()).ok
    rejected(
        js.validate_join_payload("{}", expected_uid="bob", expected_did="x", expected_genesis_oid=GENESIS),
        "join_invalid",
    )  # type: ignore[arg-type]


def test_rule_2_schema_version_is_strictly_the_integer_one_and_kind_is_fixed(bob):
    payload = build(bob)
    for version in (True, 1.0, "1", 2, 0, None, [1]):
        rejected(validate(resign({**payload, "schema_version": version}, bob[0])), "schema_unsupported")
    # ``true`` and ``1.0`` equal 1 in Python; on the wire they are different values
    raw = json.dumps(payload).replace('"schema_version": 1', '"schema_version": 1.0').encode()
    rejected(validate(raw), "schema_unsupported")
    for kind in ("join", "JOIN_REQUEST", "member", "", None, 1):
        rejected(validate(resign({**payload, "kind": kind}, bob[0])), "kind_invalid")


def test_rule_3_identity_must_equal_the_branch_byte_for_byte(bob):
    payload = build(bob)
    rejected(validate(payload, uid="alice"), "identity_mismatch")
    rejected(validate(payload, did="laptop-a"), "identity_mismatch")
    rejected(validate(payload, uid="Bob"), "identity_mismatch")  # case differs
    rejected(validate(payload, uid="laptop-b", did="bob"), "identity_mismatch")
    for field, value in (("uid", "../x"), ("uid", "a/b"), ("did", "x.lock"), ("uid", ""), ("did", "-x"), ("uid", "_x")):
        rejected(validate(resign({**payload, field: value}, bob[0]), **{field: value}), "invalid_id")
    rejected(validate(resign({**payload, "uid": 7}, bob[0])), "field_invalid")
    for key_id in ("", "two words", "tab\tbed", "x" * 129, "line\nbreak"):
        rejected(validate(resign({**payload, "key_id": key_id}, bob[0])), "key_id_invalid")


def test_rule_4_public_key_is_canonical_openssh_ed25519_without_comment(bob, tmp_path):
    payload = build(bob)
    body = bob[1].split()[1]
    rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7"
    variants = [
        bob[1] + " bob@laptop",  # comment
        bob[1] + " ",
        " " + bob[1],
        bob[1] + "\n",
        bob[1].replace(" ", "  "),
        body,  # raw base64 without the type
        base64.b64encode(base64.b64decode(body)[-32:]).decode(),  # raw 32-byte key
        rsa,
        "ssh-ed25519 " + body[:-4],
        "ssh-ed25519 " + body + "====",
        "ecdsa-sha2-nistp256 " + body,
        "",
    ]
    for public in variants:
        rejected(validate(resign({**payload, "public_key": public}, bob[0])), "public_key_invalid")
    pem = signing.load_public_key(bob[1]).public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    rejected(validate(resign({**payload, "public_key": pem.decode()}, bob[0])), "public_key_invalid")


def test_rule_5_fingerprint_is_recomputed(bob):
    payload = build(bob)
    other = signing.openssh_public_key(Ed25519PrivateKey.generate().public_key())
    for fingerprint in (
        signing.public_key_fingerprint(other),
        payload["fingerprint"] + "=",
        payload["fingerprint"].lower(),
        payload["fingerprint"].removeprefix("SHA256:"),
        signing.public_key_short_fingerprint(bob[1]),
        "",
    ):
        rejected(validate(resign({**payload, "fingerprint": fingerprint}, bob[0])), "fingerprint_mismatch")


def test_rule_6_nonce_is_32_bytes_and_signature_64_bytes(bob):
    payload = build(bob)
    b64url = lambda n: base64.urlsafe_b64encode(bytes(n)).decode().rstrip("=")  # noqa: E731
    for nonce in (
        b64url(31),
        b64url(33),
        b64url(16),
        "",
        payload["nonce"] + "=",  # padded
        payload["nonce"][:-1] + "+",  # standard alphabet
        payload["nonce"][:-1] + "/",
        payload["nonce"] + " ",
        "A" * 42 + "B",  # 43 characters whose spare bits are not zero: not canonical
    ):
        rejected(validate(resign({**payload, "nonce": nonce}, bob[0])), "nonce_invalid")
    assert validate(resign({**payload, "nonce": b64url(32)}, bob[0])).ok
    for sig in (
        base64.b64encode(bytes(63)).decode(),
        base64.b64encode(bytes(65)).decode(),
        "",
        payload["signature"].rstrip("="),  # unpadded
        payload["signature"].replace("+", "-").replace("/", "_")
        if set("+/") & set(payload["signature"])
        else "-" * 86 + "==",
        payload["signature"] + "\n",
        "A" * 85 + "B==",  # spare bits set
    ):
        rejected(validate({**payload, "signature": sig}), "signature_malformed")
    rejected(validate({**payload, "signature": 5}), "field_invalid")


def test_rule_7_created_at_window(bob):
    def at(moment):
        return validate(build(bob, created_at=moment))

    stamp = lambda delta: (NOW + delta).strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731
    assert at(stamp(timedelta(0))).ok
    assert at(stamp(timedelta(seconds=300))).ok  # exactly five minutes ahead is still tolerated
    rejected(at(stamp(timedelta(seconds=301))), "created_at_in_future")
    rejected(at(stamp(timedelta(days=1))), "created_at_in_future")
    assert at(stamp(-timedelta(days=7))).ok  # exactly seven days old

    old = at(stamp(-timedelta(days=7, seconds=1)))
    assert (old.ok, old.state, old.code) == (False, "expired", "join_expired")
    assert old.payload is not None and old.fingerprint_short == signing.public_key_short_fingerprint(bob[1])
    assert at(stamp(-timedelta(days=400))).state == "expired"

    payload = build(bob)
    for created in (
        "2026-12-18T13:59:00+00:00",
        "2026-12-18T13:59:00+08:00",
        "2026-12-18T13:59:00",
        "2026-12-18 13:59:00Z",
        "2026-12-18T13:59:00.000Z",
        "2026-12-18t13:59:00z",
        "2026-13-01T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-12-18T24:00:00Z",
        "1766066340",
        "",
    ):
        rejected(validate(resign({**payload, "created_at": created}, bob[0])), "created_at_invalid")
    rejected(validate(resign({**payload, "created_at": 1766066340}, bob[0])), "field_invalid")
    # ``now`` may be a datetime or a timestamp; the default is the real clock
    assert validate(payload, now=NOW.timestamp()).ok
    assert validate(payload, now=None).state in ("valid", "expired", "invalid")
    assert validate(build(bob, created_at=None), now=None).ok


def test_expired_is_only_reported_for_an_otherwise_valid_request(bob):
    old = build(bob, created_at="2026-11-01T00:00:00Z")
    assert validate(old).state == "expired"
    rejected(validate({**old, "key_id": "forged"}), "signature_invalid")
    rejected(validate(old, genesis="2e" * 20), "repo_binding_mismatch")
    rejected(validate(old, uid="alice"), "identity_mismatch")


def test_rule_8_request_is_bound_to_this_teams_genesis(bob):
    payload = build(bob)
    rejected(validate(payload, genesis="2e" * 20), "repo_binding_mismatch")
    rejected(validate(build(bob, genesis_oid="3a" * 32)), "repo_binding_mismatch")  # sha256-length id of another repo
    for expected in ("", None, "main", GENESIS[:12]):
        rejected(validate(payload, genesis=expected), "genesis_unknown")
    for binding in (
        {"algorithm": "team-main-tip-v1", "oid": GENESIS},
        {"algorithm": "team-main-genesis-v2", "oid": GENESIS},
        {"algorithm": "team-main-genesis-v1", "oid": GENESIS[:12]},
        {"algorithm": "team-main-genesis-v1", "oid": GENESIS.upper()},
        {"algorithm": "team-main-genesis-v1", "oid": None},
        {"algorithm": "team-main-genesis-v1", "oid": "refs/heads/main"},
        GENESIS,
        [GENESIS],
        None,
    ):
        rejected(validate(resign({**payload, "repo_binding": binding}, bob[0])), "repo_binding_invalid")
    rejected(
        validate(resign({**payload, "repo_binding": {"algorithm": "team-main-genesis-v1"}}, bob[0])), "missing_field"
    )
    extra = {"algorithm": "team-main-genesis-v1", "oid": GENESIS, "url": "https://example.invalid/team.git"}
    rejected(validate(resign({**payload, "repo_binding": extra}, bob[0])), "unknown_field")


def test_rule_9_payload_signature(bob, tmp_path):
    payload = build(bob)
    mallory_key = Ed25519PrivateKey.generate()
    mallory = write_key(tmp_path / "mallory", mallory_key)
    mallory_public = signing.openssh_public_key(mallory_key.public_key())

    # every signed field is covered: changing any one of them breaks the signature
    changes = {
        "key_id": "other-key",
        "created_at": "2026-12-18T13:58:59Z",
        "nonce": base64.urlsafe_b64encode(bytes(32)).decode().rstrip("="),
        "repo_binding": {"algorithm": "team-main-genesis-v1", "oid": "2e" * 20},
    }
    for field, value in changes.items():
        genesis = value["oid"] if field == "repo_binding" else GENESIS
        rejected(validate({**payload, field: value}, genesis=genesis), "signature_invalid")
    rejected(validate({**payload, "uid": "alice"}, uid="alice"), "signature_invalid")
    rejected(validate({**payload, "did": "other"}, did="other"), "signature_invalid")
    # somebody else's signature over bob's key, and bob's signature moved onto somebody else's key
    rejected(validate(resign(payload, mallory)), "signature_invalid")
    swapped = {**payload, "public_key": mallory_public, "fingerprint": signing.public_key_fingerprint(mallory_public)}
    rejected(validate(swapped), "signature_invalid")
    flipped = bytearray(base64.b64decode(payload["signature"]))
    flipped[0] ^= 1
    rejected(validate({**payload, "signature": base64.b64encode(bytes(flipped)).decode()}), "signature_invalid")
    # without the domain prefix the same key's signature is worthless here (no cross-protocol reuse)
    unsigned = {k: v for k, v in payload.items() if k != "signature"}
    bare_sig = signing.load_private_key(bob[0]).sign(signing.canonical_json_bytes(unsigned))
    rejected(validate({**unsigned, "signature": base64.b64encode(bare_sig).decode()}), "signature_invalid")


@pytest.mark.parametrize("field", ["role", "admin", "revoked", "policy", "Role", "ADMIN", "is_admin", "permissions"])
def test_rule_11_no_role_admin_revoked_or_policy_fields(bob, field):
    payload = build(bob)
    for value in ("admin", True, False, None):
        rejected(validate(resign({**payload, field: value}, bob[0])), "forbidden_field")
    nested = {**payload["repo_binding"], field: "admin"}
    rejected(validate(resign({**payload, "repo_binding": nested}, bob[0])), "forbidden_field")


# ---------------------------------------------------------------------------------- rule 10: commit + payload together


@pytest.fixture
def team(git_team):
    """alice administers a team on the shared origin; bob has a device that is not part of it."""
    alice, bob = git_team.members
    for member in git_team.members:  # the configuration real devices have: no default fetch refspec
        pl.init_bare_repo(member.repo, str(git_team.remote))
    registry = TeamRegistry(members=[TeamMemberDevice("alice", "mac", "alice-mac", alice.public_key, role="admin")])
    tip = pl.init_or_update_team_toml(alice.repo, registry, signing_key_path=alice.key)
    assert pl.push_main_branch(alice.repo)["ok"]
    return git_team, tip


def request(member, genesis, **overrides):
    args = {
        "uid": member.uid,
        "did": member.did,
        "key_id": f"{member.uid}-{member.did}",
        "public_key": member.public_key,
        "private_key_path": member.key,
        "genesis_oid": genesis,
    }
    return jn.create_join_commit(member.repo, **{**args, **overrides})


def objects(repo, oid):
    return dict(zip(("raw_commit", "raw_tree", "join_json"), js.read_join_objects(repo, oid), strict=True))


def check(oid, parts, genesis, *, uid="bob", did="win", now=None):
    return js.verify_join_objects(
        commit_oid=oid, **parts, expected_uid=uid, expected_did=did, expected_genesis_oid=genesis, now=now
    )


def test_join_commit_is_an_orphan_signed_single_file_commit(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    raw = pl.read_raw_commit(bob.repo, oid)
    assert pl.commit_parents(raw) == [] and len(raw) <= js.MAX_JOIN_COMMIT_BYTES
    assert pl.tree_entries(bob.repo, oid) == {
        "join.json": ("100644", "blob", git(bob.repo, "rev-parse", f"{oid}:join.json"))
    }
    assert json.loads(pl.read_blob_from_commit(bob.repo, oid, "join.json")) == payload
    signed, armored = signing.split_commit_signature(raw)
    assert armored is not None and signing.sshsig_verify(signed, armored, bob.public_key)
    assert not signing.sshsig_verify(signed, armored, alice.public_key)
    assert (
        signing.git_verify_commit(bob.repo, oid, TeamMemberDevice("bob", "win", "bob-win", bob.public_key)) is not False
    )
    # kept alive locally, outside every namespace that sync, search or the feed read
    assert git(bob.repo, "for-each-ref", "--format=%(refname)").split() == ["refs/team-join-local/bob/win"]
    assert jn.local_join_ref("bob", "win") == "refs/team-join-local/bob/win"

    result = check(oid, objects(bob.repo, oid), genesis)
    assert result.ok and result.payload == payload
    assert result.fingerprint_short == signing.public_key_short_fingerprint(bob.public_key)
    rejected(check(oid, objects(bob.repo, oid), genesis, uid="alice", did="mac"), "identity_mismatch")
    rejected(check(oid, objects(bob.repo, oid), "2e" * 20), "repo_binding_mismatch")


def test_ref_helpers_validate_their_ids():
    assert jn.JOIN_BRANCH_PREFIX == "refs/heads/join/" and jn.REMOTE_JOIN_PREFIX == "refs/team-join/"
    assert jn.MAX_PENDING_JOINS == 100
    assert jn.join_branch_ref("bob", "laptop-b") == "refs/heads/join/bob/laptop-b"
    assert jn.remote_join_ref("bob", "laptop-b") == "refs/team-join/bob/laptop-b"
    for uid, did in (("../main", "x"), ("bob", "a/b"), ("", "x"), ("bob", "x.lock"), ("bob", ".."), ("b ob", "x")):
        for helper in (jn.join_branch_ref, jn.remote_join_ref, jn.local_join_ref):
            with pytest.raises(pl.GitSyncError):
                helper(uid, did)


def commit_tree(member, files, *, key=None, parent=None, message="join: forged\n"):
    """Commit arbitrary files with the repository's own plumbing, signed by ``key`` (or not at all)."""
    tree = pl._write_tree(member.repo, None, files)
    return pl._create_commit(
        member.repo, tree, parent, message, name=member.uid, email="qa@example.invalid", when=None, signing_key_path=key
    )


def test_rule_10_commit_must_be_signed_by_the_same_key_as_the_payload(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    data = js.serialize_join_payload(payload)

    # bob's perfectly valid join.json inside a commit signed by somebody else, or by nobody
    stolen = commit_tree(alice, {"join.json": data}, key=alice.key)
    rejected(check(stolen, objects(alice.repo, stolen), genesis), "commit_signature_invalid")
    unsigned = commit_tree(alice, {"join.json": data})
    rejected(check(unsigned, objects(alice.repo, unsigned), genesis), "commit_signature_invalid")

    # a correctly signed commit whose join.json was signed by another key
    foreign = js.build_and_sign_join_payload(
        uid="bob", did="win", key_id="k", public_key=alice.public_key, private_key_path=alice.key, genesis_oid=genesis
    )
    mixed = commit_tree(bob, {"join.json": js.serialize_join_payload(foreign)}, key=bob.key)
    rejected(check(mixed, objects(bob.repo, mixed), genesis), "commit_signature_invalid")

    # the commit signature covers the tree: the payload cannot be swapped underneath it
    parts = objects(bob.repo, oid)
    later, _ = request(bob, genesis)
    other = objects(bob.repo, later)
    rejected(check(oid, {**parts, "join_json": other["join_json"]}, genesis), "blob_oid_mismatch")
    rejected(check(oid, {**parts, "raw_tree": other["raw_tree"]}, genesis), "tree_oid_mismatch")
    rejected(check(oid, {**parts, "raw_commit": other["raw_commit"]}, genesis), "commit_oid_mismatch")
    rejected(check(later, parts, genesis), "commit_oid_mismatch")
    tampered = parts["raw_commit"].replace(b"join: bob/win", b"join: bob/WIN")
    rejected(check(oid, {**parts, "raw_commit": tampered}, genesis), "commit_oid_mismatch")
    # ...not even when the attacker recomputes the commit id for the modified commit
    forged_oid = hashlib.sha1(b"commit %d\x00" % len(tampered) + tampered).hexdigest()
    rejected(check(forged_oid, {**parts, "raw_commit": tampered}, genesis), "commit_signature_invalid")
    rejected(check("xyz", parts, genesis), "commit_oid_invalid")


def test_commit_shape_is_enforced_on_raw_objects(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    data = js.serialize_join_payload(payload)
    parts = objects(bob.repo, oid)

    def raw(repo, commit):
        tree = git(repo, "rev-parse", f"{commit}^{{tree}}")
        got = pl.cat_objects(repo, [commit, tree])
        return {"raw_commit": got[commit][1], "raw_tree": got[tree][1], "join_json": data}

    child = commit_tree(bob, {"join.json": data}, key=bob.key, parent=oid)
    rejected(check(child, raw(bob.repo, child), genesis), "commit_has_parents")
    for files in (
        {"join.json": data, "README.md": b"hi"},
        {"join.json": data, "join.json.bak": data},
        {"JOIN.json": data},
        {"join/join.json": data},
        {"a": data},
    ):
        bad = commit_tree(bob, files, key=bob.key)
        rejected(check(bad, raw(bob.repo, bad), genesis), "tree_invalid")
        with pytest.raises(pl.GitSyncError) as exc:
            js.read_join_objects(bob.repo, bad)
        assert exc.value.code == "tree_invalid"
    # executable bit, symlink: any mode but 100644
    blob = git(bob.repo, "rev-parse", f"{oid}:join.json")
    for mode in ("100755", "120000"):
        tree = (
            subprocess.run(
                ["git", "-C", str(bob.repo), "mktree"],
                input=f"{mode} blob {blob}\tjoin.json\n".encode(),
                capture_output=True,
                check=True,
            )
            .stdout.decode()
            .strip()
        )
        bad = pl._create_commit(
            bob.repo, tree, None, "join\n", name="bob", email="q@example.invalid", when=None, signing_key_path=bob.key
        )
        rejected(check(bad, raw(bob.repo, bad), genesis), "tree_invalid")
    # size limits apply to the raw objects
    big = parts["raw_commit"] + b"x" * (js.MAX_JOIN_COMMIT_BYTES - len(parts["raw_commit"]) + 1)
    rejected(check(oid, {**parts, "raw_commit": big}, genesis), "commit_too_large")
    rejected(check(oid, {**parts, "join_json": b" " * (js.MAX_JOIN_JSON_BYTES + 1)}, genesis), "join_too_large")
    padded = commit_tree(bob, {"join.json": data}, key=bob.key, message="join\n" + "x" * js.MAX_JOIN_COMMIT_BYTES)
    with pytest.raises(pl.GitSyncError) as exc:
        js.read_join_objects(bob.repo, padded)
    assert exc.value.code == "commit_too_large"
    huge = commit_tree(bob, {"join.json": b"{" + b" " * js.MAX_JOIN_JSON_BYTES + b"}"}, key=bob.key)
    with pytest.raises(pl.GitSyncError) as exc:
        js.read_join_objects(bob.repo, huge)
    assert exc.value.code == "join_too_large"
    assert alice.repo != bob.repo


# -------------------------------------------------------------------------------------------------- offline bundle


def test_offline_bundle_round_trip_verifies_both_signatures(team, tmp_path):
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    bundle = js.export_join_bundle(bob.repo, oid)
    assert set(bundle) == {
        "schema_version", "kind", "uid", "did", "commit_oid", "commit", "tree", "join_json", "fingerprint", "fingerprint_short",
    }  # fmt: skip
    assert (bundle["kind"], bundle["uid"], bundle["did"], bundle["commit_oid"]) == ("join_bundle", "bob", "win", oid)
    assert base64.b64decode(bundle["commit"]) == pl.read_raw_commit(bob.repo, oid)
    assert json.loads(bundle["join_json"]) == payload
    assert bundle["fingerprint_short"] == signing.public_key_short_fingerprint(bob.public_key)

    # bob has no push permission: the file travels by other means and alice verifies it without bob's repository
    path = tmp_path / js.JOIN_BUNDLE_FILENAME
    assert path.name == ".team-git-join.json"
    path.write_bytes(js.dump_join_bundle(bundle))
    for source in (path.read_bytes(), path.read_text(encoding="utf-8"), json.loads(path.read_bytes())):
        result = js.verify_join_bundle(source, expected_genesis_oid=main_genesis_oid(alice.repo, genesis))
        assert (result.ok, result.state) == (True, "valid"), result
        assert result.payload == payload and result.fingerprint == signing.public_key_fingerprint(bob.public_key)
        assert signing.fingerprints_match(result.fingerprint_short, bob.public_key)
    late = datetime.now(UTC) + timedelta(days=8)
    assert js.verify_join_bundle(bundle, expected_genesis_oid=genesis, now=late).state == "expired"
    rejected(js.verify_join_bundle(bundle, expected_genesis_oid="2e" * 20), "repo_binding_mismatch")


def test_offline_bundle_without_a_signed_commit_is_never_accepted(team):
    (alice, bob), genesis = team[0].members, team[1]
    oid, payload = request(bob, genesis)
    bundle = js.export_join_bundle(bob.repo, oid)

    def verify(data):
        return js.verify_join_bundle(data, expected_genesis_oid=genesis)

    # a bare join.json, however valid its own signature is
    assert validate(payload, did="win", genesis=genesis, now=None).ok
    rejected(verify(payload), "bundle_commit_missing")
    rejected(verify(js.serialize_join_payload(payload)), "bundle_commit_missing")
    rejected(verify({"join_json": bundle["join_json"]}), "bundle_commit_missing")
    for missing in ("commit", "tree", "commit_oid"):
        rejected(verify({k: v for k, v in bundle.items() if k != missing}), "bundle_commit_missing")
    rejected(verify({**bundle, "commit": ""}), "bundle_commit_missing")
    rejected(verify({**bundle, "tree": ""}), "bundle_commit_missing")
    rejected(verify({k: v for k, v in bundle.items() if k != "join_json"}), "missing_field")

    # a commit that is not the signed commit of this join.json
    stolen = commit_tree(alice, {"join.json": bundle["join_json"].encode()}, key=alice.key)
    forged = js.export_join_bundle(alice.repo, stolen)
    rejected(verify(forged), "commit_signature_invalid")
    unsigned = commit_tree(alice, {"join.json": bundle["join_json"].encode()})
    rejected(verify(js.export_join_bundle(alice.repo, unsigned)), "commit_signature_invalid")

    # any change to the carried bytes breaks the recomputed object ids
    other = js.export_join_bundle(bob.repo, request(bob, genesis)[0])
    rejected(verify({**bundle, "join_json": other["join_json"]}), "blob_oid_mismatch")
    rejected(verify({**bundle, "join_json": bundle["join_json"] + " "}), "blob_oid_mismatch")
    rejected(verify({**bundle, "tree": other["tree"]}), "tree_oid_mismatch")
    rejected(verify({**bundle, "commit": other["commit"]}), "commit_oid_mismatch")
    rejected(verify({**bundle, "commit_oid": other["commit_oid"]}), "commit_oid_mismatch")
    rejected(verify({**bundle, "commit_oid": "HEAD"}), "commit_oid_invalid")
    # the bundle's own uid/did must repeat the signed ones; the displayed fingerprints are never what is trusted
    rejected(verify({**bundle, "uid": "alice"}), "identity_mismatch")
    rejected(verify({**bundle, "did": "../x"}), "invalid_id")
    lying = {**bundle, "fingerprint": "SHA256:" + "A" * 43, "fingerprint_short": "0000-0000-0000-0000-0000"}
    rejected(verify(lying), "bundle_fingerprint_mismatch")  # v1.4 hardening: a file that shows another key is refused
    assert verify(bundle).fingerprint == signing.public_key_fingerprint(bob.public_key)

    rejected(verify({**bundle, "role": "admin"}), "forbidden_field")
    rejected(verify({**bundle, "admin": True}), "forbidden_field")
    rejected(verify({**bundle, "comment": "urgent"}), "unknown_field")
    rejected(verify({**bundle, "schema_version": True}), "schema_unsupported")
    rejected(verify({**bundle, "schema_version": 2}), "schema_unsupported")
    rejected(verify({**bundle, "kind": "bundle"}), "kind_invalid")
    rejected(verify({**bundle, "commit": "not base64!"}), "bundle_invalid")
    rejected(verify({**bundle, "tree": 5}), "bundle_invalid")
    rejected(verify(b"[1, 2]"), "bundle_invalid")
    rejected(verify(b"{broken"), "bundle_invalid")
    rejected(verify(b" " * (js.MAX_JOIN_BUNDLE_BYTES + 1)), "bundle_too_large")
    rejected(verify(None), "bundle_invalid")  # type: ignore[arg-type]

    with pytest.raises(pl.GitSyncError):
        js.export_join_bundle(bob.repo, "0" * 40)
    with pytest.raises(pl.GitSyncError):
        js.export_join_bundle(alice.repo, genesis)  # main's TEAM.toml commit is not a join request


def test_bundle_with_forged_role_in_join_json_is_refused(team):
    (_, bob), genesis = team[0].members, team[1]
    _, payload = request(bob, genesis)
    forged = resign({**payload, "role": "admin"}, bob.key)
    oid = commit_tree(bob, {"join.json": js.serialize_join_payload(forged)}, key=bob.key)
    # exporting only reads the request; the admin's verification is what refuses it
    rejected(
        js.verify_join_bundle(js.export_join_bundle(bob.repo, oid), expected_genesis_oid=genesis), "forbidden_field"
    )


# ------------------------------------------------------------------------------------------- verify.py additions


def test_main_genesis_is_the_first_commit_with_team_toml_even_after_a_readme(git_team):
    alice, bob = git_team.members
    readme = commit_tree(alice, {"README.md": b"# team\n"})
    git(alice.repo, "update-ref", "refs/heads/main", readme)
    assert main_genesis_oid(alice.repo, readme) is None and first_main_signers(alice.repo, readme) == []

    admin = TeamMemberDevice("alice", "mac", "alice-mac", alice.public_key, role="admin")
    registry = TeamRegistry(members=[admin])
    genesis = pl.init_or_update_team_toml(alice.repo, registry, signing_key_path=alice.key)
    assert pl.commit_parents(pl.read_raw_commit(alice.repo, genesis)) == [readme]
    registry.members.append(TeamMemberDevice("bob", "win", "bob-win", bob.public_key))
    second = pl.init_or_update_team_toml(alice.repo, registry, signing_key_path=alice.key)
    tips = [genesis, second]
    for i in range(4):  # a longer chain: the genesis stays where it is
        registry.forbidden_terms = [f"term-{i}"]
        tips.append(pl.init_or_update_team_toml(alice.repo, registry, signing_key_path=alice.key))
    assert len(set(tips)) == len(tips)
    assert verify_main_chain(alice.repo, candidate_oid=tips[-1], trusted_tip_oid=None)["ok"]
    for tip in tips:
        assert main_genesis_oid(alice.repo, tip) == genesis
        assert first_main_signers(alice.repo, tip) == [admin]
    assert main_genesis_oid(alice.repo, "refs/heads/main") == genesis
    assert main_genesis_oid(alice.repo, "0" * 40) is None
    assert main_genesis_oid(alice.repo / "missing", genesis) is None


def test_first_main_signers_names_who_really_signed_the_genesis(git_team):
    alice, bob = git_team.members
    a = TeamMemberDevice("alice", "mac", "alice-mac", alice.public_key, role="admin")
    b = TeamMemberDevice("bob", "win", "bob-win", bob.public_key, role="admin")
    # two admins are listed, only alice signed: bob is not somebody a newcomer was shown to trust
    tip = pl.init_or_update_team_toml(alice.repo, TeamRegistry(members=[a, b]), signing_key_path=alice.key)
    assert first_main_signers(alice.repo, tip) == [a]
    fingerprints = [signing.public_key_short_fingerprint(m.public_key) for m in first_main_signers(alice.repo, tip)]
    assert signing.fingerprints_match(fingerprints[0], alice.public_key)
    assert not signing.fingerprints_match(fingerprints[0], bob.public_key)

    # signed by a key the genesis TEAM.toml does not list as admin: nobody
    member_only = TeamRegistry(members=[a, TeamMemberDevice("bob", "win", "bob-win", bob.public_key)])
    forged = pl.init_or_update_team_toml(bob.repo, member_only, signing_key_path=bob.key)
    assert first_main_signers(bob.repo, forged) == []
    assert not verify_main_chain(bob.repo, candidate_oid=forged, trusted_tip_oid=None)["ok"]


def test_explicit_active_admins_never_falls_back_to_everybody():
    key = "ssh-ed25519 AAAA"
    admin = TeamMemberDevice("alice", "mac", "a", key, role="admin")
    gone = TeamMemberDevice("carol", "desk", "c", key, role="admin", revoked=True)
    member = TeamMemberDevice("bob", "win", "b", key)
    assert explicit_active_admins(TeamRegistry(members=[admin, gone, member])) == [admin]
    assert explicit_active_admins(TeamRegistry(members=[gone, member])) == []
    assert explicit_active_admins(TeamRegistry()) == []
    legacy = TeamRegistry(members=[member, TeamMemberDevice("dan", "pc", "d", key)])
    assert explicit_active_admins(legacy) == []  # no admin was ever named...
    assert active_admins(legacy) == legacy.members  # ...which old histories still read as "everybody"
