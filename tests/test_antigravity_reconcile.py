"""Antigravity seen twice (native store and T3 ACP projection): weak bindings, content evidence, store isolation."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest
from fixtures import stamp
from fixtures_antigravity import AntigravityStore, cid, leaked, qa, uris

from team_git import reconcile
from team_git.adapters.antigravity import AntigravityAdapter
from team_git.adapters.t3 import T3ProjectionAdapter
from team_git.models import DiscoveryScope, RawEvent, RawStream, SourceBatch, SourceRef
from team_git.reconcile import MIN_WEAK_TURNS, reconcile_batches
from team_git.state import StateDB

SECRET = b"local-only-qa-alignment-material"
NATIVE = cid(1)
STORE = "a" * 16


def merge(db, *batches):
    return reconcile_batches(list(batches), state=db, conversation_id=db.create_conversation(), hmac_secret=SECRET)


@pytest.fixture
def state(team_home):
    with StateDB(team_home / "state.sqlite") as db:
        yield db


def synthetic(adapter, numbers, *, binding=None, store=STORE, item_ids=False):
    """Hand-built batch: ``numbers`` are the question/answer turns it holds."""
    root = "local-thread" if adapter == "t3" else "main"
    native_id = "local-thread" if adapter == "t3" else NATIVE
    ref = SourceRef(adapter, "local", "t3-store" if adapter == "t3" else store, native_id)
    batch = SourceBatch(ref, streams=[RawStream(root, "main")], surface=adapter)
    if adapter == "t3":
        batch.provider_bindings = [
            dict(kind="provider_thread", driver="antigravity", native_id=NATIVE, **(binding or {}))
        ]
    for position, n in enumerate(numbers, 1):
        for role, text in [("user_message", f"question {n}"), ("assistant_final", f"answer {n}")]:
            batch.events.append(
                RawEvent(
                    f"{adapter}-{position}-{role}",
                    root,
                    len(batch.events),
                    role,
                    turn_key=f"{adapter}-{position}",
                    text=text,
                    provider_item_id=f"item-{n}-{role}" if item_ids else None,
                    created_at=stamp(position),
                )
            )
    return batch


def test_harness_is_registered():
    assert reconcile._HARNESS["antigravity"] == "antigravity" and MIN_WEAK_TURNS == 2


@pytest.mark.parametrize(
    ("binding", "t3_turns", "native_turns", "expected"),
    [
        # no verified store: the id alone proves nothing, two consecutive equal turns are required
        ({"strength": "weak"}, [1, 2], [1, 2], "merged"),
        ({"strength": "weak"}, [1], [1], "held"),
        ({"strength": "weak"}, [1, 2], [3, 4], "held"),
        ({"strength": "weak"}, [1, 2, 1, 2], [1, 2], "held"),  # the run matches at two positions
        ({"strength": "weak"}, [1, 2], [2, 1], "held"),  # not monotonic
        # a projection that calls an unverified binding strong is not believed
        ({"strength": "strong"}, [1], [1], "held"),
        ({}, [1], [1], "held"),
        ({"strength": "strong"}, [1, 2], [1, 2], "merged"),
        # the store alone is not enough either: the environment must be verified as well
        ({"strength": "strong", "store_id": STORE}, [1], [1], "held"),
        ({"strength": "strong", "store_id": STORE, "native_environment": "remote"}, [1], [1], "held"),
        # verified (environment, store_id): a real binding
        ({"strength": "strong", "store_id": STORE, "native_environment": "local"}, [1], [1], "merged"),
        ({"strength": "weak", "store_id": STORE, "native_environment": "local"}, [1], [1], "held"),
        # the binding names another store: never merged, whatever the content says
        ({"strength": "strong", "store_id": "b" * 16, "native_environment": "local"}, [1, 2], [1, 2], "held"),
        ({"strength": "weak", "native_store_id": "b" * 16}, [1, 2], [1, 2], "held"),
    ],
)
def test_binding_strength(state, binding, t3_turns, native_turns, expected):
    result = merge(state, synthetic("t3", t3_turns, binding=binding), synthetic("antigravity", native_turns))
    assert result["status"] == expected, result["reason"]
    if expected == "merged":
        assert [e.text for e in result["events"]] == [
            text for n in t3_turns for text in (f"question {n}", f"answer {n}")
        ]
        assert result["surfaces"] == ["t3", "antigravity"]
    else:
        assert not result["events"] and not result["streams"]


def test_matching_ids_do_not_replace_content_evidence(state):
    t3 = synthetic("t3", [1], binding={"strength": "weak"}, item_ids=True)
    native = synthetic("antigravity", [1], item_ids=True)
    assert merge(state, t3, native)["status"] == "held"
    # the same pair for a harness with ordinary bindings is accepted by id
    codex = replace(native, ref=replace(native.ref, adapter="codex"))
    t3.provider_bindings[0]["driver"] = "codex"
    assert merge(state, t3, codex)["status"] == "merged"


def test_alignment_never_becomes_a_standing_binding(state):
    conversation = state.create_conversation()

    def again(*batches):
        return reconcile_batches(list(batches), state=state, conversation_id=conversation, hmac_secret=SECRET)

    binding = {"strength": "weak"}
    first = again(synthetic("t3", [1, 2], binding=binding), synthetic("antigravity", [1, 2]))
    assert first["status"] == "merged"
    ids = [e.event_id for e in first["events"]]
    # the aliases recorded above must not vouch for a later, thinner observation
    assert again(synthetic("t3", [1, 2], binding=binding), synthetic("antigravity", [1]))["status"] == "held"
    repeat = again(synthetic("t3", [1, 2], binding=binding), synthetic("antigravity", [1, 2]))
    assert repeat["status"] == "merged" and [e.event_id for e in repeat["events"]] == ids


@pytest.mark.parametrize("field", ["store_id", "environment"])
def test_two_stores_are_never_merged(state, field):
    a = synthetic("antigravity", [1, 2])
    same_id = replace(a, ref=replace(a.ref, **{field: "other"}))
    assert merge(state, a, same_id)["status"] == "held"
    other_id = replace(a, ref=replace(a.ref, native_id=cid(2), **{field: "other"}))
    result = merge(state, a, other_id)
    assert result["status"] == "held" and "different stores" in result["reason"]
    # one store read twice is still one conversation
    assert merge(state, a, replace(a, ref=replace(a.ref)))["status"] == "merged"


# ---------------------------------------------------------------------------
# Real adapters on both sides
# ---------------------------------------------------------------------------


@pytest.fixture
def acp(sandbox: Path) -> AntigravityStore:
    """The store T3 runs Antigravity in; it has no ``conversation_parents`` table."""
    root = sandbox / ".t3" / "userdata" / "providers" / "antigravity" / "instance-1" / "antigravity-acp"
    return AntigravityStore(root, parents=False)


def project(t3_store, numbers, *, strength="strong"):
    t3_store.thread("local-thread", driver="antigravity")
    pid = t3_store.provider("local-thread", NATIVE, driver="antigravity", strength=strength)
    for n in numbers:
        t3_store.qa("local-thread", n, f"question {n}", f"answer {n}", provider_id=pid)


def native_batch(sandbox, acp, workspace, numbers):
    acp.conversation(NATIVE, uris(workspace), title="acp session")
    acp.transcript(NATIVE, [r for i, n in enumerate(numbers) for r in qa(2 * i, f"question {n}", f"answer {n}")])
    adapter = AntigravityAdapter(roots=[], include_t3_acp=True, t3_data_dir=sandbox / ".t3" / "userdata")
    (ref,) = adapter.discover(DiscoveryScope())
    assert ref.surface == "antigravity_acp"
    return adapter.read_delta(ref, None)


def read_t3(t3_store, **kwargs):
    adapter = T3ProjectionAdapter(t3_store.root, **kwargs)
    return adapter.read_delta(adapter.ref_for_thread("local-thread"), None)


def bindings(batch):
    return [b for b in batch.provider_bindings if b.get("kind") == "provider_thread"]


def test_t3_tags_unverified_antigravity_bindings_weak(sandbox, t3_store, acp, workspace):
    project(t3_store, [1, 2])  # the projection itself claims "strong"
    (binding,) = bindings(read_t3(t3_store))
    assert binding["native_adapter"] == "antigravity" and binding["native_id"] == NATIVE
    assert binding["strength"] == "weak" and binding["store_id"] is None and binding["store_verified"] is False
    assert binding["native_environment"] is None
    assert T3ProjectionAdapter(t3_store.root).native_bindings("local-thread")[0]["strength"] == "weak"

    native = native_batch(sandbox, acp, workspace, [1, 2])
    (verified,) = bindings(read_t3(t3_store, native_roots={"antigravity": acp.root}))
    assert verified["strength"] == "strong" and verified["store_verified"] is True
    assert verified["store_id"] == native.ref.store_id and verified["native_environment"] == native.ref.environment


def test_other_drivers_keep_their_recorded_strength(t3_store):
    t3_store.thread("local-thread", driver="codex")
    t3_store.provider("local-thread", "native-session", driver="codex", strength="strong")
    (binding,) = bindings(read_t3(t3_store))
    assert binding["native_adapter"] == "codex" and binding["strength"] == "strong" and binding["store_id"] is None


@pytest.mark.parametrize(("numbers", "expected"), [([1, 2], "merged"), ([1], "held")])
def test_dual_capture_needs_two_turns_without_a_verified_store(
    sandbox, t3_store, acp, workspace, state, numbers, expected
):
    project(t3_store, numbers)
    native = native_batch(sandbox, acp, workspace, numbers)
    result = merge(state, read_t3(t3_store), native)
    assert result["status"] == expected, result["reason"]
    if expected == "merged":
        # one conversation, each message once
        assert [e.text for e in result["events"]] == [t for n in numbers for t in (f"question {n}", f"answer {n}")]
        assert len([s for s in result["streams"] if s.kind == "main"]) == 1
        assert set(result["surfaces"]) == {"t3", "antigravity_acp"} and not leaked(result)
    else:
        assert not result["events"]


def test_dual_capture_with_a_verified_store_is_bound(sandbox, t3_store, acp, workspace, state):
    project(t3_store, [1])
    native = native_batch(sandbox, acp, workspace, [1])
    result = merge(state, read_t3(t3_store, native_roots={"antigravity": acp.root}), native)
    assert result["status"] == "merged", result["reason"]
    assert [e.text for e in result["events"]] == ["question 1", "answer 1"]


def test_a_binding_to_another_store_is_held(sandbox, t3_store, acp, workspace, state):
    project(t3_store, [1, 2])
    native = native_batch(sandbox, acp, workspace, [1, 2])
    elsewhere = AntigravityStore(sandbox / ".gemini" / "antigravity")
    result = merge(state, read_t3(t3_store, native_roots={"antigravity": elsewhere.root}), native)
    assert result["status"] == "held" and "another configuration root" in result["reason"]
