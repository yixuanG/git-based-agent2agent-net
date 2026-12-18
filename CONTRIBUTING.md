# Contributing to `team-git`

Thank you for your interest in contributing to `team-git`! Contributions are accepted under the **Apache License, Version 2.0** (see [LICENSE](LICENSE) Section 5 and [NOTICE](NOTICE)).

## Prerequisites

- **Python**: `>= 3.12`
- **`uv`**: recommended for dependency management (`https://docs.astral.sh/uv/`)
- **`git`**: `>= 2.38`
- **`gitleaks`**: `>= 8.19.0` (verified CI baseline `v8.30.1`) on `PATH`
- **Node.js**: `>= 22` (only needed to run tests for the optional `t3x-team-share/` extension)

## Local Development Setup

```bash
git clone https://github.com/yixuanG/git-based-agent2agent-net.git
cd git-based-agent2agent-net

uv sync --dev
uv run team-git --version
```

## Running Verification Checks Locally

Run the same checks executed by CI before opening a pull request:

```bash
# 1. Lint & format check (Ruff)
uv run ruff check src tests ci
uv run ruff format --check src tests ci

# 2. Public tree hygiene, relative Markdown links, and 4-file version sync
uv run python ci/verify_public_tree.py

# 3. Verify 4-shard test partitioning (every non-opt-in test file assigned once)
uv run python ci/verify_test_partition.py --strict

# 4. Full Python test suite (parallel via pytest-xdist)
uv run pytest -n auto

# 5. Optional T3 extension unit tests (Node 22+)
node --test tests/test_t3x_plugin.mjs

# 6. Secret scan over the repository tree
gitleaks dir --no-banner --redact --ignore-gitleaks-allow .
```

To run a single CI shard locally (matching [ci/test-shards.toml](ci/test-shards.toml)):

```bash
uv run pytest -n auto $(uv run python ci/verify_test_partition.py --files S1)
```

To verify wheel packaging outside the source checkout:

```bash
uv build --wheel --out-dir dist
uv venv /tmp/team-git-wheel-test --python 3.12
uv pip install --python /tmp/team-git-wheel-test/bin/python dist/*.whl
(cd /tmp && /tmp/team-git-wheel-test/bin/python "$OLDPWD/ci/verify_wheel.py" --require-installed-wheel)
rm -rf /tmp/team-git-wheel-test
```

## Adding New Tests

Every new `tests/test_*.py` file MUST be assigned to exactly one shard (`S1`, `S2`, `S3`, or `S4`) in [ci/test-shards.toml](ci/test-shards.toml):

- **S1**: Adapters (`claude_code`, `codex`, `antigravity`, `t3`), `scope`, `reconcile`
- **S2**: Security (`paths`, `redact`, `signing`, `join_signing`, `gate`) and `git_sync` (`plumbing`, `verify`, `join`)
- **S3**: `service`, `state`, crash/race, thread locks, offline discard, deleted refs, regressions
- **S4**: `cli`, `mcp`, `export_static`, `feed --html`, `scheduler`, `demo`, end-to-end wheel tests

Run `uv run python ci/verify_test_partition.py --strict` to confirm there are no unassigned or duplicated files.

## Non-Negotiable Architectural Invariants

All changes must preserve these invariants:

1. **Zero server / local-first**: No resident HTTP viewer, no cloud relay, no telemetry.
2. **Models never publish**: `actor="mcp"` may only produce `queued` or `held` (`mcp_requires_user_approval`) and can never bypass confirmation, approve triage/joins, or authorize binaries/gaps.
3. **Mandatory fail-closed `gitleaks`**: Never add a `--skip-gitleaks` flag or downgrade a missing/failing scanner to a warning for publishing.
4. **Frozen external wire compatibility**:
   - `ResponseEnvelope` retains its exact 5 top-level keys (`status`, `data`, `error_code`, `retryable`, `request_id`) and existing `EnvelopeStatus` values.
   - CLI exit codes remain strictly `0` (ok/published/queued/prepared/launched), `1` (error), `2` (held).
   - `config.toml`, `TEAM.toml`, and `RevisionManifest` remain `schema_version = 1`; `state.sqlite` remains `STATE_SCHEMA_VERSION = 2` (additive columns only; `thread-status` remains strictly read-only).
5. **T3 Code stays strictly optional**: When `t3` is not enabled on any registered project, `team-git` must perform zero filesystem calls (`stat`, `glob`, traversal, SQLite opens) under `~/.t3`.
6. **No in-place key rotation on same `(uid, did)`**: Rotating a device key requires revoking the old `did` and onboarding a new `did` so historical commits remain verifiable.
7. **Version sync**: Any version bump must keep `pyproject.toml`, `src/team_git/__init__.py`, `t3x-team-share/plugin.json`, and `t3x-team-share/server.mjs` identical.

## Pull Request Checklist

- [ ] Tests cover new behavior and security edge cases (use synthetic fixtures only — never real transcripts, personal paths, or live keys).
- [ ] New test files are registered in [ci/test-shards.toml](ci/test-shards.toml).
- [ ] `ruff check`, `ruff format --check`, `ci/verify_public_tree.py`, `ci/verify_test_partition.py --strict`, `pytest -n auto`, and `node --test tests/test_t3x_plugin.mjs` all pass.
- [ ] Documentation under `docs/` and [docs/cli.md](docs/cli.md) is updated if CLI flags, config keys, or error codes changed.
- [ ] No security vulnerability details are disclosed publicly (see [SECURITY.md](SECURITY.md)).
