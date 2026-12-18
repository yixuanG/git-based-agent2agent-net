# Changelog

All notable changes to `team-git` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.4.0] - 2026-12-18

First public open-source release under the **Apache License, Version 2.0**.

### Added

- **First-class Antigravity adapter (`antigravity`)**:
  - Multi-root discovery across Antigravity App (`~/.gemini/antigravity/`), CLI (`~/.gemini/antigravity-cli/`), and IDE (`~/.gemini/antigravity-ide/`), configurable via `ANTIGRAVITY_ROOTS` or `antigravity_roots`, plus opt-in T3 ACP support (`antigravity_include_t3_acp = true` only when `t3` is also enabled).
  - Strict per-root `store_id` isolation, hardened read-only SQLite probing (zero `-wal`/`-shm` creation; refuses unreadable pending WALs without falling back to `immutable=1`), workspace URI validation across all roots, and cycle-safe subagent lineage.
  - Hard stripping of `PLANNER_RESPONSE.thinking` reasoning fields and raw `GENERIC.content` stdout before constructing `RawEvent`.
  - Managed artifact allowlist under `<antigravity_root>/brain/<cid>/` (excluding `.system_generated/` and `scratch/`) while preserving `.gemini` in `BLACKLIST_DIRS` for workspace files.
  - Weak-binding reconciliation guard against T3 ACP requiring unique monotonic HMAC alignment over `>= 2` complete turns.
- **Cryptographic `team-git join` & `team-git members` protocol**:
  - Dual-signed self-service join requests pushed to isolated `refs/heads/join/<uid>/<did>` (never fetched or indexed by normal `sync`).
  - Explicit Trust-On-First-Use (`--trust-admin <fp>` or interactive confirmation) and dual fingerprints (`SHA256:...` + Crockford Base32 `fingerprint_short` `XXXX-XXXX-XXXX-XXXX-XXXX`).
  - Admin workflow: `members invite`, `members list`, `members pending`, `members approve` (atomic CAS push to `main` + CAS cleanup of join ref), `members reject`, `members add --from <file|->` (offline `.team-git-join.json` fallback), and `members revoke`.
  - Strict refusal of in-place key rotation on the same `(uid, did)` (`device_key_conflict`) and revoked device reuse (`device_revoked`).
- **60-second isolated sandbox demo (`team-git demo`)**:
  - Exercises bootstrap, `join --trust-admin`, `members approve`, synthetic Claude Code discovery, one-shot `triage approve`, `sync --pull`, `feed`, `read`, and `fork --relay` inside an isolated `~/team-git-demo-<hex>/` directory with automatic cleanup (`--keep`, `--dir`, `--clean`).
- **Historical discovery & safer triage**:
  - `discover --include-history` (`--project`, `--source`, `--since`, `--limit`) with per-project `enabled_at` filtering, historical scope enforcement (`history_scope_required`), refusal of `--follow` on historical sessions (`history_follow_refused`), and `triage dismiss --history`.
- **Static HTML inbox (`team-git feed --html`)**:
  - Generates an offline, script-free, strict-CSP inbox at `~/TeamShare/exports/inbox/index.html` with atomic directory replacement and automatic exclusion of withdrawn shares.
- **Upgraded diagnostics, scheduling & CLI UX**:
  - `doctor` adds `can_read`, `can_publish`, `blockers`, `--exit-code`, a live `gitleaks` canary capability probe, and privacy-safe `doctor --dump-schema [--source <kind>]`.
  - Global `--debug` flag writing structured diagnostic events (no conversation content or secrets) to `0600` daily logs; with `--json` the events go to `stderr` as JSON lines instead (no log file; `stdout` stays exactly one `ResponseEnvelope`).
  - Global `--include-t3` flag: explicit per-command opt-in to read `~/.t3` while no project enables `t3`. Without it any T3 lookup (`thread:<id>`, `--thread`, `thread-status`, conversations carrying a T3 thread) returns `t3_not_enabled` before touching `~/.t3`. The T3 extension always passes it; MCP tools never do.
  - Linux `systemd --user` support in `team-git schedule --platform linux`.
  - Full human-readable CLI formatters (removing the 400-character truncation) and `NEXT_STEPS.md` generated in fork directories.
- **Open-source documentation, CI & release infrastructure**:
  - Public documentation suite ([docs/quickstart.md](docs/quickstart.md), [docs/team-setup.md](docs/team-setup.md), [docs/security-model.md](docs/security-model.md), [docs/compatibility.md](docs/compatibility.md), [docs/cli.md](docs/cli.md), [docs/mcp.md](docs/mcp.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md)).
  - 4-shard pytest CI workflow, Node 22 optional T3 plugin tests, 3-OS wheel smoke matrix (`ubuntu`, `macos`, `windows`), `ci/verify_public_tree.py`, `ci/verify_test_partition.py`, `ci/verify_wheel.py`, and PyPI Trusted Publishing release workflow.

### Changed

- **License**: Relicensed to Apache-2.0 (`LICENSE` + `NOTICE`) for the clean-room public release.
- **Explicit source opt-in**: `team-git register` now requires explicit `--source` selection (or interactive confirmation on a TTY); `t3` is no longer enabled by default and `~/.t3` is never accessed when `t3` is disabled.
- **One-shot triage approval default**: `team-git triage approve` now defaults to single-shot publishing (`manual` mode) with split one-shot vs continuous authorization in `scope.py`; pass `--follow` to opt into continuous following.
- **Fail-loud remote push errors**: Remote-mutating commands (`init --bootstrap`, `join`, `members approve`, `members reject`, `member`, `revoke-member`) now return `status = "error"` and exit code `1` whenever the remote push fails.
- **English defaults & optional T3 positioning**: Public CLI output, static exports, docs, and `t3x-team-share/` fallback locale default to English; `t3x-team-share/` is clearly labeled as an optional experimental integration (`API v6`).
- **English bundle text**: Generated bundle content (transcript and handoff headings, role labels, synthetic adapter notices such as `[context compacted]` and the `apply_patch` file-count suffix) is English. This changes the content fingerprint of a bundle once: a conversation that was already shared gets one extra revision on its next publish. Chinese search tokenization and the `t3x-team-share/` `zh` locale are unchanged.

### Compatibility

- Preserves `~/.team-git/` layout, `config.toml` / `TEAM.toml` / `RevisionManifest` `schema_version = 1`, `state.sqlite` `STATE_SCHEMA_VERSION = 2` (additive upgrade from v1.3.1), `ResponseEnvelope` 5-key JSON contract, CLI exit codes (`0`/`1`/`2`), and legacy `member` / `revoke-member` command aliases.
