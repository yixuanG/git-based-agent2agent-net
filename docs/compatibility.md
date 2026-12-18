# Compatibility & Diagnostics

## Operating System Capability Matrix

`team-git` requires **Python >= 3.12**, **Git >= 2.38**, and **`gitleaks` >= 8.19.0** (verified baseline `v8.30.1`).

| Capability | macOS | Linux | Windows |
|---|---|---|---|
| CLI (`team-git`) & `--json` envelope | Full | Full | Full |
| MCP stdio server (`team-git mcp`) | Full | Full | Full |
| 6-layer gate + `gitleaks dir` canary probe | Full | Full | Full |
| Ed25519 signing & SSHSIG verification | Full | Full | Full |
| Symlink / Reparse-point blocking (`O_NOFOLLOW`) | Full (symlinks) | Full (symlinks) | Full (symlinks + NTFS reparse points) |
| Case & Unicode collision protection | Full (NFC/NFD + case-insensitive) | Full | Full (NFC/NFD + reserved names + ADS) |
| `team-git join` & `members approve` / offline `.team-git-join.json` | Full | Full | Full |
| `team-git demo` 60-second sandbox | Full | Full | Full |
| `fork --dev` (worktree) & `fork --relay` | Full | Full | Full |
| Static export (`export`) & inbox (`feed --html`) | Full | Full | Full |
| Background catch-up (`team-git schedule`) | `launchd` (`~/Library/LaunchAgents/`) | `systemd --user` (unit + timer) | Task Scheduler (`schtasks` XML, standard user) |
| Optional live read-only OS sandbox smoke (`TEAM_GIT_LIVE_SMOKE=1`) | `sandbox-exec` | Not applicable | Not applicable |

## AI Harness Compatibility Baseline

### First-Class Harnesses

| Harness | `--source` ID | Supported Surfaces | Default Local Roots | Env Override | Notes |
|---|---|---|---|---|---|
| **Claude Code** | `claude_code` | CLI, Desktop (Code), VS Code / JetBrains IDE | `~/.claude` (+ OS Claude Desktop support dir) | `CLAUDE_CONFIG_DIR` | Reads `<root>/projects/<encoded-cwd>/<sid>.jsonl`; reconciles CLI, Desktop, and IDE events into one conversation with subagent streams. |
| **Codex** | `codex` | CLI, Desktop, IDE | `~/.codex` | `CODEX_HOME` | Reads `sessions/**/rollout-*.jsonl[.zst]`, `archived_sessions/`, `state_5.sqlite` (strictly read-only), and degraded `thread_history_1.sqlite` fallback. Filters Guardian review threads and refuses `~/Documents/Codex/<date>` auto-dirs. |
| **Antigravity** | `antigravity` | App, CLI, IDE (plus opt-in T3 ACP) | `~/.gemini/antigravity/`, `~/.gemini/antigravity-cli/`, `~/.gemini/antigravity-ide/` | `ANTIGRAVITY_ROOTS` (`os.pathsep`-separated) | Strict per-root `store_id` isolation (distinct roots never auto-merge). Hardened read-only SQLite probing on `conversation_summaries.db` (zero `-wal`/`-shm` creation; refuses unreadable pending WALs). Hard-strips `PLANNER_RESPONSE.thinking` and `GENERIC.content`. Prefers `transcript_full.jsonl` (`complete`), falls back to `transcript.jsonl` (`partial`), holds missing transcripts (`source_gap`). Managed artifacts allowlisted under `<root>/brain/<cid>/` while `.gemini` stays blacklisted for workspace files. |

### Optional / Experimental Integration

| Harness | `--source` ID | Status | Default Root | Env Override | Notes |
|---|---|---|---|---|---|
| **T3 Code** (`t3x-team-share/`) | `t3` | **Optional · Experimental** (requires compatible T3 extension host, API v6) | `~/.t3/userdata` | `T3_DATA_DIR` | Strictly opt-in. When `t3` is NOT enabled on any registered project, `team-git` performs **zero** filesystem calls (`stat`, `glob`, traversal, SQLite opens) under `~/.t3`. Antigravity T3 ACP (`~/.t3/userdata/providers/antigravity/<hash>/antigravity-acp/`) is ONLY enabled when BOTH `t3` is enabled AND `antigravity_include_t3_acp = true` in `config.toml`. |

### Antigravity Configuration Options (`config.toml`)

```toml
# Optional explicit list of Antigravity roots; omit to use native defaults
antigravity_roots = []

# Default false — prevents any access to ~/.t3 unless explicitly opted in alongside `--source t3`
antigravity_include_t3_acp = false
```

Root resolution priority for Antigravity:
1. `ANTIGRAVITY_ROOTS` environment variable (`os.pathsep`-separated; never persisted to `config.toml`).
2. Explicit `antigravity_roots` in `config.toml`.
3. Default native roots (`~/.gemini/antigravity`, `~/.gemini/antigravity-cli`, `~/.gemini/antigravity-ide`). Missing optional roots are ignored cleanly.

## Environment Variables & Local Paths

| Variable | Default | Purpose |
|---|---|---|
| `TEAM_GIT_HOME` | `~/.team-git` | Root directory for `config.toml`, `repo.git`, `state.sqlite`, `index.sqlite`, `keys/device_ed25519`, and `logs/` |
| `CLAUDE_CONFIG_DIR` | `~/.claude` | Claude Code data directory |
| `CODEX_HOME` | `~/.codex` | Codex data directory |
| `ANTIGRAVITY_ROOTS` | `~/.gemini/antigravity`, `...-cli`, `...-ide` | `os.pathsep`-separated list of Antigravity root directories |
| `T3_DATA_DIR` | `~/.t3/userdata` | T3 Code userdata directory (only read when `t3` is explicitly enabled) |
| `TEAM_GIT_BIN` | `team-git` (from `PATH`) | Absolute path to `team-git` executable used by optional `t3x-team-share/` |

Default output directories:
- Forks (`--relay` and `--dev` read-only fallbacks): `~/TeamShare/forks/<fork_id>/`
- Static exports (`team-git export`): `~/TeamShare/exports/`
- Static HTML inbox (`team-git feed --html`): `~/TeamShare/exports/inbox/index.html`

## Wire & Storage Stability Guarantees

`team-git` v1.4.0 maintains backward compatibility with existing v1.3.1 local state:

- **`ResponseEnvelope`**: Exact 5 top-level JSON keys (`status`, `data`, `error_code`, `retryable`, `request_id`).
- **CLI exit codes**: `0` (ok / published / queued / prepared / launched), `1` (error), `2` (held).
- **Schema versions**: `config.toml`, `TEAM.toml`, and `RevisionManifest` remain `schema_version = 1`; `state.sqlite` remains `STATE_SCHEMA_VERSION = 2` (additive nullable/defaulted columns only; `thread-status` remains strictly read-only).

## Diagnosing Client Format Drift

Upstream AI tools occasionally change their SQLite table layouts or JSONL event fields. `team-git` ships privacy-safe diagnostic tools so you can troubleshoot and file GitHub Issues without leaking personal data.

### 1. Check Environment & Capability Health

```bash
team-git doctor --json
team-git doctor --exit-code   # exits 1 when can_publish is false (useful in CI / setup scripts)
```

Key fields returned by `doctor`:
- `can_read`: Whether pulling/verifying/reading teammates' shares is operational.
- `can_publish`: Whether local publishing is operational (requires valid config, device key, and a passing live `gitleaks` canary probe).
- `blockers`: `{ "read": [...], "publish": [...] }` — exact reason codes blocking each mode.
- `capabilities.gitleaks`: `{ "available": true, "version": "8.30.1", "compatible": true }`.
- Per-root adapter health (`healthy`, `degraded`, `unsupported`) with fixed status codes (`not_installed`, `db_missing`, `pending_wal_unreadable`, `schema_incompatible`, etc.).

### 2. Dump Redacted Client Schemas (`doctor --dump-schema`)

When an adapter reports `degraded` or `unsupported` after an upstream client update, run:

```bash
# Dump structural schema metadata for one harness
team-git doctor --dump-schema --source antigravity
team-git doctor --dump-schema --source claude_code
team-git doctor --dump-schema --source codex

# Or dump all configured sources
team-git doctor --dump-schema
```

What `--dump-schema` outputs:
- SQLite table names and column names/types (`PRAGMA table_info`)
- JSONL top-level and nested key names, value type names (`str`, `int`, `list`, `dict`), and coarse counts
- **ZERO** string values, message contents, titles, filesystem paths, workspace URIs, or conversation IDs

Because it strips all content and identifiers, the output of `team-git doctor --dump-schema` is safe to attach to a public GitHub Issue (still review it before pasting — see [SECURITY.md](../SECURITY.md#safe-issue-reporting-rules-public-issues)).

### 3. Structured Debug Logs (`--debug`)

Pass `--debug` before any command to record structured timing, step names, fixed codes, and Git exit codes (never conversation text or secrets):

```bash
team-git --debug discover
team-git --debug --json sync --pull
```

- Without `--json`, diagnostic events are written to `$TEAM_GIT_HOME/logs/debug-YYYY-MM-DD.log` (permissions `0600`, automatic 7-day retention).
- With `--json`, structured debug lines are written to `stderr` so `stdout` remains a single valid `ResponseEnvelope` JSON line.

See also: [Quickstart](quickstart.md) · [CLI Reference](cli.md) · [MCP Guide](mcp.md) · [Security Model](security-model.md)
