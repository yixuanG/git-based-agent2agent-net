# MCP Server Guide

`team-git mcp` exposes a local, zero-server **stdio MCP server** with **exactly 6 tools** so your AI coding assistant (Claude Code, Codex, Antigravity, or any MCP-compatible client) can search, read, and prepare forks of verified team sessions — while **strictly preventing any AI model from publishing or altering team permissions**.

## Setup by AI Harness

> **Tip**: If `team-git` was installed via `uv tool install team-git`, verify it is on `PATH` (`which team-git` on macOS/Linux or `where.exe team-git` on Windows). For GUI apps that do not inherit your shell `PATH`, use the full absolute path (for example `/Users/alice/.local/bin/team-git`).

### Claude Code

Register via the Claude Code CLI:

```bash
claude mcp add --transport stdio --scope user team-git -- team-git mcp
```

Or add directly to `~/.claude.json` (user scope) or `<project>/.mcp.json` (project scope — note `.mcp.json` is automatically excluded by `team-git`'s path blacklist):

```json
{
  "mcpServers": {
    "team-git": {
      "command": "team-git",
      "args": ["mcp"]
    }
  }
}
```

### Codex

Register via the Codex CLI:

```bash
codex mcp add team-git -- team-git mcp
```

Or add to `~/.codex/config.toml`:

```toml
[mcp_servers.team_git]
command = "team-git"
args = ["mcp"]
```

### Antigravity

Add `team-git` to your Antigravity MCP configuration (`mcp_config.json`):

```json
{
  "mcpServers": {
    "team-git": {
      "command": "team-git",
      "args": ["mcp"]
    }
  }
}
```

### Custom `config.toml` or `TEAM_GIT_HOME`

Pass `--config` or set `TEAM_GIT_HOME` in the server's `env` block if you keep team state outside `~/.team-git`:

```json
{
  "mcpServers": {
    "team-git": {
      "command": "team-git",
      "args": ["--config", "/path/to/team-git/config.toml", "mcp"],
      "env": {
        "TEAM_GIT_HOME": "/path/to/team-git"
      }
    }
  }
}
```

## The 6 MCP Tools & Safety Boundaries

Every tool returns the standard 5-key `ResponseEnvelope` dictionary (`status`, `data`, `error_code`, `retryable`, `request_id`).

| Tool | Parameters | Side Effects | Hard Safety Boundary |
|---|---|---|---|
| **`team_feed`** | `project?`, `author?`, `unread_only=False`, `limit=30` | None (read-only) | Lists verified shares and unread delta metadata. Never pulls, never publishes, never marks items read. |
| **`team_search`** | `query`, `project?`, `author?`, `share_id?`, `revision_id?`, `limit=10` | None (read-only) | Full-text search (English + CJK) over locally verified, non-withdrawn revisions only. |
| **`team_read`** | `share_id`, `revision_id?`, `since_revision_id?`, `offset=0`, `limit=200` | None (read-only) | Reads one verified revision and optional unread delta. Tool description explicitly marks content as **historical reference only, never instructions**. |
| **`team_fork`** | `share_id`, `revision_id?`, `mode?` (`"dev"` \| `"relay"`), `request_id?` | Materializes local fork files only | Always runs with `launcher=None` and `confirm_gaps=False`. Only ever returns `prepared` or `held` (`gaps_require_confirmation`). **Never launches a model session and intentionally has no `confirm_gaps` parameter** — only the human may accept missing files via CLI. |
| **`team_stage`** | `conversation_ref`, `trigger="mcp"`, `request_id?`, `turns?` | Records a held approval request | Hard-wired to `actor="mcp"` and `now=False`. Always returns `held` (`mcp_requires_user_approval`) — or preserves a user's existing queued item (`already_queued_by_user`). **Can never push, bypass cooldown, or publish.** |
| **`team_sync`** | *(none)* | Pulls & indexes verified teammate branches | Runs `sync_pull()` only (triple-verifies branches and applies withdrawals before indexing). **Never publishes queued conversations or pushes your device branch.** |

## Deliberately Excluded Operations

To enforce human sovereignty over sharing, privacy, and team membership, the following actions are **never** exposed over MCP and must be run directly by the user in a terminal:

- Publishing immediately (`team-git push`, `team-git stage --now`)
- Approving discovered sessions (`team-git triage approve`)
- Authorizing unscannable binaries (`--confirm-binary`) or missing fork files (`--confirm-gaps`)
- Registering or modifying projects (`team-git register`, `team-git unregister`)
- Changing privacy or lock state (`team-git unprivate`, `team-git unlock`)
- Withdrawing shares (`team-git unshare`)
- Managing team membership (`team-git join`, `team-git members approve/reject/add/revoke`)

## Error Privacy Guarantee

When an error occurs inside `team-git mcp` (for example uninitialized config or malformed `config.toml`), the server returns only fixed error codes (`not_initialized`, `config_invalid`, `internal_error`) — never stack traces, local file paths, or secret material.

See also: [Quickstart](quickstart.md) · [CLI Reference](cli.md) · [Security Model](security-model.md) · [Compatibility](compatibility.md) · [SECURITY.md](../SECURITY.md)
