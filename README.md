# team-git

> **Share AI coding sessions through Git. Pick up where your teammate left off.**

Zero-server, Git-backed asynchronous team AI conversation and document relay for **Claude Code**, **Codex**, and **Antigravity** — CLI + MCP first-class, with an optional experimental T3 Code extension.

A teammate finishes an investigation, code review, or document draft and goes offline. You pull their signed device branch from a private Git repository your team already controls, inspect **exactly what changed since you last read** (new turns, new files, new file versions), and **fork** into a commit-pinned Git worktree (`--dev`) or an isolated editable workspace (`--relay`) to continue in your own AI harness.

## Why team-git?

1. **Zero Infrastructure**: Uses only a private Git repository your team already hosts (GitHub, GitLab, Gitea, self-hosted SSH). No SaaS server, no hosted database, no third-party accounts — works asynchronously and offline.
2. **Fail-Closed 6-Layer Security Gate**: Everything is scanned locally before any bytes touch Git — explicit project opt-in, path/symlink/reparse-point blocking, privacy contagion, deterministic redaction, mandatory fail-closed `gitleaks`, Ed25519 device signatures, an admin-signed `main:TEAM.toml` trust chain, and strict separation between read/stage/publish (**models can never publish**).
3. **Cross-Harness & Non-Code Document Relay**: Share sessions from **Claude Code**, **Codex**, or **Antigravity**; pull unread deltas from any teammate; fork into `--dev` (commit-pinned `git worktree`, never silently falling back to `main`) or `--relay` (read-only `source/` + fresh editable copies in `work/` for specs, reports, and non-code deliverables).

## Try It in 60 Seconds

Prerequisites: Python `>= 3.12`, `git`, and [`gitleaks`](https://github.com/gitleaks/gitleaks) (`>= 8.19.0`, verified baseline `v8.30.1`; publishing fails closed without it).

```bash
# 1. Install gitleaks (macOS example; see docs/quickstart.md for Linux & Windows)
brew install gitleaks

# 2. Install team-git
uv tool install team-git

# 3. Run the isolated 60-second end-to-end sandbox demo
team-git demo
```

`team-git demo` creates a self-contained sandbox (`~/team-git-demo-<id>/`) with two simulated teammates (`alice` and `bob`), a local bare Git remote, and a synthetic Claude Code session. It walks through bootstrap, cryptographic `join` + admin `members approve`, `discover`, one-shot `triage approve`, `sync --pull`, `feed`, `read`, and `fork --relay`, then cleans up automatically without touching `~/.team-git/` or `~/TeamShare/`. Pass `--keep` to inspect the generated files afterwards.

## First-Class AI Harnesses

| Harness | Source ID | Surfaces | Local Discovery |
|---|---|---|---|
| **Claude Code** | `claude_code` | CLI, Desktop, IDE | `~/.claude` (`CLAUDE_CONFIG_DIR`) |
| **Codex** | `codex` | CLI, Desktop, IDE | `~/.codex` (`CODEX_HOME`) |
| **Antigravity** | `antigravity` | App, CLI, IDE | `~/.gemini/antigravity`, `~/.gemini/antigravity-cli`, `~/.gemini/antigravity-ide` (`ANTIGRAVITY_ROOTS`) |
| **MCP Clients** | `team-git mcp` | Any stdio MCP host | 6 read / prepare / stage-hold tools (models can never publish) |

See [docs/compatibility.md](docs/compatibility.md) for the full OS & harness capability matrix and [docs/mcp.md](docs/mcp.md) for copy-paste MCP configuration for Claude Code, Codex, and Antigravity.

## Quick Team Workflow

### 1. Admin bootstraps a private team data repository

```bash
team-git init \
  --author alice \
  --device-id laptop-a \
  --team-repo-url git@github.com:YOUR_ORG/team-data.git \
  --bootstrap

# Print a copyable invite command containing the admin's short fingerprint
team-git members invite
```

### 2. Teammate joins with explicit admin trust & dual-signed request

```bash
# Bob runs the invite command Alice sent out-of-band
team-git join git@github.com:YOUR_ORG/team-data.git \
  --author bob \
  --device-id desktop-b \
  --trust-admin XXXX-XXXX-XXXX-XXXX-XXXX
```

Bob sends his printed short fingerprint (`fingerprint_short`) to Alice over a trusted channel (chat, voice, or in person). If Bob does not yet have push permission on the repo, `join` automatically writes a dual-signed `.team-git-join.json` file for offline admin import (`team-git members add --from ...`).

### 3. Admin verifies fingerprint and approves

```bash
team-git members pending
team-git members approve bob/desktop-b --fingerprint YYYY-YYYY-YYYY-YYYY-YYYY
```

### 4. Register a project, share a session, and pick up where your teammate left off

```bash
# On Alice's machine (unregistered projects stay 100% private)
team-git register demo-app --root ~/work/demo-app --source claude_code
team-git discover
team-git triage list
team-git triage approve <conversation_id> --project demo-app   # one-shot publish by default

# On Bob's machine
team-git register demo-app --root ~/work/demo-app --repo app=~/work/demo-app --source codex
team-git sync --pull
team-git feed
team-git read <share_id>
team-git fork <share_id> --dev      # or --relay for non-code document handoffs
```

Prefer browsing unread shares in a browser with zero server processes? Generate an offline, script-free static HTML inbox:

```bash
team-git feed --html
```

## Security at a Glance

- **Local 6-Layer Fail-Closed Gate**: Scope & privacy contagion → stable `O_NOFOLLOW` byte snapshots & size routing → tool-output withholding → deterministic secret/PII redaction & NFKC residual scan → attachment text extraction & binary confirmation (`confirm` default) → final `gitleaks dir` scan with pre/post staging digest checks.
- **Cryptographic Integrity**: Every commit is SSHSIG-signed and every `manifest.json` is signed with the device's Ed25519 key; `main:TEAM.toml` follows a strictly verified admin signature chain; `refs/heads/join/*` is completely isolated from normal `sync`.
- **Models Never Publish**: MCP (`team_stage`) is hard-wired to `actor="mcp"` and only ever returns `held` (`mcp_requires_user_approval`) until the human explicitly publishes.
- **Explicit Boundaries**: `team-git` provides authenticated integrity — **not** end-to-end encryption — and Git history cannot be remotely erased after a push. Read [SECURITY.md](SECURITY.md) and [docs/security-model.md](docs/security-model.md) before deploying to a team.

## Optional Integrations

### T3 Code Extension (`t3x-team-share/`)

> **Experimental · requires compatible T3 extension host (API v6)**

`t3x-team-share/` is an optional in-repo extension ([`plugin.json`](t3x-team-share/plugin.json)) for compatible T3 Code hosts (`apiVersion: 6`, permissions `ui`, `agent`, `server`). It wraps the local `team-git --json` CLI to provide per-thread lock/unlock controls, a collapsible right-edge icon rail, and an in-app feed/fork drawer.

- T3 Code is **100% optional** and is never required to install or use `team-git`.
- Unless a registered project explicitly enables `--source t3`, `team-git` performs **zero** filesystem calls (`stat`, `glob`, directory traversal, or SQLite reads) under `~/.t3`.

## Documentation

- [Quickstart](docs/quickstart.md) — Install, run `team-git demo`, and complete your first two-person handoff.
- [Team Setup & Membership](docs/team-setup.md) — Bootstrap `TEAM.toml`, online `join` + `members approve`, offline `.team-git-join.json`, and device revocation.
- [Security Model](docs/security-model.md) — Deep dive into the 6-layer gate, Ed25519 trust chain, `.teamshareignore`, and fork/export isolation.
- [CLI Reference](docs/cli.md) — Complete subcommand reference, `--json` `ResponseEnvelope`, exit codes, and error codes.
- [MCP Server Guide](docs/mcp.md) — Copy-paste setup for Claude Code, Codex, and Antigravity, plus the 6 tools and safety boundaries.
- [Compatibility & Diagnostics](docs/compatibility.md) — OS/harness matrix, environment variables, and `doctor --dump-schema` troubleshooting.
- [Security Policy](SECURITY.md) — Threat boundaries, vulnerability disclosure, and safe issue reporting.
- [Contributing](CONTRIBUTING.md) — Local dev workflow, 4-shard test suite, and architectural invariants.
- [Changelog](CHANGELOG.md) — Release history.

## License & Trademark Notice

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for full terms and attribution.

Git is a registered trademark of Software Freedom Conservancy. `team-git` is an independent open-source project and is not affiliated with or endorsed by the Git project.
