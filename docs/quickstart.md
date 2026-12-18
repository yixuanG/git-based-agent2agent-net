# Quickstart

Go from zero to a working 60-second demo and your first two-person AI session handoff over Git.

## Prerequisites

You need:

- **Python** `>= 3.12`
- **Git** `>= 2.38`
- **`gitleaks`** `>= 8.19.0` (verified baseline `v8.30.1`) on your `PATH`

> **Why is `gitleaks` mandatory?**  
> `team-git` fails closed before pushing anything to Git. Without a working `gitleaks` binary, `team-git` still lets you pull and read verified teammates' shares (`can_read=true`), but publishing is blocked (`can_publish=false`). There is no `--skip-gitleaks` override.

Install `gitleaks`:

```bash
# macOS (Homebrew)
brew install gitleaks

# Windows (WinGet or Scoop)
winget install Gitleaks.Gitleaks
# or: scoop install gitleaks

# Linux (download verified release archive from https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1)
curl -fsSLO https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz
tar -xzf gitleaks_8.30.1_linux_x64.tar.gz gitleaks
sudo install -m 0755 gitleaks /usr/local/bin/gitleaks
```

Verify your environment:

```bash
git --version
gitleaks version
```

## 1. Install `team-git`

Recommended (`uv`):

```bash
uv tool install team-git
```

Alternatives (`pipx` or `pip` in a virtualenv):

```bash
pipx install team-git
```

Verify installation:

```bash
team-git --version
```

## 2. Run the 60-Second Isolated Demo

Before touching any real Git repository or local config, run the built-in end-to-end sandbox:

```bash
team-git demo
```

What `team-git demo` does:
1. Creates a temporary isolated sandbox under `~/team-git-demo-<6hex>/` (zero changes to your real `~/.team-git/` or `~/TeamShare/`).
2. Bootstraps a local bare Git remote as `alice`.
3. Joins as `bob` with `--trust-admin` and approves `bob` as `alice`.
4. Generates a synthetic Claude Code session inside the sandbox, runs `discover`, and approves a one-shot publish through the real 6-layer gate + `gitleaks`.
5. Pulls as `bob`, inspects `feed` and `read`, and prepares a `--relay` fork (`source/` + editable `work/` + `NEXT_STEPS.md`).
6. Automatically deletes the sandbox on exit.

Useful flags:

```bash
team-git demo --keep              # keep the sandbox directory so you can inspect the output
team-git demo --dir ~/my-demo     # use a custom directory (must not be a forbidden root like /tmp)
team-git demo --clean             # remove stale ~/team-git-demo-* directories
```

## 3. Your First Real Two-Person Handoff

### Step A: Create a private team data repository

Create an empty **private** Git repository on your team's Git host (GitHub, GitLab, Gitea, or internal SSH server), for example:

```text
git@github.com:YOUR_ORG/team-data.git
```

> **Important**: Always make this repository **private**. `team-git` cryptographically signs shares, but does not encrypt them at rest (see [SECURITY.md](../SECURITY.md)).

### Step B: Alice initializes and invites Bob

On Alice's machine:

```bash
team-git init \
  --author alice \
  --device-id laptop-a \
  --team-repo-url git@github.com:YOUR_ORG/team-data.git \
  --team-name acme-eng \
  --bootstrap

team-git doctor
team-git members invite
```

`members invite` prints an exact command containing Alice's short fingerprint (`XXXX-XXXX-XXXX-XXXX-XXXX`). Send that command to Bob over your team chat or in person.

### Step C: Bob joins and Alice approves

On Bob's machine:

```bash
team-git join git@github.com:YOUR_ORG/team-data.git \
  --author bob \
  --device-id desktop-b \
  --trust-admin XXXX-XXXX-XXXX-XXXX-XXXX
```

Bob sends his printed `fingerprint_short` (`YYYY-YYYY-YYYY-YYYY-YYYY`) back to Alice out-of-band. (If Bob does not have push permission yet, `join` writes a dual-signed `.team-git-join.json` file instead — see [Team Setup](team-setup.md#offline-join-fallback-team-git-joinjson).)

On Alice's machine:

```bash
team-git members pending
team-git members approve bob/desktop-b --fingerprint YYYY-YYYY-YYYY-YYYY-YYYY
```

### Step D: Register a project on both devices

Unregistered projects remain **100% private**. Each member explicitly opts in a project directory and the AI harness source(s) they use (`claude_code`, `codex`, `antigravity`):

```bash
# Alice (using Claude Code)
team-git register demo-app \
  --root ~/work/demo-app \
  --repo app=~/work/demo-app \
  --source claude_code

# Bob (using Codex or Antigravity)
team-git register demo-app \
  --root ~/work/demo-app \
  --repo app=~/work/demo-app \
  --source codex \
  --source antigravity
```

> Note: Forbidden roots such as `~`, `~/Downloads`, `~/Desktop`, `~/Documents`, temp directories, and credential folders (`.ssh`, `.aws`, `.claude`, `.codex`, `.gemini`) are always refused.

### Step E: Alice discovers and shares a session

After finishing work in Claude Code, Codex, or Antigravity inside `~/work/demo-app`:

```bash
team-git discover
team-git triage list
```

Need to share a session created **before** you ran `team-git register`? Use explicit historical discovery:

```bash
team-git discover --include-history --project demo-app
```

Approve the session for a **one-shot publish** (the safe default in v1.4.0):

```bash
# Live session (one-shot publish)
team-git triage approve <conversation_id> --project demo-app

# Historical session (explicit turn scope required; --follow is refused on history)
team-git triage approve <conversation_id> --project demo-app --turns 1-4
# or: --all-turns
```

To opt a live conversation into continuous follow across future turns, explicitly pass `--follow`.

If a file triggers `gate_held`, inspect the reported filenames and either exclude detachable project files via `<project-root>/.teamshareignore` (see [Security Model](security-model.md#teamshareignore)) or publish only clean turns with `--turns`.

### Step F: Bob pulls, reads, and forks

On Bob's machine:

```bash
team-git sync --pull
team-git feed --unread
team-git read <share_id>
```

Pick up where Alice left off:

```bash
# Code handoff: creates a commit-pinned git worktree + .team-git-source/
team-git fork <share_id> --dev

# Document / research handoff: creates ~/TeamShare/forks/<fork_id>/{source,work}/
team-git fork <share_id> --relay
```

`team-git fork` prepares the workspace and writes `NEXT_STEPS.md` with harness-specific instructions for Claude Code, Codex, and Antigravity (including the mandatory isolation preamble). Start your new AI session in the prepared directory and continue the work.

## 4. Next Steps

- **Browse unread shares offline in a browser** (zero server, strict CSP):
  ```bash
  team-git feed --html
  ```
- **Connect your AI harness via MCP** so Claude Code, Codex, or Antigravity can search and read verified shares (without ever being able to publish): see [MCP Server Guide](mcp.md).
- **Enable background catch-up sync** (no resident daemon — uses OS `launchd`, `systemd --user`, or `schtasks`):
  ```bash
  team-git schedule             # dry-run: inspect generated config
  team-git schedule --install   # install periodic catch-up sync
  ```
- **Learn all commands and flags**: see [CLI Reference](cli.md) and [Team Setup](team-setup.md).
