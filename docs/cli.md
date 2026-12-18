# CLI Reference

Every `team-git` command returns a structured `ResponseEnvelope`. By default it renders clean human-readable output (plain text when stdout is not a TTY). Pass `--json` anywhere on the command line to print a single JSON line on `stdout`.

## Global Flags & Exit Codes

```text
team-git [--json] [--config PATH] [--debug] [--include-t3] [--version] <command> [options]
```

| Global Flag | Description |
|---|---|
| `--json` | Emit the exact 5-key `ResponseEnvelope` JSON object as a single line on `stdout` |
| `--config PATH` | Path to `config.toml` (default: `$TEAM_GIT_HOME/config.toml` or `~/.team-git/config.toml`) |
| `--debug` | Emit structured diagnostic events (steps, codes, timings, git exit codes — never content/secrets) to `$TEAM_GIT_HOME/logs/debug-YYYY-MM-DD.log` (`0600`, 7-day retention). With `--json` the events go to `stderr` instead, one JSON object per line (no file is written), and `stdout` stays exactly one `ResponseEnvelope` |
| `--include-t3` | Explicit per-command opt-in to read the local T3 data directory (`~/.t3`) although no registered project enables the `t3` source. Without it, and while no project enables `t3`, any T3 lookup (`thread:<id>` references, `--thread`, `thread-status`, conversations carrying a T3 thread, `register --t3-project-id` for a project that does not enable `t3`) is refused with `t3_not_enabled` (exit `1`) before anything under `~/.t3` is touched. The T3 extension passes it on every call; MCP tools never get it. Accepted before or after the subcommand. |
| `--version` | Print `team-git <version>` and exit |

### `ResponseEnvelope` Contract

```json
{
  "status": "ok",
  "data": {},
  "error_code": null,
  "retryable": false,
  "request_id": null
}
```

- `status`: `"ok" | "queued" | "held" | "published" | "prepared" | "launched" | "error"`
- **Exit Codes**:
  - `0`: `ok`, `published`, `queued`, `prepared`, `launched`
  - `1`: `error` (invalid arguments, environment/config failure, remote push error, verification error)
  - `2`: `held` (blocked by privacy, scope, security gate, missing confirmation, or MCP user-approval hold)

---

## Setup & Demo

### `team-git demo`

Run a fully isolated 60-second end-to-end two-person sandbox (`alice` & `bob`, local bare remote, synthetic Claude Code session, real 6-layer gate + `gitleaks`). Never modifies `~/.team-git/` or `~/TeamShare/`.

```bash
team-git demo [--keep] [--dir PATH] [--clean]
```

- `--keep`: Keep the generated `~/team-git-demo-<6hex>/` directory instead of deleting it on exit.
- `--dir PATH`: Use an explicit sandbox root (must not be a forbidden root like `/tmp`).
- `--clean`: Remove stale `~/team-git-demo-*` directories and exit.

### `team-git init`

Initialize local config, Ed25519 device key (`~/.team-git/keys/device_ed25519`), and local bare mirror.

```bash
team-git init --author UID [--device-id DID] [--team-repo-url URL] [--team-name NAME] [--bootstrap]
```

- `--bootstrap`: First admin only — creates and signs the genesis `main:TEAM.toml` commit and pushes to the remote. Fails loudly (exit `1`) if a remote is configured and the push fails.

---

## Team Membership & Onboarding

### `team-git join`

Verify the team's `main:TEAM.toml` chain, create a local Ed25519 device key, and submit a dual-signed join request to `refs/heads/join/<uid>/<did>` (or export an offline `.team-git-join.json` bundle).

```bash
team-git join REPO_URL \
  [--author UID] \
  [--device-id DID] \
  [--trust-admin FINGERPRINT] \
  [--replace] \
  [--offline] \
  [--out FILE] \
  [--status]
```

- `--trust-admin`: Admin `fingerprint` (`SHA256:...`) or `fingerprint_short` (`XXXX-XXXX-XXXX-XXXX-XXXX`). Required in non-interactive mode.
- `--replace`: Replace an expired pending join request using the same public key (CAS lease on observed OID).
- `--offline [--out FILE]`: Write a dual-signed `.team-git-join.json` file instead of pushing.
- `--status`: Check whether your device is pending or already approved on `main`.

### `team-git members`

Admin and roster management subcommands (see [Team Setup](team-setup.md) for the complete protocol):

```bash
team-git members list
team-git members invite
team-git members pending [--no-fetch] [--limit 100]
team-git members approve <UID/DID | UID DID> [--fingerprint FP] [--expected-oid OID] [--role member|admin]
team-git members reject  <UID/DID | UID DID> [--expected-oid OID]
team-git members add     --from <FILE|-> [--fingerprint FP] [--role member|admin]
team-git members revoke  <UID/DID | UID DID>
```

- `--fingerprint`: Full `SHA256:...` or full 20-char Crockford Base32 `fingerprint_short` (partial prefixes refused).
- Legacy aliases `team-git member <uid> <did> <key_id> <public_key> [--role member|admin]` and `team-git revoke-member <uid> <did>` remain supported; same-`(uid, did)` key rotation is strictly refused (`device_key_conflict`).

---

## Project Registration

Unregistered projects remain **100% private**.

### `team-git register`

```bash
team-git register SLUG \
  [--root DIR]... \
  [--source claude_code|codex|antigravity|t3]... \
  [--repo ALIAS=PATH]... \
  [--t3-project-id ID]... \
  [--enabled-at ISO8601] \
  [--binary-policy confirm|auto] \
  [--auto | --no-auto] \
  [--cooldown SECONDS] \
  [--track REL_PATH]... \
  [--replace]
```

- New registrations require explicit `--source` selection (on an interactive TTY without `--source`, prompts you after stat-only probing; non-interactive without `--source` returns `error` / `source_required`).
- `--replace`: Update an existing project; omitted options keep their existing values.
- `--repo ALIAS=PATH`: Maps a local Git checkout so `fork --dev` can create commit-pinned worktrees.

### `team-git projects` / `team-git unregister`

```bash
team-git projects [--include-t3]   # list registered projects (read-only; touches ~/.t3 only if t3 enabled or --include-t3)
team-git unregister SLUG           # stop future publishing; previously published history remains
```

---

## Discovery & Triage (Claude Code / Codex / Antigravity)

### `team-git discover`

Metadata-only scan for eligible sessions in registered projects (filtered per project by each project's own `enabled_at`). Never reads transcripts during discovery and never auto-publishes newly discovered non-T3 conversations.

```bash
team-git discover [--include-history] [--project SLUG] [--source KIND] [--since DATE] [--limit 20]
```

- `--include-history`: Discover historical sessions modified/created prior to a project's `enabled_at` (restricted to registered `allowed_roots`; sets `origin = "history"`).

### `team-git triage`

Review and explicitly approve or dismiss discovered conversations:

```bash
team-git triage list [--origin live|history|all]
team-git triage approve CONVERSATION_ID --project SLUG [--follow | --no-follow] [--turns N-M | --all-turns]
team-git triage dismiss CONVERSATION_ID
team-git triage dismiss --history
team-git triage bind    CONVERSATION_ID --project SLUG
```

- **Default one-shot**: `triage approve` performs a single-shot publish (`manual` mode) by default. Subsequent turns do **not** auto-publish unless you explicitly pass `--follow`.
- `--follow` is mutually exclusive with `--turns` and is **refused** on historical items (`history_follow_refused`).
- Historical items (`origin == "history"`) require explicit scope (`--turns N-M` or `--all-turns`; otherwise returns `held` / `history_scope_required`).
- `--no-follow` is accepted as a deprecated compatibility flag (mutually exclusive with `--follow`).

---

## Staging, Publishing, Queue & Sync

### `team-git stage` / `team-git push`

```bash
team-git stage [REF | --thread THREAD_ID] \
  [--now] \
  [--turns N-M] \
  [--project SLUG] \
  [--confirm-binary PATH]... \
  [--request-id ID] \
  [--unlock] \
  [--trigger NAME] \
  [--actor cli|user|t3x|scheduler] \
  [--expect-generation INT]

team-git push [REF | --thread THREAD_ID] \
  [--confirm-binary PATH]... \
  [--request-id ID] \
  [--unlock]
```

- `stage` without `--now` queues the conversation for cooldown (default 60 s). With `--now` (or `push <ref>`), runs the full 6-layer gate and pushes immediately.
- `push` with no target pushes pending local branch updates.
- `--turns N` or `--turns N-M`: Publish only the specified main-chat turns (switches the conversation to `manual`).
- `--confirm-binary PATH`: Explicitly authorize an unscannable binary original (`logical_path` or stricter `logical_path@<sha256>`).

### `team-git queue` / `cancel` / `process-due` / `sync`

```bash
team-git queue [REF]               # inspect pending/held publish queue items
team-git cancel TARGET             # cancel a queued item by request_id or conversation ref
team-git process-due               # execute cooldown-expired queue items
team-git sync [--pull | --push]    # discover, run due queue items, push own branch, pull & verify teammates
```

- `sync --pull` fetches only `main` and `members/*` (never `join/*`), runs triple verification, applies withdrawals before indexing, and updates the local FTS index.

---

## Reading, Searching, Exporting & Forking

```bash
team-git feed [--project SLUG] [--author UID] [--unread] [--limit 50] [--html [--out DIR]]
team-git search QUERY [--project SLUG] [--author UID] [--share SHARE_ID] [--rev REV_ID] [--limit 20]
team-git read SHARE_ID [--rev REV_ID] [--since REV_ID] [--offset 0] [--limit 500]
team-git mark-read BRANCH SHARE_ID REVISION_ID
team-git export SHARE_ID [--rev REV_ID] [--out DIR] [--format md|html]...
team-git fork SHARE_ID [--rev REV_ID] [--dev | --relay] [--confirm-gaps] [--request-id ID] [--title STR]
team-git link-fork FORK_ID THREAD_ID
```

- `feed --html`: Atomically generates an offline, zero-script, strict-CSP HTML inbox at `~/TeamShare/exports/inbox/index.html` (excludes withdrawn shares; does not advance read baselines).
- `read --since REV_ID`: Shows the exact unread delta (new turns, new files, new file versions) since `REV_ID`.
- `fork`: Materializes files atomically (`status = "prepared"`) and writes `NEXT_STEPS.md` with `FORK_ISOLATION_PREAMBLE` and harness-specific launch instructions. Never auto-launches a model from the CLI. Pass `--confirm-gaps` only after reviewing reported missing/reference files.

---

## Privacy & Withdrawal

```bash
team-git private   [REF | --thread THREAD_ID]
team-git unprivate [REF | --thread THREAD_ID] --confirm
team-git unshare   SHARE_ID [--rev REV_ID] [--reason TEXT]
```

- `private`: Marks the logical conversation private (contagious across aliases/citations/forks) and cancels any queued publishes.
- `unprivate --confirm`: Lifts the explicit private mark; nothing is published automatically.
- `unshare`: Appends and pushes a signed withdrawal marker for a share (or single revision) published from this device. Without `--rev`, pauses future publishing of that conversation. Remember: Git history cannot be remotely erased; rotate leaked secrets immediately.

---

## Optional T3 Thread Controls

Used only when the optional `t3` source / `t3x-team-share/` extension is enabled:

```bash
team-git thread-status [--thread THREAD_ID] [--previously-shared]   # strictly read-only
team-git unlock [REF | --thread THREAD_ID] [--via unlock|resume]
team-git lock   [REF | --thread THREAD_ID]
```

While no registered project enables `t3`, these commands (and any `thread:<id>` reference) return `t3_not_enabled` without touching `~/.t3` unless the command carries `--include-t3`, e.g. `team-git --include-t3 stage --thread THREAD_ID --now`.

---

## Diagnostics, Scheduling & MCP

```bash
team-git doctor [--exit-code] [--dump-schema [--source KIND]]
team-git schedule [--platform darwin|linux|windows] [--interval-hours 4..6] [--bin ABS_PATH] [--install]
team-git mcp
```

- `doctor`: Checks config, signing key, remote trust, adapter roots, and runs a live `gitleaks` canary probe (`can_read`, `can_publish`, `blockers`). `--exit-code` exits `1` when `can_publish` is `false`. `--dump-schema` outputs strictly redacted structural metadata safe for GitHub Issues.
- `schedule`: Dry-run by default (prints `launchd` plist on macOS, `systemd --user` unit+timer on Linux, or `schtasks` XML on Windows). Pass `--install` to write and register the periodic catch-up task.
- `mcp`: Runs the 6-tool stdio MCP server (see [MCP Server Guide](mcp.md)).

---

## Common Error Codes

| `error_code` | Status | Meaning & Resolution |
|---|---|---|
| `not_initialized` | `error` | Run `team-git init` or `team-git join` first. |
| `source_required` | `error` | Pass `--source claude_code\|codex\|antigravity` when registering non-interactively. |
| `capability_missing` | `error` / `held` | `gitleaks` (`>= 8.19.0`) is missing or failed its canary probe; install `gitleaks` to publish (`can_read` remains available). |
| `gate_held` | `held` | Blocked by one of the 6 gate layers (`data.issues` lists rule IDs; `blocked_files` names files). Add project-relative patterns to `.teamshareignore` or publish clean turns with `--turns`. |
| `mcp_requires_user_approval` | `held` | `team_stage` was invoked via MCP; the human must publish explicitly from the terminal. |
| `gaps_require_confirmation` | `held` | Fork has missing or size-downgraded reference files (`data.gaps`); re-run `team-git fork ... --confirm-gaps` as a human. |
| `history_scope_required` | `held` | Historical triage item requires `--turns N-M` or `--all-turns`. |
| `history_follow_refused` | `error` | `--follow` is not allowed on historical (`--include-history`) triage items. |
| `source_gap` | `held` | Transcript file is missing (`completeness = "unknown"`); history was not overwritten and cursors were not advanced. |
| `trust_mismatch` | `error` | `--trust-admin` fingerprint did not match an active signing admin on `main:TEAM.toml`. |
| `team_toml_unverified` | `error` | `main:TEAM.toml` was modified without a valid admin signature chain; previous trusted registry remains active. |
| `device_key_conflict` / `device_revoked` | `error` | Same `(uid, did)` cannot rotate keys in place or reuse a revoked device ID; join with a new `did`. |
| `offline_revisions_discarded` | `held` | Revisions created before a remote was configured were discarded once a remote was set; re-publish under current rules. |
| `t3_not_enabled` | `error` | A T3 lookup was requested while no project enables `t3`; nothing under `~/.t3` was read. Pass `--include-t3` for this command, or register a project with `--source t3`. |
| `demo_prerequisite_missing` | `error` | `git` or `gitleaks` is missing; install prerequisites before running `team-git demo`. |

See also: [Quickstart](quickstart.md) · [Team Setup](team-setup.md) · [Security Model](security-model.md) · [MCP Guide](mcp.md) · [Compatibility](compatibility.md)
