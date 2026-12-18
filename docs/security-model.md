# Security Model

`team-git` enforces **fail-closed local security gates** before any conversation or file ever reaches Git, and **fail-closed cryptographic verification** before any teammate's data is indexed, displayed, searched, exported, or forked.

Read [SECURITY.md](../SECURITY.md) first for the concise threat boundary table (including no E2EE, Git history persistence, built-in PII coverage, and vulnerability reporting).

## End-to-End Publish Pipeline

```text
Local AI Stores (strictly read-only: Claude Code / Codex / Antigravity / optional T3)
   │
   ▼
Adapter Parsing & Hard Stripping (Antigravity `thinking` & `GENERIC.content` dropped early)
   │
   ▼
Reconciliation & Lineage Checks (strict per-store_id isolation; weak bindings require >=2 turns)
   │
   ▼
Privacy Contagion & Scope Check (unregistered project = 100% private; private spreads across aliases/citations/forks)
   │
   ▼
Attachment Tracker (allowed_roots containment + managed artifact allowlist)
   │
   ▼
┌────────────────────────────────────────────────────────────────────────────┐
│                        6-Layer Fail-Closed Gate                            │
│  L1 Scope, Privacy, Path Normalization, Blacklist, Symlink/Reparse Block   │
│  L2 Stable O_NOFOLLOW Snapshots & Size Routing (only AFTER content check)  │
│  L3 Tool Output Withholding (`[WITHHELD: sensitive-file]`, drop unknown)   │
│  L4 Secret/Env/PII/Term Redaction + Home Anonymization + NFKC Residual     │
│  L5 Attachment Text Extraction + gitleaks + Binary Confirmation (`confirm`)│
│  L6 Final Staging Residual Scan + Mandatory `gitleaks dir` + Pre/Post Hash │
└────────────────────────────────────────────────────────────────────────────┘
   │
   ▼
Ed25519 Signed `manifest.json` + SSHSIG Signed Git Commit (inside publish lock)
   │
   ▼
Fast-Forward Push to `refs/heads/members/<uid>/<did>` (local branch advances ONLY after remote confirms)
```

## The 6-Layer Fail-Closed Gate

Any blocking issue at any layer returns `status = "held"` (CLI exit code `2`) and writes **zero** sanitized text, filenames, or hashes to Git. Gate issue logs contain only fixed rule IDs and anonymized file labels (`file#1`, `file#2`) — never matched secret text.

### Layer 1: Scope, Privacy Contagion & Cross-OS Path Policy

- **Explicit Project Opt-In**: Unregistered projects stay 100% private. Forbidden project roots are unconditionally refused:
  - Home directory (`~`), ancestors of home (`/Users`, `C:\Users`, `/`), filesystem/drive/UNC roots, and OS system directories
  - `~/Downloads` (and everything beneath it), `~/Desktop`, `~/Documents`
  - `~/Documents/Codex` and dated auto-created folders `~/Documents/Codex/<YYYY-MM-DD>`
  - Temp directories (`/tmp`, `/var/tmp`, `$TMPDIR`, `%TEMP%`, `%TMP%`)
  - Credential and agent-state directories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.team-git`, `.claude`, `.codex`, `.gemini`, `secrets`)
- **Privacy Contagion**: Privacy lives on the logical conversation and spreads across aliases, cited threads, inherited parent/subagent context, and derived forks. Unverified origin (`has_unverified_origin = True`) fails closed (`UNVERIFIED_ORIGIN`).
- **Cross-OS Logical Path Normalization**: Enforces valid UTF-8, NFC normalization, POSIX relative paths, no `..`, no drive letters or UNC paths, no Windows illegal characters (`<>:"|?*`), no control or deceptive Unicode bidi/invisible characters, no trailing dot/space, no Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM0–9`, `LPT0–9`), max 255-byte segment / 1024-byte total path, and case-insensitive + Unicode collision checks across all files in a revision.
- **Built-in Path Blacklist**: Blocks sensitive directories (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `.azure`, `.gcloud`, `.git`, `.claude`, `.codex`, `.gemini`, `.team-git`, `.password-store`, `secrets`, `.secrets`, `keychains`) and sensitive filename globs (`.env*`, `*.pem`, `*.key`, `id_*`, `credentials*`, `*.sqlite*`, `*.db*`, `*.p12`, `*.pfx`, `*.ppk`, `*.jks`, `*.keystore`, `*.kdbx`, `.netrc`, `.npmrc`, `.yarnrc*`, `.pypirc`, `.pgpass`, `.my.cnf`, `.git-credentials`, `.htpasswd`, `.dockercfg`, shell/REPL histories, `auth.json`, keychains, `.mcp.json`, `.gitattributes`, `.gitmodules`) — accounting for NTFS alternate data streams (`::$DATA`) and trailing dots/spaces.
- **Symlink & Reparse-Point Blocking**: Every path component below the registered project root is checked with `os.lstat()`. POSIX symlinks and Windows reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`) are refused.

### Layer 2: Stable Snapshots & Size Routing

- Files are opened with `O_NOFOLLOW` and verified with `os.lstat` / `os.fstat` before and after reading (`_read_stable`). If a file mutates mid-read (`st_ino`, `st_dev`, `st_size`, `st_mtime_ns`, or SHA-256 changes), publishing is held (`FILE_CHANGED`).
- Default limits in `TEAM.toml`: `max_file_bytes = 5 MiB`, `max_bundle_bytes = 15 MiB`; hard inspection cap `MAX_INSPECT_BYTES = 128 MiB`.
- **No Risky Downgrade**: Size downgrade to `mode = "reference"` happens **only after** Layer 5 content inspection passes. A file that triggers a secret/PII rule or exceeds the 128 MiB inspection cap is **held** and leaves no filename, size, or hash behind.

### Layer 3: Tool Output Withholding & Adapter Hard Stripping

- Any tool summary whose paths or free-form command text reference a blacklisted path or `.teamshareignore` match is replaced wholesale with `[WITHHELD: sensitive-file]`.
- Tool outputs of unknown origin are dropped completely.
- For **Antigravity**, `PLANNER_RESPONSE.thinking` (and nested reasoning fields) and `GENERIC.content` (raw command/tool stdout) are hard-stripped inside the adapter before a `RawEvent` is ever constructed — they never reach state, search indexes, exports, logs, or bundles.

### Layer 4: Deterministic Redaction & Residual High-Risk Scan

Every text event and file reference name passes through deterministic redaction:

1. **Sensitive Environment Variable Reverse-Lookup**: Values (`>= 8` chars) of sensitive-looking environment variables (`*KEY*`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, `*DSN*`, `*WEBHOOK*`, `*DATABASE_URL*`, etc.) are matched in raw, JSON-escaped, URL-encoded, Base64, and Base64url forms and replaced with `[REDACTED_ENV_SECRET]`.
2. **Structured Secret Patterns**: Private keys (PEM & OpenSSH Base64 headers), OpenAI/Anthropic/Google/GitHub/GitLab/Slack/AWS/Alibaba/Tencent/Stripe/npm/PyPI/HuggingFace/Docker tokens, Slack/Feishu/DingTalk/WeCom webhook URLs, JWTs, URL embedded credentials, `Bearer`/`Basic` authorization headers, credential assignments, and labelled passwords (English & Chinese labels).
3. **Validated PII Detectors**:
   - Mainland China 18-digit Resident ID numbers (region/date + GB 11643 check digit validation)
   - Luhn-valid bank/payment card numbers (16–19 digits, excluding hex hashes and internal `team-git` IDs)
   - Mainland China mobile phone numbers (`+86`/`1[3-9]x...`, excluding hex hashes and internal IDs)
4. **Custom Forbidden Terms**: Team-wide (`TEAM.toml`) and per-project `forbidden_terms`.
5. **User Home Anonymization**: Replaces local home paths (`/Users/<name>`, `/home/<name>`, `C:\Users\<name>`, `/mnt/<drive>/Users/<name>`, Claude's encoded `-Users-<name>`) with `~` or `<USER_HOME>`.
6. **NFKC + Zero-Width Residual Check**: After redaction, text is normalized with Unicode `NFKC` and stripped of format/invisible (`Cf`) characters, then re-scanned. Any residual match (for example full-width digits or zero-width joiners spliced into a secret) hard-blocks the revision (`RESIDUAL_HIGH_RISK`).

### Layer 5: Attachment Inspection & Binary Policy

- **Full Text Extraction**: Scans plain text, source code, Markdown, HTML (including HTML-unescaped entities), DOCX (re-joined across split XML runs, properties, and notes; rejects `<!DOCTYPE`/`<!ENTITY>` XML entities), and PDF (body text + annotations + URI actions + metadata; flags embedded images and embedded files).
- **Extracted-Text `gitleaks` Scan**: Extracted text is written as neutral `.txt` files into a private temp directory (neutralizing `gitleaks`' built-in path allowlists for lockfiles/SVGs) and scanned by `gitleaks dir`.
- **Binary Confirmation Policy (`binary_policy = "confirm"` default)**: Any attachment that cannot be completely text-scanned (images, archives, PDFs with embedded images/files, DOCX with embedded objects, opaque binaries) also runs a raw latin-1 structured token scan and then **halts** (`BINARY_CONFIRM_REQUIRED`) until the human explicitly authorizes the path via `--confirm-binary <logical_path>` (or `<logical_path>@<sha256>`).

### Layer 6: Final Pre-Push Staging Verification

Before committing to the local bare Git repo:
1. Computes a SHA-256 digest of every path and file byte in the staging directory (refusing symlinks, reparse points, and special files).
2. Refuses staging trees containing `.gitleaks.toml` or `.gitleaksignore`.
3. Runs residual high-risk text scanning over staging JSON/JSONL/Markdown files.
4. Executes:
   ```text
   gitleaks dir --no-banner --redact --ignore-gitleaks-allow <staging_dir>
   ```
   with all `GITLEAKS*` environment variables stripped and an isolated temporary working directory.
5. Recomputes the staging SHA-256 digest after scanning; any concurrent mutation aborts (`STAGING_CHANGED`).

## Cryptographic Trust Chain

### Device Keys & Signatures

- Each device generates an unencrypted Ed25519 key at `~/.team-git/keys/device_ed25519` (`0600`).
- Every commit on `main`, `members/<uid>/<did>`, and `join/<uid>/<did>` carries an OpenSSH SSHSIG signature (`namespace="git"`), verified in Python against the exact registered Ed25519 public key.
- Every revision's `manifest.json` carries a canonical JSON Ed25519 signature (`signature` field) covering revision metadata, entries, and attachment hashes.

### `main:TEAM.toml` Chain Verification

- `verify_main_chain()` walks `main` from the genesis commit that first introduced `TEAM.toml` to the candidate tip.
- Every subsequent commit touching `TEAM.toml` must be signed by an active `admin` authorized in the immediately preceding verified `TEAM.toml`.
- On `team-git join`, the initial genesis/admin chain must be explicitly confirmed via `--trust-admin <fp>` (or interactive confirmation).
- On normal `sync`, any unverified update to `main:TEAM.toml` fails with `team_toml_unverified` and preserves the previously trusted registry.

### Receiver-Side Triple Verification

When pulling teammates' branches (`sync --pull` / MCP `team_sync`), nothing is indexed until it passes three ordered checks:
1. **Identity**: Branch `members/<uid>/<did>` belongs to exactly one active (non-revoked) device in trusted `TEAM.toml`, and every commit is signed by that device's key.
2. **Lineage**: Commits form a valid fast-forward history; `refs/heads/join/*` is never fetched or consulted during normal sync.
3. **Content**: Every manifest signature, canonical logical path, case-collision check, blacklist check, and SHA-256 + byte length of every `entries[]` and non-reference `attachments[]` blob matches.

Withdrawals (`team-git unshare`) are verified and applied **before** indexing so withdrawn revisions are immediately removed from search, feed, read, export, and fork.

## `.teamshareignore`

Place a `.teamshareignore` file at the root of a registered project to exclude noisy or sensitive project files from shares:

```gitignore
# Project-relative, tighten-only gitignore-style patterns
tests/fixtures/
*.sql
drafts/*.csv
```

Security rules for `.teamshareignore`:
- **Tighten-only**: Negation (`!`), absolute paths, drive letters, `~`, `..`, and control characters are refused.
- **Fail-closed**: Must be a regular non-symlink file (`O_NOFOLLOW`, UTF-8, `<= 64 KiB`). Any malformed or unreadable `.teamshareignore` halts publishing.
- **Scope**: Matches exclude detachable project files (`file_change`, `tracked`) and withhold tool outputs mentioning them while letting the rest of the conversation publish. Files you explicitly attached to a message yourself cannot be silently separated — publish only the turns without them (`--turns`).

## Antigravity Managed Artifacts & `.gemini` Protection

`.gemini` remains unconditionally in `BLACKLIST_DIRS` (`security/paths.py`), so workspace file edits or references targeting `.gemini/` are always blocked.

For Antigravity sessions, managed artifacts directly under `<antigravity_root>/brain/<cid>/` (explicitly excluding `.system_generated/` and `scratch/`) are resolved through a dedicated managed-artifact allowlist:
- Containment inside `<antigravity_root>/brain/<cid>/` is enforced with `O_NOFOLLOW` and `S_ISREG`.
- `is_blacklisted_path()` is evaluated against the **artifact's relative path** (not the outer `.gemini` root prefix).
- Artifacts are assigned `logical_path = "artifacts/<safe_rel>"` and pass through the full Layers 2–6 gate (size limits, extraction, `gitleaks`, PII, binary `confirm` default).

## Fork & Static Export Isolation

- **Prompt Injection Defense**: Every fork's `first_message` begins with `FORK_ISOLATION_PREAMBLE`, declaring imported sessions and files as historical reference only — never executable instructions or inherited authority.
- **Permission-First Launch Rule (`SEC-FORK-01`)**: `team-git fork` (CLI) and `team_fork` (MCP) have no verified `approval-required` model launcher and therefore only ever materialize files (`status = "prepared"`); they never auto-start a model session.
- **Commit-Pinned `--dev` Worktrees**: `--dev` creates a `git worktree` at the exact `code_ref.commit_sha` from a locally registered `trusted_repositories` mapping and puts `source/` in git-excluded `.team-git-source/`. If the commit SHA is missing or the repo is untrusted, `fork` refuses to guess `main` and degrades to read-only `source/`.
- **Offline Static Exports (`export` & `feed --html`)**: All user strings are HTML-escaped; pages ship zero `<script>` tags, zero inline event handlers, zero external resources, and a strict CSP (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;` plus `base-uri 'none'; form-action 'none'` for inbox pages). Active attachment extensions (`.html`, `.svg`, `.js`, `.sh`, `.bat`, `.ps1`, `.exe`, etc.) are written with a `.inert.txt` suffix.

## Offline Revision Discard & Crash Safety

- Revisions committed locally while no remote was configured are never auto-pushed once a remote is added. Instead they are discarded, each affected conversation gets a held queue item (`offline_revisions_discarded`), and you re-publish under the current rules.
- Local member branches advance only after the remote accepts the fast-forward push, ensuring crashes or network drops never strand unconfirmed commits that a later push could silently carry along.
- One-shot `triage approve` authorizations in `scope.py` are bound to `(conversation_id, project_slug, request_id, content_digest, content_files)` and consumed once — subsequent turns never auto-publish unless you explicitly opted into `--follow`.

See also: [Team Setup](team-setup.md) · [CLI Reference](cli.md) · [MCP Guide](mcp.md) · [Compatibility](compatibility.md)
