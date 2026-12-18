# Security Policy

`team-git` is designed to fail closed whenever confidentiality, integrity, or consent cannot be verified locally. Before adopting `team-git` for your team, review both what it protects against and what remains outside its security boundary.

## Security Boundaries

| Area | What `team-git` Protects Against | What `team-git` Does **NOT** Protect Against |
|---|---|---|
| **Storage & Transport Confidentiality** | Local-only scanning before any bytes enter Git; no third-party SaaS servers or telemetry. | **No end-to-end encryption (E2EE).** Published bundles are signed plaintext Git objects. You must host the team data repo as a **private** repository over SSH or HTTPS TLS; anyone with read access to that repo (including the Git hosting provider) can read published shares. |
| **Post-Publish Deletion & Secret Rotation** | `team-git unshare` publishes a signed withdrawal marker; receivers apply withdrawals before indexing and hide withdrawn revisions from feed, search, read, export, and fork. | **Git history cannot be remotely erased.** Existing Git commits and teammates' clones still retain previously pushed objects. If a real secret is ever published, **revoke and rotate the secret immediately** and purge/recreate the data repository if necessary. |
| **Secret Scanning (`gitleaks`)** | **Mandatory fail-closed `gitleaks` gate** (`>= 8.19.0`, verified baseline `v8.30.1`) runs on extracted attachment text and on the final staging tree (`--ignore-gitleaks-allow`, sanitized `GITLEAKS*` env, pre/post SHA-256 staging digest check). There is no `--skip-gitleaks` bypass. Reading/pulling verified team shares remains available without `gitleaks` (`can_read=true`, `can_publish=false`). | No regex or scanner detects 100% of custom proprietary tokens, obfuscated secrets, or text rendered inside unscannable images/binaries (which is why unscannable binaries require explicit `--confirm-binary` confirmation by default). |
| **Built-in PII & Redaction** | Deterministic redaction of structured credentials, sensitive local environment variable values (raw, JSON-escaped, URL-encoded, Base64), home directory paths, custom `forbidden_terms`, plus validated PII detectors for **Mainland China mobile phone numbers**, **Mainland China 18-digit Resident ID numbers (GB 11643 checksum)**, and **Luhn-valid bank/payment card numbers (16–19 digits)**, followed by an NFKC + zero-width-stripped residual scan. | Built-in PII rules are **not** a general-purpose international DLP suite. Arbitrary regional identifiers (for example US SSNs, EU IBANs, passport numbers, or unstructured personal names/addresses) are not automatically detected unless you configure `forbidden_terms` in `TEAM.toml` / project config or exclude files via `.teamshareignore`. |
| **AI Model Autonomy** | **Models can never publish.** MCP (`actor="mcp"`) is hard-wired to hold `team_stage` requests (`mcp_requires_user_approval`), cannot approve triage/joins, cannot authorize binaries or gaps, and cannot register/unlock projects. Imported content is isolated as historical reference only (`FORK_ISOLATION_PREAMBLE`). | If a human grants an AI agent unrestricted shell execution outside `team-git` (for example letting the model run arbitrary `team-git push` or `git` commands directly in a terminal without approval), the model is acting with the human's OS shell privileges rather than through MCP. |
| **Membership & Integrity** | Ed25519 per-device keys, SSHSIG commits, signed `manifest.json`, admin-signed `main:TEAM.toml` signature chain, explicit TOFU (`--trust-admin`), dual-signed `refs/heads/join/*` isolated from normal `sync`, and receiver-side triple verification (identity, lineage, content hashes). | A compromised local OS account, a stolen unencrypted device private key (`~/.team-git/keys/device_ed25519`), or a compromised admin key controlling `main:TEAM.toml`. Revoke compromised device keys promptly via `team-git members revoke <uid/did>`. |
| **Cross-OS Files & Exports** | Symlink and Windows reparse-point blocking, `O_NOFOLLOW` descriptor-bound reads, `.teamshareignore` tighten-only enforcement, case/Unicode collision checks, static HTML strict CSP (`default-src 'none'`, zero `<script>`), and `.inert.txt` renaming of active attachment extensions. | Explicitly opening downloaded binary attachments or running untrusted code from a forked repository remains the user's responsibility. |

For full architectural details of every layer, see [docs/security-model.md](docs/security-model.md) and [docs/team-setup.md](docs/team-setup.md).

## Supported Versions

Security fixes are provided for the latest `1.4.x` release line.

| Version | Supported |
|---|---|
| `1.4.x` | Yes |
| `< 1.4.0` | No (pre-open-source internal baselines) |

## Reporting a Vulnerability

**Do NOT report security vulnerabilities in public GitHub Issues or Pull Requests.**

Please report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

- Open a private security advisory at:  
  `https://github.com/yixuanG/git-based-agent2agent-net/security/advisories/new`

Please include:
1. A clear description of the vulnerability and affected component (gate layer, adapter, join/verification protocol, CLI/MCP, static export, or optional T3 extension).
2. Minimal synthetic reproduction steps (never real user transcripts or live credentials).
3. Your `team-git --version`, OS, Python version, and `gitleaks version`.

We aim to acknowledge reports within **72 hours** and coordinate a fix and disclosure timeline with you before publishing an advisory.

## Safe Issue Reporting Rules (Public Issues)

When opening a public bug report or feature request on GitHub, **NEVER paste**:
- Real AI conversation transcripts, prompts, or file attachments
- API keys, tokens, passwords, private keys, or `.env` snippets
- Real team data repository URLs, internal organization names, or teammate identities
- Personal absolute paths or raw client SQLite/JSONL dumps

Instead:
- Use `team-git doctor --json` for status/error codes.
- For upstream client format drift (Claude Code, Codex, or Antigravity), run:
  ```bash
  team-git doctor --dump-schema --source antigravity
  ```
  `--dump-schema` emits strictly redacted structural metadata (table/column names, JSON key names, value types, and coarse counts — **zero** string values, titles, paths, or conversation IDs). See [docs/compatibility.md](docs/compatibility.md#diagnosing-client-format-drift) for details.
