# Team Setup & Membership Protocol

`team-git` uses a single private Git repository (your **Team Data Repo**) to coordinate membership and synchronize signed AI sessions without any central server.

## Repository Ref Layout & Trust Boundaries

| Git Ref | Purpose | Trust Model |
|---|---|---|
| `refs/heads/main` | Contains `TEAM.toml` — the canonical member & policy registry | Trusted ONLY after `verify_main_chain()` validates every commit from genesis along admin signatures + initial trust confirmation |
| `refs/heads/members/<uid>/<did>` | Published revisions, attachments, and signed withdrawals for one device | Trusted ONLY for active (non-revoked) devices in `TEAM.toml` after receiver-side triple verification |
| `refs/heads/join/<uid>/<did>` | Transient self-signed join request from a new device | **Never trusted automatically.** Self-signature proves key possession only. Completely ignored by normal `sync` and `fetch` |
| `refs/team-join/<uid>/<did>` | Admin-only local fetch namespace during `members pending/approve/reject` | Isolated from `refs/team-remote/*`, feed, search, and read indexes |

> **Never hand-edit `TEAM.toml`** in a text editor or GitHub/GitLab web UI. Any commit to `main` not signed by a currently active `admin` key fails `verify_main_chain()` (`team_toml_unverified`) and is rejected by all teammates.

## Dual Fingerprints

Every Ed25519 device key is identified by two exact representations of the same SHA-256 public-key digest:

- **`fingerprint`**: Standard OpenSSH format `SHA256:<base64-no-padding>` (matches `ssh-keygen -lf`).
- **`fingerprint_short`**: First 100 bits of the exact same SHA-256 digest encoded in Crockford Base32 as five 4-character uppercase groups (`XXXX-XXXX-XXXX-XXXX-XXXX`) for reliable out-of-band comparison.

Both formats are accepted by `--trust-admin` and `--fingerprint` (case-insensitive and hyphen-tolerant for `fingerprint_short`). Partial prefixes are **never** accepted, and `--yes` never bypasses fingerprint verification.

## 1. Bootstrapping a Team (First Admin)

Create an empty private Git repository, then run `init --bootstrap` on the first admin's device:

```bash
team-git init \
  --author alice \
  --device-id laptop-a \
  --team-repo-url git@github.com:YOUR_ORG/team-data.git \
  --team-name acme-eng \
  --bootstrap
```

This creates:
- `~/.team-git/keys/device_ed25519` (mode `0600` Ed25519 signing key)
- `~/.team-git/config.toml` and local bare mirror `~/.team-git/repo.git`
- An SSHSIG-signed genesis commit on `main` introducing `TEAM.toml` with `alice/laptop-a` as `role = "admin"`, and pushes it to the remote.

If the remote push fails, `init --bootstrap` exits with code `1` (`status = "error"`, `remote_confirmed = false`) so you never silently assume the team repo is ready.

## 2. Inviting a New Member (Online Flow)

### Step 1: Admin prints the invite command

```bash
team-git members invite
```

This outputs a ready-to-copy command pinned to the team's verified admin fingerprint:

```bash
team-git join git@github.com:YOUR_ORG/team-data.git --trust-admin XXXX-XXXX-XXXX-XXXX-XXXX
```

Send this command to the joining teammate over a trusted channel.

### Step 2: New member runs `team-git join`

```bash
team-git join git@github.com:YOUR_ORG/team-data.git \
  --author bob \
  --device-id desktop-b \
  --trust-admin XXXX-XXXX-XXXX-XXXX-XXXX
```

What happens locally during `join`:
1. Fetches `main` into a candidate ref and runs `verify_main_chain()`.
2. Verifies that `--trust-admin` matches an actual signing admin of the genesis/trusted chain (mismatch fails with `trust_mismatch`; on an interactive TTY without `--trust-admin`, displays the team name, genesis OID, and admin fingerprint and asks for explicit confirmation).
3. Generates Bob's local Ed25519 device key (if not yet present) and constructs a **dual-signed** orphan root commit containing only `join.json`:
   - Bound to `repo_binding.oid` (the genesis `TEAM.toml` commit OID on `main`),
   - Signed with a detached Ed25519 signature over `b"team-git/join/v1\x00" + canonical_json_bytes(...)`,
   - Signed at the Git layer with an SSHSIG commit signature by the exact same key,
   - Carries zero free-text fields and zero `role`/`admin`/`revoked` claims.
4. Pushes to `refs/heads/join/bob/desktop-b` with a create-only CAS lease (`--force-with-lease=refs/heads/join/bob/desktop-b:`).
5. Prints Bob's `fingerprint` and `fingerprint_short`.

Useful `join` flags:
- `--status`: Check whether your join request is pending or already approved on `main`.
- `--replace`: Refresh an expired (`> 7` days old) pending request using CAS lease on the observed OID (allowed **only** with the same public key; never resets a different key).
- `--offline [--out <file>]`: Skip pushing and write a `.team-git-join.json` file directly.

### Step 3: Out-of-band fingerprint verification

Bob sends his `fingerprint_short` (`YYYY-YYYY-YYYY-YYYY-YYYY`) to Alice via a trusted channel (encrypted chat, voice call, or in person).

### Step 4: Admin reviews and approves (or rejects)

On Alice's device:

```bash
# Fetch refs/heads/join/* into isolated refs/team-join/* and validate all 11 protocol checks
team-git members pending

# Approve after matching Bob's out-of-band fingerprint
team-git members approve bob/desktop-b --fingerprint YYYY-YYYY-YYYY-YYYY-YYYY
```

Optional flags on `members approve`:
- `--expected-oid <oid>`: Pin the exact join commit OID seen in `members pending`.
- `--role member|admin`: Grant admin rights (defaults to `member`).
- On an interactive TTY without `--fingerprint`, Alice is prompted to confirm the full fingerprint or the last 4-character group of `fingerprint_short`.

Atomic approval guarantees:
1. Acquires the local `team-admin` repository lock and confirms the caller holds explicit active `role == "admin"`.
2. Re-fetches and verifies `main` (aborts with `main_changed` if `main` diverged or `admin_changes_pending` if unpushed local admin commits exist).
3. Re-validates all 11 join checks (strict JSON schema, path/ref match, canonical Ed25519 key, fingerprint match, 32-byte nonce, 64-byte signature, UTC RFC3339 timestamp within `<= 5 min` future skew and `<= 7 days` age, genesis `repo_binding.oid`, detached Ed25519 payload signature, matching Git SSHSIG commit signature, and no privilege fields).
4. Commits updated `TEAM.toml` to a temporary candidate ref, verifies with `verify_main_chain()`, pushes `main` with CAS lease on the previous `main` OID, and advances local `main` only after the remote confirms.
5. Deletes remote `refs/heads/join/bob/desktop-b` using a CAS lease on the validated commit OID (preventing TOCTOU deletion of a newer request).

To reject a pending request:

```bash
team-git members reject bob/desktop-b [--expected-oid <oid>]
```

## 3. Offline Join Fallback (`.team-git-join.json`)

If a new member does not yet have Git push permission (for example, strict branch protection or a read-only onboarding phase), `team-git join` automatically writes a self-contained dual-signed `.team-git-join.json` file (returning `status = "ok"`, `state = "export_required"`, `join_file = ...`). You can also trigger this explicitly with `--offline`:

```bash
team-git join git@github.com:YOUR_ORG/team-data.git \
  --author bob \
  --device-id desktop-b \
  --trust-admin XXXX-XXXX-XXXX-XXXX-XXXX \
  --offline \
  --out bob-desktop-b.team-git-join.json
```

Bob sends `bob-desktop-b.team-git-join.json` to Alice and confirms his `fingerprint_short` out-of-band. Alice verifies the identical dual signatures and approves offline:

```bash
team-git members add \
  --from bob-desktop-b.team-git-join.json \
  --fingerprint YYYY-YYYY-YYYY-YYYY-YYYY \
  --role member
```

`--from -` also reads the bundle from stdin.

## 4. Listing, Revoking & Rotating Device Keys

Inspect current members:

```bash
team-git members list
```

Revoke a lost, decommissioned, or compromised device:

```bash
team-git members revoke bob/desktop-b
```

### Key Rotation Policy (No In-Place Rotation)

`team-git` **strictly refuses** changing the public key of an existing `(uid, did)` pair (`device_key_conflict`) and refuses re-enrolling a revoked `(uid, did)` (`device_revoked`).

**Why?** Every historical commit on `refs/heads/members/<uid>/<did>` is verified against that device's registered Ed25519 key in `TEAM.toml`. Overwriting the key in place would break cryptographic verification of every previous share published from that device.

**How to rotate a key:**
1. Admin revokes the old device ID: `team-git members revoke bob/desktop-b`
2. Member joins with a new device ID: `team-git join <repo> --author bob --device-id desktop-b2 --trust-admin <fp>`
3. Admin approves the new device ID: `team-git members approve bob/desktop-b2 --fingerprint <new-fp>`

## 5. Multi-Admin Governance & Legacy Compatibility

- Always designate at least **two** active admins (`--role admin`) so a single lost laptop cannot lock your team out of `main:TEAM.toml`.
- Only accounts with explicit `role == "admin"` in `TEAM.toml` can run `members approve`, `members reject`, `members add`, or `members revoke`.
- Legacy `team-git member` and `team-git revoke-member` aliases remain supported for automation backward compatibility, while enforcing the same no-key-rotation and push-error checks.
- Legacy `init` + `sync --pull` scripts without `--trust-admin` keep silent TOFU compatibility, recording `main_trust_origin = "tofu_silent"` and surfacing a `team_trust: warn` notice in `team-git doctor`.

## 6. Recommended Git Hosting Permissions

For a private GitHub / GitLab / Gitea repository:
- Restrict repository visibility to **Private** (team members only).
- Enable branch protection on `main` (forbid force-pushes and branch deletion; allow admins to push signed `TEAM.toml` commits).
- Allow team members to create and fast-forward push `members/*` and `join/*` branches (or restrict `join/*` and use the `--offline` `.team-git-join.json` flow).

See [Security Model](security-model.md) and [SECURITY.md](../SECURITY.md) for the complete cryptographic verification details.
