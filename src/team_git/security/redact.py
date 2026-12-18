"""Deterministic text redaction, tool-output withholding and residual high-risk scanning.

Findings and residual results only ever carry rule IDs and counts. The matched text is never returned or logged.
Patterns use ASCII look-arounds rather than ``\\b`` because CJK characters are ``\\w`` in Python: ``密钥sk-...``
has no word boundary before ``sk-`` and would otherwise leak.
"""

from __future__ import annotations

import base64
import json
import os
import re
import unicodedata
from collections.abc import Callable, Mapping
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import quote

from team_git.security.paths import is_blacklisted_path

WITHHELD_PLACEHOLDER = "[WITHHELD: sensitive-file]"
USER_HOME_PLACEHOLDER = "<USER_HOME>"
MIN_ENV_SECRET_LEN = 8

_B = r"(?<![A-Za-z0-9_])"  # ASCII-only left boundary
_E = r"(?![A-Za-z0-9_])"


def _password_re() -> re.Pattern[str]:
    """A labelled password in any shape: quoted to its closing quote, otherwise up to whitespace or non-ASCII text.

    Type annotations, placeholders and references to configuration (``password: string``, ``pwd = os.environ[...]``)
    are not values. A quote inside an unquoted value ends it only when followed by a delimiter, so no tail survives.
    """
    label = (
        r"(?P<label>(?<![A-Za-z])(?:[A-Za-z0-9]+[_-])*(?:password|passwd|passphrase|pwd|密码|口令)"
        r"\\*[\"'`]?\s*(?:[:：]=?|={1,3}>?|是|为)\s*)"
    )
    not_value = (
        r"(?!\\*[\"'`]?(?:\[REDACTED|\[WITHHELD|(?:string|str|text|none|null|nil|undefined|true|false|bool|boolean|required"
        r"|optional|any|bytes|secretstr|varchar|char|password|passwd|x{3,}|\*{3,}|\.{3,})"
        r"(?=[\s\"'`,;:.)\]}|?\\]|(?-i:[^\x00-\x7f])|$)))"
        r"(?!(?:os|process|settings|config|cfg|self|this|env|secrets|app|ctx|args|options|params|request|form|data)\.[A-Za-z_])"
        r"(?!(?:getpass|input|prompt|getenv|env|ask\w*|read\w*|load\w*|get\w*|hash\w*)\s*\()"
        r"(?!\$\{|\{\{|<[a-z_ -]+>|~[/\\]|/(?:users|home|var|tmp|private|opt|etc|mnt|volumes)/|[a-z]:\\)"
    )
    quoted = r"\\*(?P<q>[\"'`])(?:(?!(?P=q))[^\n]){3,}(?P=q)"
    # Case folding is off here: under IGNORECASE "s" and "k" also match U+017F/U+212A and would end the value early.
    bare = r"(?-i:[^\s\"'`\u0080-\U0010ffff]|(?<=[\x21-\x7e])[\"'`](?=[^\s,;:)\]}\"'`\u0080-\U0010ffff])){3,}"
    return re.compile(f"(?i){label}{not_value}(?:{quoted}|{bare})")


# (rule_id, pattern, replacement)
_SECRET_RULES: list[tuple[str, re.Pattern[str], str]] = [
    (
        "private-key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----"
            r"(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|.*\Z)",
            re.DOTALL,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    ("private-key", re.compile(r"b3BlbnNzaC1rZXktdjE[A-Za-z0-9+/=\s]{40,}"), "[REDACTED_PRIVATE_KEY]"),
    ("api-key", re.compile(_B + r"sk-(?:ant-|proj-|svcacct-|or-)?[A-Za-z0-9_-]{20,}"), "[REDACTED_API_KEY]"),
    ("google-key", re.compile(_B + r"AIza[0-9A-Za-z_-]{30,}"), "[REDACTED_GOOGLE_KEY]"),
    (
        "google-oauth",
        re.compile(_B + r"(?:GOCSPX-[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z_-]{20,})"),
        "[REDACTED_GOOGLE_KEY]",
    ),
    (
        "github-token",
        re.compile(_B + r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
        "[REDACTED_GITHUB_TOKEN]",
    ),
    ("gitlab-token", re.compile(_B + r"gl(?:pat|ptt|dt|rt|cbt)-[A-Za-z0-9_-]{20,}"), "[REDACTED_GITLAB_TOKEN]"),
    ("slack-token", re.compile(_B + r"xox[abeoprs]-[A-Za-z0-9-]{10,}"), "[REDACTED_SLACK_TOKEN]"),
    (
        "webhook-url",
        re.compile(
            r"https://(?:hooks\.slack\.com/services/|(?:open|www)\.(?:feishu\.cn|larksuite\.com)/open-apis/bot/v2/hook/"
            r"|oapi\.dingtalk\.com/robot/send\?access_token=|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send\?key=)"
            r"[A-Za-z0-9/_=-]{16,}"
        ),
        "[REDACTED_WEBHOOK]",
    ),
    ("aws-key", re.compile(_B + r"(?:AKIA|ASIA)[0-9A-Z]{16}" + _E), "[REDACTED_AWS_KEY]"),
    ("cloud-key", re.compile(_B + r"(?:LTAI[A-Za-z0-9]{12,30}|AKID[A-Za-z0-9]{32})" + _E), "[REDACTED_CLOUD_KEY]"),
    ("stripe-key", re.compile(_B + r"(?:sk|rk|whsec)_(?:live_|test_)?[A-Za-z0-9]{20,}"), "[REDACTED_STRIPE_KEY]"),
    (
        "registry-token",
        re.compile(
            _B + r"(?:npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{40,}|hf_[A-Za-z0-9]{30,}|dckr_pat_[A-Za-z0-9_-]{20,})"
        ),
        "[REDACTED_TOKEN]",
    ),
    ("jwt", re.compile(_B + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    ("jwt", re.compile(_B + r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"), "[REDACTED_JWT]"),
    (
        "url-credentials",
        re.compile(r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{1,15}://)[^\s/:@\[\]]{0,64}:[^\s/@\[\]]{1,256}@"),
        r"\1[REDACTED_CREDENTIALS]@",
    ),
    (
        "bearer-token",
        re.compile(r"(?i)(?<![A-Za-z0-9])((?:bearer|basic)\s+)(?=[A-Za-z0-9_\-./+=]*[0-9])[A-Za-z0-9_\-./+=]{16,}"),
        r"\1[REDACTED]",
    ),
    (
        "credential-assignment",
        re.compile(
            r"(?i)((?:api[_-]?key|access[_-]?key(?:[_-]?id)?|(?:access|auth|refresh|session|bot|api|id)[_-]?token"
            r"|(?:client|app|api|shared)[_-]?secret|secret[_-]?(?:access[_-]?)?key|private[_-]?key|encryption[_-]?key"
            r"|authorization|密钥|令牌)"
            r"[\"']?\s*(?:[:=：]|=>|是|为)\s*[\"'`]?(?:Bearer\s+)?)"
            r"(?!\[REDACTED)"
            # `api_key = settings.API_KEY` is a reference, not a value.
            r"(?!(?:os|process|settings|config|cfg|self|this|env|secrets|app|ctx|args|options|params|request)\.[A-Za-z_])"
            r"[A-Za-z0-9_\-./+=!@#$%^&*~]{12,}"
        ),
        r"\1[REDACTED]",
    ),
    (
        "authorization-header",
        re.compile(
            r"(?i)((?<![A-Za-z])(?:proxy-)?authorization\\*[\"']?\s*[:=：]\s*\\*[\"'`]?"
            r"(?:bearer|basic|token|digest|apikey|negotiate)\s+)(?!\[REDACTED)[^\s\"'`,]{3,}"
        ),
        r"\1[REDACTED]",
    ),
    ("password", _password_re(), r"\g<label>[REDACTED]"),
]

# ---------------------------------------------------------------------------
# Chinese PII
# ---------------------------------------------------------------------------

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK = "10X98765432"
_SEP = r"[ \t\u00a0-]?"
_ID_RE = re.compile(rf"(?<!\d)(?:[1-9]\d{{5}}){_SEP}(?:(?:18|19|20)\d{{6}}){_SEP}\d{{3}}[\dXx](?![\dXx])")
_CARD_RE = re.compile(
    rf"(?<!\d)(?<!\d[.-])[2-69]\d{{3}}(?:{_SEP}\d{{4}}){{2}}{_SEP}\d{{4}}(?:{_SEP}\d{{1,3}})?(?!\d)(?!-\d)"
)
_PHONE_RE = re.compile(rf"(?<!\d)(?<!\d\.)(?:(?:\+|00)?86{_SEP})?1[3-9]\d(?:{_SEP}\d{{4}}){{2}}(?!\d)(?!\.\d)")
_HEX_TOKEN_RE = re.compile(r"[0-9A-Fa-f]{20,}")


def _digits(s: str) -> str:
    return re.sub(r"[^0-9Xx]", "", s)


def is_valid_cn_id(number: str) -> bool:
    """Mainland 18-digit resident ID: region/birth date plausibility plus the GB 11643 check digit."""
    n = _digits(number).upper()
    if len(n) != 18 or not n[:17].isdigit():
        return False
    try:
        born = date(int(n[6:10]), int(n[10:12]), int(n[12:14]))
    except ValueError:
        return False
    if not date(1850, 1, 1) <= born <= date(2100, 1, 1):
        return False
    return _ID_CHECK[sum(int(d) * w for d, w in zip(n[:17], _ID_WEIGHTS, strict=True)) % 11] == n[17]


def is_luhn_valid(number: str) -> bool:
    ds = [int(c) for c in number if c.isdigit()]
    if not 16 <= len(ds) <= 19 or len(set(ds)) == 1:
        return False
    total = 0
    for i, d in enumerate(reversed(ds)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _inside_hash(m: re.Match[str]) -> bool:
    """True when the digits are part of a long hexadecimal token (sha256, object id), not a personal number."""
    text, start, end = m.string, m.start(), m.end()
    while start > 0 and text[start - 1] in "0123456789abcdefABCDEF":
        start -= 1
    while end < len(text) and text[end] in "0123456789abcdefABCDEF":
        end += 1
    token = text[start:end]
    return bool(_HEX_TOKEN_RE.fullmatch(token)) and any(c.isalpha() for c in token)


# Ids this package allocates: ``new_opaque_id`` / ``_Ids`` (``<prefix>_`` + 16 hex) and device ids (``d`` + 12 hex).
# The left boundary also accepts a JSON escape, because ``\\nr_...`` puts a letter in front of the id.
_TEAM_ID_RE = re.compile(
    r"(?:(?<![0-9A-Za-z_])|(?<=\\[nrt]))(?:(?:c|e|f|k|r|rq|s|sh|t)_([0-9a-f]{16})|d([0-9a-f]{12}))(?![0-9A-Za-z_])"
)
_ID_FIELD_BEFORE_RE = re.compile(
    r"\"(?:(?:parent|child|anchor|origin)_)?(?:revision|share|event|stream|task|turn|conversation|request|fork|ref)_id\"\s*:\s*\"$"
)
_ID_PATH_BEFORE_RE = re.compile(r"(?:shares|withdrawals|subagents|sidechat|index/\d{4}-\d{2})/(?:sh_[0-9a-f]{16}/)?$")


def _inside_team_id(m: re.Match[str]) -> bool:
    """True when the digits lie entirely inside a team-git id.

    One hex letter in the suffix proves it is not a bare phone or card number. An all-digit suffix is trusted only as
    the value of an id field or as a segment of the repository layout; ``r_<card number>`` in prose is still a hit.
    """
    text, lo = m.string, max(0, m.start() - 96)
    for token in _TEAM_ID_RE.finditer(text[lo : m.end() + 24]):
        start, end = lo + token.start(), lo + token.end()
        if not (start <= m.start() and m.end() <= end):
            continue
        if any(c.isalpha() for c in token.group(1) or token.group(2)):
            return True
        before, after = text[lo:start], text[end : end + 5]
        return (after.startswith('"') and bool(_ID_FIELD_BEFORE_RE.search(before))) or (
            after.startswith(("/", ".json")) and bool(_ID_PATH_BEFORE_RE.search(before))
        )
    return False


def _is_basic_credential(m: re.Match[str]) -> bool:
    """``Basic dXNlcjpwYXNz`` decodes to ``user:pass``; "basic understanding" does not."""
    token = m.group(1)
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return False
    return ":" in decoded and decoded.isprintable()


# Pattern + semantic validator.
_VALIDATED_RULES: list[tuple[str, re.Pattern[str], Callable[[re.Match[str]], bool], str]] = [
    (
        "basic-auth",
        re.compile(r"(?i)(?<![A-Za-z0-9])basic\s+([A-Za-z0-9+/]{4,}={0,2})(?![A-Za-z0-9+/=])"),
        _is_basic_credential,
        "Basic [REDACTED]",
    ),
    ("pii-cn-id", _ID_RE, lambda m: not _inside_hash(m) and is_valid_cn_id(m.group(0)), "[REDACTED_ID_CARD]"),
    (
        "pii-bank-card",
        _CARD_RE,
        lambda m: not _inside_hash(m) and is_luhn_valid(m.group(0)) and not _inside_team_id(m),
        "[REDACTED_BANK_CARD]",
    ),
    ("pii-cn-phone", _PHONE_RE, lambda m: not _inside_hash(m) and not _inside_team_id(m), "[REDACTED_PHONE]"),
]

# ---------------------------------------------------------------------------
# Local environment secrets
# ---------------------------------------------------------------------------

_SENSITIVE_NAME_RE = re.compile(
    r"(?i)(?:key|token|secret|passw(?:or)?d|passphrase|pwd|credential|auth|cookie|session|private|dsn|webhook"
    r"|conn(?:ection)?_?str|database_url|db_url|redis_url|mongo)"
)
_SAFE_ENV_NAMES = frozenset(
    """PATH HOME SHELL USER LOGNAME USERNAME LANG LANGUAGE PWD OLDPWD TERM TERM_PROGRAM TERM_SESSION_ID TMPDIR TEMP TMP
    EDITOR VISUAL PAGER HOSTNAME SSH_AUTH_SOCK SSH_AGENT_PID GPG_TTY COLORTERM SHLVL DISPLAY XDG_SESSION_ID
    XDG_SESSION_TYPE XDG_SESSION_CLASS XDG_SESSION_DESKTOP DBUS_SESSION_BUS_ADDRESS SECURITYSESSIONID DESKTOP_SESSION
    GIT_CONFIG_KEY_0 GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_AUTHOR_DATE KEYTIMEOUT CLAUDE_CODE_SESSION_ID
    CLAUDE_SESSION_ID CODEX_THREAD_ID ITERM_SESSION_ID WT_SESSION""".split()
)
_PATHISH_SUFFIXES = ("_PATH", "_FILE", "_DIR", "_SOCK", "_HOME", "_ROOT", "_NAME", "_ID", "_TYPE", "_METHOD", "_MODE")


_LOCAL_PATH_VALUE_RE = re.compile(
    r"(?i)^(?:~[/\\]|\.{1,2}[/\\]|[a-z]:[/\\]|\\\\|file://"
    r"|/(?:users|home|root|etc|var|opt|usr|tmp|private|mnt|media|volumes|library|applications|run|srv|dev|proc)/)[^\s]*$"
)


def collect_sensitive_env_values(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Collect literal values of sensitive-looking environment variables for reverse lookup (kept in memory only)."""
    env = os.environ if environ is None else environ
    out: dict[str, str] = {}
    for name, value in env.items():
        upper = name.upper()
        if upper in _SAFE_ENV_NAMES or not isinstance(value, str):
            continue
        v = value.strip()
        if len(v) < MIN_ENV_SECRET_LEN or not _SENSITIVE_NAME_RE.search(name):
            continue
        if _LOCAL_PATH_VALUE_RE.match(v):  # e.g. GOOGLE_APPLICATION_CREDENTIALS: anonymized as a path instead
            continue
        if upper.endswith(_PATHISH_SUFFIXES) and ("/" in v or "\\" in v or "SECRET" not in upper):
            if not re.search(r"(?i)secret|password|access_key", name):
                continue
        out[name] = v
    return out


def _env_literals(env_secrets: Mapping[str, str] | None) -> list[str]:
    values = collect_sensitive_env_values() if env_secrets is None else dict(env_secrets)
    literals: set[str] = set()
    for raw in values.values():
        v = str(raw).strip()
        if len(v) < MIN_ENV_SECRET_LEN or _LOCAL_PATH_VALUE_RE.match(v):
            continue
        # Common re-encodings a transcript may contain.
        literals.update({v, json.dumps(v, ensure_ascii=False)[1:-1], json.dumps(v)[1:-1]})
        for encoded in (quote(v, safe=""), quote(v, safe="/")):
            literals.update({encoded, re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), encoded)})
        data = v.encode("utf-8")
        literals.add(base64.b64encode(data).decode("ascii").rstrip("="))
        literals.add(base64.urlsafe_b64encode(data).decode("ascii").rstrip("="))
    return sorted((x for x in literals if len(x) >= MIN_ENV_SECRET_LEN), key=lambda x: (-len(x), x))


def _term_patterns(forbidden_terms: list[str] | None) -> list[re.Pattern[str]]:
    terms = {t.strip() for t in forbidden_terms or [] if isinstance(t, str) and t.strip()}
    pats = []
    for term in sorted(terms, key=lambda t: (-len(t), t)):
        body = r"\s+".join(re.escape(p) for p in term.split())
        if term.isascii():  # "cat" must not hit "category"
            left = _B if re.match(r"[A-Za-z0-9_]", term) else ""
            right = _E if re.search(r"[A-Za-z0-9_]$", term) else ""
            body = left + body + right
        pats.append(re.compile(body, re.IGNORECASE))
    return pats


# ---------------------------------------------------------------------------
# User home anonymization
# ---------------------------------------------------------------------------

_HOME_RES = [
    re.compile(r"(?i)(?<![A-Za-z0-9])[A-Z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)(?!Public(?:[\\/]|$))[^\\/\s\"'`<>|:*?]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/(?:Users|home)/(?!Shared(?:/|$))[^/\s\"'`<>|:*?\\,;，。；）)\]}]+"),
    re.compile(r"(?<![A-Za-z0-9._-])/(?:mnt|media)/[a-z]/Users/[^/\s\"'`<>|:*?\\]+", re.IGNORECASE),
    re.compile(r"(?<![A-Za-z0-9])-Users-[A-Za-z0-9]+(?=-|$|[\s/\"'`])"),  # Claude's encoded project directories
]


def _home_patterns(home_dir: str | None) -> list[re.Pattern[str]]:
    home = home_dir if home_dir is not None else str(Path.home())
    home = home.rstrip("/\\")
    if len(home) < 4 or not re.search(r"[\\/]", home):
        return []
    tail = r"(?![A-Za-z0-9_.-])"
    flags = re.IGNORECASE if re.match(r"^[A-Za-z]:|^\\\\", home) else 0
    variants = {home, home.replace("\\", "/"), home.replace("\\", "\\\\")}
    pats = [re.compile(re.escape(v) + tail, flags) for v in sorted(variants, key=len, reverse=True)]
    encoded = re.sub(r"[^A-Za-z0-9]", "-", home)
    pats.append(re.compile(re.escape(encoded) + r"(?![A-Za-z0-9])"))
    return pats


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def redact_text(
    text: str,
    *,
    env_secrets: dict[str, str] | None = None,
    forbidden_terms: list[str] | None = None,
    home_dir: str | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Redact secrets, PII, forbidden terms and home paths.

    Returns ``(clean_text, findings)`` where each finding is ``{"rule_id", "category", "count"}``.
    ``env_secrets=None`` collects the current process environment.
    """
    if not text:
        return "", []
    counts: dict[tuple[str, str], int] = {}

    def note(rule: str, category: str, n: int) -> None:
        if n:
            counts[(rule, category)] = counts.get((rule, category), 0) + n

    out = text
    for literal in _env_literals(env_secrets):
        n = out.count(literal)
        if n:
            out = out.replace(literal, "[REDACTED_ENV_SECRET]")
            note("env-secret", "secret", n)
    for rule, pat, repl in _SECRET_RULES:
        out, n = pat.subn(repl, out)
        note(rule, "secret", n)
    for rule, pat, valid, repl in _VALIDATED_RULES:
        hits = 0

        def sub(m: re.Match[str], valid: Any = valid, repl: str = repl) -> str:
            nonlocal hits
            if not valid(m):
                return m.group(0)
            hits += 1
            return repl

        out = pat.sub(sub, out)
        note(rule, "pii" if rule.startswith("pii-") else "secret", hits)
    for pat in _term_patterns(forbidden_terms):
        out, n = pat.subn("[REDACTED_TERM]", out)
        note("forbidden-term", "policy", n)
    for pat in _home_patterns(home_dir):
        out, n = pat.subn("~", out)
        note("user-home", "path", n)
    for pat in _HOME_RES:
        out, n = pat.subn(USER_HOME_PLACEHOLDER, out)
        note("user-home", "path", n)
    findings = [{"rule_id": r, "category": c, "count": n} for (r, c), n in counts.items()]
    return out, findings


def _scan(text: str, literals: list[str], terms: list[re.Pattern[str]]) -> set[str]:
    hits: set[str] = set()
    if any(x in text for x in literals):
        hits.add("env-secret")
    for rule, pat, _ in _SECRET_RULES:
        if rule not in hits and pat.search(text):
            hits.add(rule)
    for rule, pat, valid, _ in _VALIDATED_RULES:
        if any(valid(m) for m in pat.finditer(text)):
            hits.add(rule)
    if any(p.search(text) for p in terms):
        hits.add("forbidden-term")
    return hits


def scan_residual_high_risk(
    text: str, *, env_secrets: dict[str, str] | None = None, forbidden_terms: list[str] | None = None
) -> list[str]:
    """Return sorted rule IDs still matching ``text``; the matched content is never exposed.

    The text is scanned raw and again after NFKC folding with invisible characters removed, so full-width digits or
    zero-width characters spliced into a secret are caught even though ``redact_text`` could not rewrite them.
    """
    if not text:
        return []
    literals = _env_literals(env_secrets)
    terms = _term_patterns(forbidden_terms)
    hits = _scan(text, literals, terms)
    folded = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    if folded != text:
        hits |= _scan(folded, literals, terms)
    return sorted(hits)


def scan_secret_tokens(text: str) -> list[str]:
    """Structured credential rules only (no PII heuristics); suitable for raw binary bytes decoded as latin-1."""
    skip = {"credential-assignment", "authorization-header", "password", "bearer-token", "url-credentials"}
    return sorted({rule for rule, pat, _ in _SECRET_RULES if rule not in skip and pat.search(text)})


# ---------------------------------------------------------------------------
# Tool events
# ---------------------------------------------------------------------------

_UNKNOWN_TOOLS = frozenset({"", "unknown", "unclassified", "none", "null"})
_PATH_TOKEN_SPLIT = re.compile(r"[\s\"'`=,;|&<>(){}\[\]，。；：、（）]+")
_BARE_SENSITIVE_RE = re.compile(
    r"(?i)^(?:\.env(?:\..+)?|\.envrc|id_(?:rsa|dsa|ecdsa|ed25519)(?:[._-].*)?|[^/]+\.(?:pem|p12|pfx|kdbx|ppk|keystore|jks)"
    r"|[^/]+\.sqlite[^/]*|credentials(?:\.[a-z0-9]+)?|\.netrc|\.npmrc|\.pypirc|\.pgpass|\.git-credentials"
    r"|[^/]+\.(?:key|db))$"
)
_CODE_MEMBER_RE = re.compile(r"(?i)^[a-z_$][\w$]*(?:\.[a-z_$][\w$]*)*\.(?:key|db)$")


def extract_sensitive_path_tokens(text: str, *, extra_ignore_patterns: list[str] | None = None) -> bool:
    """True when free-form tool text (command line, summary) mentions a blacklisted path."""
    for token in _PATH_TOKEN_SPLIT.split(text):
        token = token.strip(".:!?").strip() if not token.startswith(".") else token.rstrip(".:!?")
        if not token or token.startswith(("http://", "https://")):
            continue
        if "/" in token or "\\" in token:
            if is_blacklisted_path(token, extra_ignore_patterns)[0]:
                return True
        elif _BARE_SENSITIVE_RE.match(token) and token.lower() != "credentials" and not _CODE_MEMBER_RE.match(token):
            return True
        elif (
            extra_ignore_patterns
            and "." in token
            and is_blacklisted_path(token, extra_ignore_patterns)[1].startswith("teamshareignore")
        ):
            return True
    return False


def sanitize_tool_event(
    tool_name: str,
    tool_paths: list[str],
    text: str | None,
    *,
    extra_ignore_patterns: list[str] | None = None,
) -> tuple[str | None, bool]:
    """Withhold the whole block when a tool touched a sensitive path; drop output of unknown origin.

    Returns ``(text, withheld)``; ``(None, True)`` means "do not publish this event at all".
    """
    if any(is_blacklisted_path(p, extra_ignore_patterns)[0] for p in tool_paths or []):
        return WITHHELD_PLACEHOLDER, True
    if text and extract_sensitive_path_tokens(text, extra_ignore_patterns=extra_ignore_patterns):
        return WITHHELD_PLACEHOLDER, True
    if not isinstance(tool_name, str) or tool_name.strip().lower() in _UNKNOWN_TOOLS:
        return None, True
    return text, False


__all__ = [
    "USER_HOME_PLACEHOLDER",
    "WITHHELD_PLACEHOLDER",
    "collect_sensitive_env_values",
    "extract_sensitive_path_tokens",
    "is_luhn_valid",
    "is_valid_cn_id",
    "redact_text",
    "sanitize_tool_event",
    "scan_residual_high_risk",
    "scan_secret_tokens",
]
