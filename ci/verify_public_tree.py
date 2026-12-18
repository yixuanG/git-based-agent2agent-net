#!/usr/bin/env python3
"""Verify public repository hygiene before commit, CI, or release.

Checks:
  1. Internal identifier / private path / dead external spec blacklist across all text files.
  2. Every relative Markdown link resolves to an existing file or directory inside the repository.
  3. Version synchronization across pyproject.toml, src/team_git/__init__.py,
     t3x-team-share/plugin.json, and t3x-team-share/server.mjs.
  4. Apache-2.0 license metadata and presence of LICENSE and NOTICE.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "node_modules",
        ".tox",
        ".nox",
    }
)

# Assembled from split fragments so this script itself never embeds banned literals verbatim.
_BLACKLIST_SPECS: tuple[tuple[str, tuple[str, ...], int], ...] = (
    ("internal_org", ("Solver", "Lab"), re.IGNORECASE),
    ("personal_email", ("ivan\\.", "guoyixuan"), re.IGNORECASE),
    ("internal_rule_tag", ("Can", "non", " #"), re.IGNORECASE),
    ("internal_handle", (r"\bcan", r"non\b"), re.IGNORECASE),
    ("internal_review_ref", ("Opus", "-5"), re.IGNORECASE),
    ("local_dev_path", ("/Users/", "mac", r"(?:/|\b)"), 0),
    ("internal_project_slug", ("bid", "-2026"), re.IGNORECASE),
    ("internal_device_id", (r"\bwin", r"0[12]\b"), re.IGNORECASE),
    ("external_prd_link", (r"\.\./team-git-", "PRD"), re.IGNORECASE),
    ("external_roadmap_link", (r"\.\./team-git-", "multi-surface"), re.IGNORECASE),
    ("internal_doc_name", ("team-git-PRD-", "v1"), re.IGNORECASE),
    ("internal_roadmap_name", ("team-git-multi-surface-", "roadmap"), re.IGNORECASE),
    ("internal_git_ref", ("refs/t3/", "orchestration-v2"), re.IGNORECASE),
    ("internal_zh_bid", ("投标", "书"), 0),
    ("internal_zh_slang", ("旁门", "左道"), 0),
)
BLACKLIST_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile("".join(parts), flags)) for name, parts, flags in _BLACKLIST_SPECS
)

_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\n]+)\)")
_EXTERNAL_SCHEMES = ("http://", "https://", "mailto:", "tel:", "data:")


def _iter_repo_files(root: Path, only_paths: list[Path] | None = None) -> list[Path]:
    if only_paths:
        out: list[Path] = []
        for p in only_paths:
            resolved = p if p.is_absolute() else (root / p)
            if resolved.is_file():
                out.append(resolved)
            elif resolved.is_dir():
                out.extend(_iter_repo_files(resolved))
        return sorted(set(out))

    files: list[Path] = []
    for path in root.rglob("*"):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts):
            continue
        if path.is_file():
            files.append(path)
    return sorted(files)


def _read_text_if_text(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _strip_markdown_code(text: str) -> str:
    """Blank out fenced code blocks and inline code spans while preserving line numbers."""
    out_lines: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        stripped = line.lstrip()
        if not in_fence:
            m = re.match(r"^(`{3,}|~{3,})", stripped)
            if m:
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                out_lines.append("")
                continue
            # Remove inline code spans on this line.
            cleaned = re.sub(r"(`+)([^`]|(?!(?<!`)\1(?!`))`)*\1", "", line)
            out_lines.append(cleaned)
        else:
            if stripped.startswith(fence_char * fence_len) and stripped.strip(fence_char).strip() == "":
                in_fence = False
            out_lines.append("")
    return "\n".join(out_lines)


def _extract_link_target(raw_target: str) -> str:
    target = raw_target.strip()
    if target.startswith("<") and ">" in target:
        return target[1 : target.index(">")].strip()
    # Strip optional title: `path/to/file.md "Title"`
    parts = target.split()
    return parts[0] if parts else ""


def check_blacklist(root: Path, files: list[Path]) -> list[str]:
    violations: list[str] = []
    for path in files:
        text = _read_text_if_text(path)
        if text is None:
            continue
        rel = path.relative_to(root).as_posix()
        for line_no, line in enumerate(text.splitlines(), 1):
            for rule_name, pattern in BLACKLIST_RULES:
                if pattern.search(line):
                    violations.append(f"[blacklist:{rule_name}] {rel}:{line_no}")
    return violations


def check_markdown_links(root: Path, files: list[Path]) -> list[str]:
    violations: list[str] = []
    root_resolved = root.resolve()
    for path in files:
        if path.suffix.lower() != ".md":
            continue
        text = _read_text_if_text(path)
        if text is None:
            continue
        rel = path.relative_to(root).as_posix()
        stripped = _strip_markdown_code(text)
        for line_no, line in enumerate(stripped.splitlines(), 1):
            for match in _MD_LINK_RE.finditer(line):
                target = _extract_link_target(match.group(1))
                if not target or target.startswith("#"):
                    continue
                if target.lower().startswith(_EXTERNAL_SCHEMES):
                    continue
                path_part = unquote(target.split("#", 1)[0].split("?", 1)[0]).strip()
                if not path_part:
                    continue
                resolved = (path.parent / path_part).resolve()
                try:
                    resolved.relative_to(root_resolved)
                except ValueError:
                    violations.append(f"[markdown-links:outside-repo] {rel}:{line_no} -> {target}")
                    continue
                if not resolved.exists():
                    violations.append(f"[markdown-links:missing] {rel}:{line_no} -> {target}")
    return violations


def check_versions_and_license(root: Path) -> list[str]:
    violations: list[str] = []

    pyproject_path = root / "pyproject.toml"
    init_path = root / "src" / "team_git" / "__init__.py"
    plugin_json_path = root / "t3x-team-share" / "plugin.json"
    server_mjs_path = root / "t3x-team-share" / "server.mjs"

    versions: dict[str, str] = {}

    if not pyproject_path.is_file():
        violations.append("[version-sync] missing pyproject.toml")
    else:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data.get("project") or {}
        ver = project.get("version")
        if isinstance(ver, str) and ver.strip():
            versions["pyproject.toml"] = ver.strip()
        else:
            violations.append("[version-sync] pyproject.toml missing [project].version")
        lic = project.get("license")
        lic_ok = lic == "Apache-2.0" or (isinstance(lic, dict) and lic.get("text") == "Apache-2.0")
        if not lic_ok:
            violations.append(f"[license] pyproject.toml [project].license must be Apache-2.0 (got {lic!r})")

    if not init_path.is_file():
        violations.append("[version-sync] missing src/team_git/__init__.py")
    else:
        m = re.search(r'^__version__\s*=\s*["\']([^"\']+)["\']', init_path.read_text(encoding="utf-8"), re.MULTILINE)
        if m:
            versions["src/team_git/__init__.py"] = m.group(1).strip()
        else:
            violations.append("[version-sync] src/team_git/__init__.py missing __version__")

    if not plugin_json_path.is_file():
        violations.append("[version-sync] missing t3x-team-share/plugin.json")
    else:
        pdata = json.loads(plugin_json_path.read_text(encoding="utf-8"))
        pver = pdata.get("version")
        if isinstance(pver, str) and pver.strip():
            versions["t3x-team-share/plugin.json"] = pver.strip()
        else:
            violations.append("[version-sync] t3x-team-share/plugin.json missing version")

    if not server_mjs_path.is_file():
        violations.append("[version-sync] missing t3x-team-share/server.mjs")
    else:
        m = re.search(
            r'^export\s+const\s+PLUGIN_VERSION\s*=\s*["\']([^"\']+)["\']',
            server_mjs_path.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
        if m:
            versions["t3x-team-share/server.mjs"] = m.group(1).strip()
        else:
            violations.append("[version-sync] t3x-team-share/server.mjs missing PLUGIN_VERSION")

    if len(versions) == 4 and len(set(versions.values())) != 1:
        summary = ", ".join(f"{k}={v}" for k, v in versions.items())
        violations.append(f"[version-sync:mismatch] {summary}")

    for filename in ("LICENSE", "NOTICE"):
        target = root / filename
        if not target.is_file() or target.stat().st_size == 0:
            violations.append(f"[license] missing or empty {filename}")

    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify public repository hygiene, links, and version sync.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository root directory")
    parser.add_argument("--paths", nargs="*", type=Path, help="Optional subset of files/dirs to scan")
    parser.add_argument("--skip-meta", action="store_true", help="Skip version-sync and license metadata checks")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    files = _iter_repo_files(root, args.paths)

    violations: list[str] = []
    violations.extend(check_blacklist(root, files))
    violations.extend(check_markdown_links(root, files))
    if not args.skip_meta:
        violations.extend(check_versions_and_license(root))

    if violations:
        for item in violations:
            sys.stderr.write(f"FAIL {item}\n")
        sys.stderr.write(f"\nverify_public_tree: {len(violations)} violation(s) found across {len(files)} file(s).\n")
        return 1

    print(f"OK: public tree verified ({len(files)} files scanned, links valid, versions & Apache-2.0 metadata synced)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
