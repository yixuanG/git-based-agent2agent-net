#!/usr/bin/env python3
"""Verify that every non-opt-in pytest file belongs to exactly one CI shard.

Usage:
    python3 ci/verify_test_partition.py               # verify partition (warns on not-yet-created files)
    python3 ci/verify_test_partition.py --strict      # fail if any declared shard file is missing on disk
    python3 ci/verify_test_partition.py --files S1    # print existing files assigned to shard S1
    python3 ci/verify_test_partition.py --list-shards # print configured shard names
"""

from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONFIG = REPO_ROOT / "ci" / "test-shards.toml"


def _norm(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _load_config(path: Path) -> tuple[dict[str, list[str]], list[str]]:
    raw = tomllib.loads(path.read_text(encoding="utf-8"))
    meta = raw.get("meta") or {}
    opt_in = [_norm(str(p)) for p in (meta.get("opt_in_excluded") or [])]
    shards_raw = raw.get("shards") or {}
    if not isinstance(shards_raw, dict) or not shards_raw:
        raise ValueError("ci/test-shards.toml must define at least one [shards.<name>] table")
    shards: dict[str, list[str]] = {}
    for name, body in shards_raw.items():
        if not isinstance(body, dict) or not isinstance(body.get("files"), list):
            raise ValueError(f"[shards.{name}] must contain a 'files' list")
        shards[str(name)] = [_norm(str(p)) for p in body["files"]]
    return shards, opt_in


def _resolve_pytest_cmd(repo_root: Path) -> list[str]:
    if importlib.util.find_spec("pytest") is not None and importlib.util.find_spec("zstandard") is not None:
        return [sys.executable, "-m", "pytest"]
    for candidate in (
        repo_root / ".venv" / "bin" / "pytest",
        repo_root / ".venv" / "Scripts" / "pytest.exe",
    ):
        if candidate.is_file():
            return [str(candidate)]
    uv = shutil.which("uv")
    if uv:
        return [uv, "run", "pytest"]
    if importlib.util.find_spec("pytest") is not None:
        return [sys.executable, "-m", "pytest"]
    found = shutil.which("pytest")
    if found:
        return [found]
    raise RuntimeError("pytest not found in current interpreter, .venv, uv, or PATH")


def _collect_pytest_files(repo_root: Path) -> tuple[set[str], int]:
    cmd = [*_resolve_pytest_cmd(repo_root), "--collect-only", "-q"]
    proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        raise RuntimeError(f"pytest collection failed with exit code {proc.returncode}")

    files: set[str] = set()
    test_count = 0
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if "::" not in line:
            continue
        file_part = _norm(line.split("::", 1)[0])
        if file_part.endswith(".py"):
            files.add(file_part)
            test_count += 1
    return files, test_count


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate CI test shard partitioning.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG, help="Path to test-shards.toml")
    parser.add_argument("--strict", action="store_true", help="Fail if any declared shard file is missing on disk")
    parser.add_argument("--files", metavar="SHARD", help="Print existing test files for the named shard")
    parser.add_argument("--list-shards", action="store_true", help="Print configured shard names")
    args = parser.parse_args(argv)

    shards, opt_in = _load_config(args.config)

    if args.list_shards:
        for name in shards:
            print(name)
        return 0

    if args.files:
        if args.files not in shards:
            sys.stderr.write(f"ERROR: unknown shard {args.files!r}; expected one of {', '.join(shards)}\n")
            return 1
        existing = [f for f in shards[args.files] if (REPO_ROOT / f).is_file()]
        missing = [f for f in shards[args.files] if not (REPO_ROOT / f).is_file()]
        if args.strict and missing:
            sys.stderr.write(f"ERROR: shard {args.files} lists missing files: {', '.join(missing)}\n")
            return 1
        if not existing:
            sys.stderr.write(f"ERROR: shard {args.files} has zero existing test files\n")
            return 1
        for path in existing:
            print(path)
        return 0

    errors: list[str] = []
    warnings: list[str] = []

    # 1. Check duplicates within shards, across shards, and overlaps with opt_in_excluded.
    seen_in_shard: dict[str, str] = {}
    opt_in_set: set[str] = set()
    for path in opt_in:
        if path in opt_in_set:
            errors.append(f"duplicate opt_in_excluded entry: {path}")
        opt_in_set.add(path)

    for shard_name, file_list in shards.items():
        local_seen: set[str] = set()
        existing_in_shard = 0
        for path in file_list:
            if path in local_seen:
                errors.append(f"duplicate entry in shard {shard_name}: {path}")
                continue
            local_seen.add(path)
            if path in opt_in_set:
                errors.append(f"file listed in both shard {shard_name} and opt_in_excluded: {path}")
            if path in seen_in_shard:
                errors.append(f"file assigned to multiple shards ({seen_in_shard[path]} and {shard_name}): {path}")
            else:
                seen_in_shard[path] = shard_name
            if (REPO_ROOT / path).is_file():
                existing_in_shard += 1
            else:
                msg = f"declared file in shard {shard_name} does not exist yet: {path}"
                if args.strict:
                    errors.append(msg)
                else:
                    warnings.append(msg)
        if existing_in_shard == 0:
            errors.append(f"shard {shard_name} has zero existing test files on disk")

    for path in sorted(opt_in_set):
        if not (REPO_ROOT / path).is_file():
            msg = f"opt_in_excluded file does not exist on disk: {path}"
            if args.strict:
                errors.append(msg)
            else:
                warnings.append(msg)

    # 2. Run actual `pytest --collect-only -q` and compare collected files against shards.
    try:
        collected_files, test_count = _collect_pytest_files(REPO_ROOT)
    except RuntimeError as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if not collected_files:
        errors.append("pytest --collect-only returned zero test files")

    # Also cross-check tests/test_*.py on disk so no broken test file slips by silently.
    disk_test_files = {_norm(str(p.relative_to(REPO_ROOT))) for p in (REPO_ROOT / "tests").glob("test_*.py")}
    all_expected = collected_files | disk_test_files

    for path in sorted(all_expected):
        if path in opt_in_set:
            continue
        if path not in seen_in_shard:
            errors.append(f"unassigned test file (add to ci/test-shards.toml or opt_in_excluded): {path}")

    for warn in warnings:
        print(f"NOTE: {warn}")

    if errors:
        for err in errors:
            sys.stderr.write(f"ERROR: {err}\n")
        return 1

    covered_existing = sorted(f for f in seen_in_shard if (REPO_ROOT / f).is_file())
    print(
        f"OK: {len(shards)} shards cover {len(covered_existing)} test files "
        f"({test_count} collected tests; {len(opt_in_set)} opt-in excluded)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
