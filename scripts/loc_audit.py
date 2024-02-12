#!/usr/bin/env python3
"""Private production line-of-code and disk-budget auditor for Quietframe."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
PROD_DIRS = [ROOT / "crates", ROOT / "web" / "src", ROOT / "extensions"]
VALID_EXTS = {".rs", ".ts", ".js", ".css", ".html"}


def count_file(path: Path) -> tuple[int, int]:
    total = 0
    substantive = 0
    in_test_mod = False
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        total += 1
        stripped = raw.strip()
        if path.suffix == ".rs" and stripped.startswith("#[cfg(test)]"):
            in_test_mod = True
        if in_test_mod:
            continue
        if not stripped:
            continue
        if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
            continue
        substantive += 1
    return total, substantive


def main() -> int:
    total_raw = 0
    total_sub = 0
    by_group: dict[str, int] = {}
    for base in PROD_DIRS:
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file() or p.suffix not in VALID_EXTS:
                continue
            if any(part in p.parts for part in ("tests", "dist", "node_modules", "rulesets", "fixtures")):
                continue
            raw, sub = count_file(p)
            total_raw += raw
            total_sub += sub
            rel = p.relative_to(ROOT)
            group = "/".join(rel.parts[:2])
            by_group[group] = by_group.get(group, 0) + sub
    print("Production LOC breakdown (excluding tests/comments/blanks/docs/generated):")
    for k, v in sorted(by_group.items()):
        print(f"  {k:28s}: {v:6d}")
    print(f"  TOTAL SUBSTANTIVE PROD      : {total_sub:6d} (raw non-test lines: {total_raw})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
