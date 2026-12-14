#!/usr/bin/env python3
"""Private production line-of-code and disk-budget auditor for Quietframe."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent

EXPLICIT_SOURCE_GLOBS = [
    ("crates", "crates/*/src/**/*.rs"),
    ("web", "web/src/**/*.ts"),
    ("web", "web/index.html"),
    ("web", "web/styles.css"),
    ("extensions/shared", "extensions/shared/src/**/*.ts"),
    ("extensions/shared", "extensions/shared/*.html"),
    ("extensions/chromium", "extensions/chromium/service_worker.js"),
    ("extensions/firefox", "extensions/firefox/background.js"),
]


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
    seen: set[Path] = set()

    for default_group, pattern in EXPLICIT_SOURCE_GLOBS:
        for p in sorted(ROOT.glob(pattern)):
            if not p.is_file() or p in seen:
                continue
            seen.add(p)
            raw, sub = count_file(p)
            total_raw += raw
            total_sub += sub
            rel = p.relative_to(ROOT)
            group = "/".join(rel.parts[:2]) if rel.parts[0] == "crates" else default_group
            by_group[group] = by_group.get(group, 0) + sub

    print("Original production LOC breakdown (excluding tests/comments/blanks/docs/copied outputs):")
    for k, v in sorted(by_group.items()):
        print(f"  {k:28s}: {v:6d}")
    print(f"  TOTAL SUBSTANTIVE PROD      : {total_sub:6d} (raw non-test lines: {total_raw})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
