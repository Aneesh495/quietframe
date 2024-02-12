#!/usr/bin/env python3
"""Lint public documentation and source files for style rules and completeness."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
EM_DASH = "\u2014"
CHECK_DIRS = ["README.md", "STATUS.md", "Makefile", "crates", "web/src", "extensions", "docs"]


def main() -> int:
    violations: list[str] = []
    for entry in CHECK_DIRS:
        p = ROOT / entry
        if not p.exists():
            continue
        files = [p] if p.is_file() else sorted(p.rglob("*"))
        for f in files:
            if not f.is_file():
                continue
            if f.suffix not in {".md", ".rs", ".ts", ".js", ".dot", ".html", ".css", ".json", ""}:
                continue
            if any(part in f.parts for part in ("dist", "node_modules", "rendered", "captures")):
                continue
            text = f.read_text(encoding="utf-8", errors="ignore")
            for idx, line in enumerate(text.splitlines(), 1):
                if EM_DASH in line:
                    violations.append(f"{f.relative_to(ROOT)}:{idx}: contains em dash")
    if violations:
        print("Style lint violations found:")
        for v in violations[:50]:
            print(" ", v)
        return 1
    print("Docs & public copy style lint passed (0 em-dash violations).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
