#!/usr/bin/env python3
"""Render all Graphviz .dot diagrams in docs/diagrams/ to SVG and PNG."""
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "docs" / "diagrams"
OUT_DIR = DIAG_DIR / "rendered"


def main() -> int:
    if not DIAG_DIR.exists():
        print("No docs/diagrams directory yet; skipping render.")
        return 0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    dots = sorted(DIAG_DIR.glob("*.dot"))
    for d in dots:
        svg = OUT_DIR / f"{d.stem}.svg"
        png = OUT_DIR / f"{d.stem}.png"
        subprocess.run(["dot", "-Tsvg", str(d), "-o", str(svg)], check=True)
        subprocess.run(["dot", "-Tpng", str(d), "-o", str(png)], check=True)
    print(f"Rendered {len(dots)} diagrams into {OUT_DIR.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
