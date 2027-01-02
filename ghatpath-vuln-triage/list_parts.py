#!/usr/bin/env python3
"""Print every part (and version) in the booking-web and booking-api SBOMs.

Short-version step 2 helper:  python3 list_parts.py [--kit .]
Uses the finished loader in vulntriage.sbom (nested components included).
"""
import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from vulntriage.sbom import load_components  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--kit", type=Path, default=HERE)
    args = ap.parse_args()
    for name in ("booking-web", "booking-api"):
        app, comps = load_components(args.kit / "sboms" / f"{name}.cdx.json")
        print(f"== {app} ({len(comps)} listings) ==")
        for c in sorted(comps, key=lambda x: (x["name"] or "", x["version"] or "")):
            print(f"{c['name']} {c['version'] or '(no version)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
