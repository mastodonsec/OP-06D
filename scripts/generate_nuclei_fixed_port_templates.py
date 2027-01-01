#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regenerate the bundled list of HTTP templates that request a port of their own.

Run this whenever the pinned nuclei template set changes, with
``generate_nuclei_write_method_exclusions.py``.

Usage (inside the scanner, where the pinned template set lives):

    python3 scripts/generate_nuclei_fixed_port_templates.py \
        /opt/nuclei-templates v10.5.1 \
        --out src/op06d/nuclei_fixed_port_templates.json

Prints the ids added and removed against the previous file.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from op06d.nuclei_port_audit import scan_template_dir_for_fixed_ports  # noqa: E402

DEFAULT_OUT = ROOT / "src" / "op06d" / "nuclei_fixed_port_templates.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("template_dir", help="the pinned template directory to scan")
    parser.add_argument("templates_pin", help="a label for this template set, e.g. v10.5.1")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="where to write the list")
    args = parser.parse_args(argv)

    out_path = Path(args.out)
    try:
        previous = set(json.loads(out_path.read_text(encoding="utf-8"))["fixed_port_templates"])
    except (OSError, ValueError, KeyError, TypeError):
        previous = set()
    found = scan_template_dir_for_fixed_ports(args.template_dir)
    out_path.write_text(json.dumps({
        "templates_pin": args.templates_pin,
        "generated_by": "scripts/generate_nuclei_fixed_port_templates.py",
        "fixed_port_templates": found,
    }, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out_path} ({len(found)} templates, pin {args.templates_pin})")
    print(f"  added:   {sorted(set(found) - previous)}")
    print(f"  removed: {sorted(previous - set(found))}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
