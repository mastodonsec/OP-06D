# SPDX-License-Identifier: AGPL-3.0-or-later
"""Freeze Greenbone's feed data on this host: write a compose overlay that
pins the eight feed data images to the digests of the images already pulled
here, so every later ``docker compose`` command on this host loads the same
NVT, Notus, SCAP, CERT, data-object, report-format and signing-key data.

Greenbone removes old feed images from its registry within days, so the
repository carries no digests: each host freezes what it pulled. Run from the
repository root, after pulling Greenbone's images with the upstream tags:

    uv run python lab/greenbone/freeze_feed.py

It writes lab/greenbone/feed-pin.local.yaml (git-ignored). If an image is not
on this host, nothing is written and the script exits 1. With ``--pull`` it
first pulls the current upstream image of each (internet needed): that is how
the feed is refreshed. The report's Methodology names the feed versions gvmd
reported for each run.

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from typing import Callable, Sequence

REGISTRY = "registry.community.greenbone.net/community"
# The compose services of Greenbone's feed data, each named after its image.
FEED_IMAGES = ("vulnerability-tests", "notus-data", "scap-data", "cert-bund-data", "dfn-cert-data",
               "data-objects", "report-formats", "gpg-data")
OUT = pathlib.Path(__file__).resolve().with_name("feed-pin.local.yaml")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


def docker(args: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=1800, check=False)


def repo(name: str) -> str:
    return f"{REGISTRY}/{name}"


def pinned_digest(name: str, run: Runner) -> str | None:
    """The registry digest of the image of ``name`` on this host, or None."""
    done = run(["image", "inspect", "--format", "{{json .RepoDigests}}", repo(name)])
    if done.returncode != 0:
        return None
    try:
        digests = json.loads(done.stdout or "null") or []
    except ValueError:
        return None
    for entry in digests:
        ref, _, digest = str(entry).partition("@")
        if ref == repo(name) and _DIGEST.fullmatch(digest):
            return digest
    return None


def overlay(digests: dict[str, str]) -> str:
    lines = ["# Written by lab/greenbone/freeze_feed.py: Greenbone's feed data images pinned to the",
             "# digests of the images pulled on this host. Git-ignored; run the script again (with",
             "# --pull to take the current upstream feed) to change it.", "", "services:"]
    for name in FEED_IMAGES:
        lines += [f"  {name}:", f"    image: {repo(name)}@{digests[name]}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, run: Runner = docker, out: pathlib.Path = OUT) -> int:
    p = argparse.ArgumentParser(description="Pin Greenbone's feed data images to the digests pulled on this host.")
    p.add_argument("--pull", action="store_true", help="pull the current upstream feed images first")
    args = p.parse_args(argv)
    if args.pull:
        for name in FEED_IMAGES:
            done = run(["pull", repo(name)])
            if done.returncode != 0:
                print(f"FAILED: docker pull {repo(name)}: {' '.join((done.stderr or '').split())[:300]}")
                print("Nothing was written.")
                return 1
    digests: dict[str, str] = {}
    missing: list[str] = []
    for name in FEED_IMAGES:
        digest = pinned_digest(name, run)
        if digest is None:
            missing.append(name)
        else:
            digests[name] = digest
    if missing:
        print(f"MISSING on this host: {', '.join(missing)}. Pull Greenbone's images first (lab/README.md, "
              "step 9b), or run with --pull. Nothing was written.")
        return 1
    out.write_text(overlay(digests), encoding="utf-8")
    print(f"wrote {out}")
    for name in FEED_IMAGES:
        print(f"  {name} {digests[name]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
