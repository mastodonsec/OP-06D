# SPDX-License-Identifier: AGPL-3.0-or-later
"""Freeze Greenbone's feed data on this host: write a compose overlay that
pins the eight feed data images to what this host's Greenbone runs, so every
later ``docker compose`` command on this host loads the same NVT, Notus,
SCAP, CERT, data-object, report-format and signing-key data.

For each feed service it asks ``docker compose`` (with
lab/greenbone/compose.yaml) for that service's container. If there is one, it
pins the registry digest of the image that container was created from. Only
when there is none (Greenbone not started yet) does it pin the locally tagged
image. When the tagged image differs from the one the container runs (a pull
after Greenbone was started), it says so and pins the running one.

Greenbone removes old feed images from its registry within days, so the
repository carries no digests: each host freezes what it runs. Run from the
repository root:

    uv run python lab/greenbone/freeze_feed.py

It writes lab/greenbone/feed-pin.local.yaml (git-ignored). If an image has no
registry digest on this host, nothing is written and the script exits 1.

With ``--pull`` it pulls the current upstream image of each feed service
first (internet needed) and pins those: that is how the feed is refreshed.
The next ``docker compose ... up -d`` then recreates the feed containers and
gvmd loads the new feed. The report's Methodology names the feed versions
gvmd reported for each run.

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
HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "feed-pin.local.yaml"
COMPOSE = HERE / "compose.yaml"
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class FreezeError(RuntimeError):
    pass


def docker(args: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=1800, check=False)


def repo(name: str) -> str:
    return f"{REGISTRY}/{name}"


def _why(done: "subprocess.CompletedProcess[str]") -> str:
    return " ".join((done.stderr or done.stdout or "").split())[:300] or f"exit status {done.returncode}"


def image_of(ref: str, run: Runner) -> tuple[str, list[str]] | None:
    """``(image id, repo digests)`` of an image (a tag or an id) on this host, or None."""
    done = run(["image", "inspect", "--format", "{{.Id}} {{json .RepoDigests}}", ref])
    if done.returncode != 0:
        return None
    image_id, _, digests = (done.stdout or "").strip().partition(" ")
    try:
        listed = json.loads(digests or "null") or []
    except ValueError:
        listed = []
    return image_id, [str(d) for d in listed]


def digest_for(name: str, digests: list[str]) -> str | None:
    """The ``sha256:`` digest of ``name``'s registry repository among an image's repo digests."""
    for entry in digests:
        ref, _, digest = entry.partition("@")
        if ref == repo(name) and _DIGEST.fullmatch(digest):
            return digest
    return None


def running_image(name: str, compose: pathlib.Path, run: Runner) -> str | None:
    """The image id the container of compose service ``name`` was created from,
    or None when the service has no container."""
    done = run(["compose", "-f", str(compose), "ps", "--all", "--quiet", name])
    if done.returncode != 0:
        raise FreezeError(f"docker compose -f {compose} ps failed: {_why(done)}")
    ids = (done.stdout or "").split()
    if not ids:
        return None
    images = set()
    for container in ids:
        found = run(["container", "inspect", "--format", "{{.Image}}", container])
        if found.returncode != 0:
            raise FreezeError(f"docker container inspect {container} failed: {_why(found)}")
        images.add((found.stdout or "").strip())
    if len(images) != 1:
        raise FreezeError(f"the {name} containers run different images: {', '.join(sorted(images))}")
    return images.pop()


def pin(name: str, compose: pathlib.Path, run: Runner, *, pulled: bool) -> tuple[str, str]:
    """``(digest, where it came from)`` for one feed service."""
    tagged = image_of(repo(name), run)
    running = None if pulled else running_image(name, compose, run)
    if running is not None:
        image = image_of(running, run)
        digest = digest_for(name, image[1]) if image else None
        if digest is None:
            raise FreezeError(f"{name}: the image its container runs ({running}) has no {repo(name)} digest")
        if tagged is not None and tagged[0] != running:
            return digest, ("running container; NOTE: the tagged image differs from the one the container "
                            "runs; the running one is pinned")
        return digest, "running container"
    digest = digest_for(name, tagged[1]) if tagged else None
    if digest is None:
        raise FreezeError(f"{name}: no {repo(name)} image on this host with a registry digest")
    return digest, "pulled upstream image" if pulled else "tagged image (no container yet)"


def overlay(digests: dict[str, str]) -> str:
    lines = ["# Written by lab/greenbone/freeze_feed.py: Greenbone's feed data images pinned to what",
             "# this host's Greenbone runs. Git-ignored; run the script again (with --pull to take the",
             "# current upstream feed) to change it.", "", "services:"]
    for name in FEED_IMAGES:
        lines += [f"  {name}:", f"    image: {repo(name)}@{digests[name]}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None, run: Runner = docker, out: pathlib.Path = OUT,
         compose: pathlib.Path = COMPOSE) -> int:
    p = argparse.ArgumentParser(description="Pin Greenbone's feed data images to what this host runs.")
    p.add_argument("--pull", action="store_true",
                   help="pull the current upstream feed images and pin those (refreshes the feed)")
    args = p.parse_args(argv)
    if not args.pull and not compose.is_file():
        print(f"MISSING {compose}: run lab/greenbone/fetch_compose.py first (lab/README.md, step 9a). "
              "Nothing was written.")
        return 1
    if args.pull:
        for name in FEED_IMAGES:
            done = run(["pull", repo(name)])
            if done.returncode != 0:
                print(f"FAILED: docker pull {repo(name)}: {_why(done)}")
                print("Nothing was written.")
                return 1
    digests: dict[str, str] = {}
    notes: list[str] = []
    try:
        for name in FEED_IMAGES:
            digests[name], source = pin(name, compose, run, pulled=args.pull)
            notes.append(f"  {name} {digests[name]} ({source})")
    except FreezeError as exc:
        print(f"FAILED: {exc}. Pull Greenbone's images first (lab/README.md, step 9b), or run with --pull. "
              "Nothing was written.")
        return 1
    out.write_text(overlay(digests), encoding="utf-8")
    print(f"wrote {out}")
    print("\n".join(notes))
    if args.pull:
        print("The next 'docker compose ... up -d' (lab/README.md, step 9b) recreates the feed containers "
              "and gvmd reloads the feed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
