# SPDX-License-Identifier: AGPL-3.0-or-later
"""Download Greenbone's Community Edition compose file at a pinned commit and
check it against its SHA-256 before writing it. OP-06D does not change the
file: the overlays next to it (vt-metadata.yaml, openvas-egress-lab.yaml, and
this host's feed-pin.local.yaml from freeze_feed.py) are applied on top with
extra ``-f`` arguments.

Run from the repository root, on a machine with internet access:

    uv run python lab/greenbone/fetch_compose.py

It writes lab/greenbone/compose.yaml (git-ignored). A download whose hash
differs is not written, and the script exits 1. With ``--check`` it only
checks an existing lab/greenbone/compose.yaml and downloads nothing.

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys
import urllib.request

COMMIT = "938a54a5bdb5603fa2c9bd18d62b3d54190b7111"  # greenbone/docs
URL = f"https://raw.githubusercontent.com/greenbone/docs/{COMMIT}/src/_static/compose.yaml"
SHA256 = "5b5117a7c200491de13bc7b79c97dc858c016c51017982d8f1de7ca077c1a868"
OUT = pathlib.Path(__file__).resolve().with_name("compose.yaml")
MAX_BYTES = 1_000_000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verified(data: bytes) -> bool:
    return digest(data) == SHA256


def download(url: str = URL, timeout: float = 60.0) -> bytes:
    with urllib.request.urlopen(url, timeout=timeout) as response:  # noqa: S310 (a fixed https URL)
        return response.read(MAX_BYTES + 1)


def main(argv: list[str] | None = None, fetch=download, out: pathlib.Path = OUT) -> int:
    p = argparse.ArgumentParser(description="Fetch Greenbone's compose.yaml at a pinned commit, checksummed.")
    p.add_argument("--check", action="store_true", help="only check the existing file; download nothing")
    args = p.parse_args(argv)
    if args.check:
        if not out.is_file():
            print(f"MISSING {out}: run without --check to download it")
            return 1
        got = digest(out.read_bytes())
        if got != SHA256:
            print(f"MISMATCH {out}: sha256 {got}, expected {SHA256}. Delete it and download it again.")
            return 1
        print(f"OK {out} (sha256 {SHA256}, greenbone/docs commit {COMMIT})")
        return 0
    try:
        data = fetch()
    except OSError as exc:
        print(f"FAILED: could not download {URL} ({exc})")
        return 1
    if len(data) > MAX_BYTES or not verified(data):
        print(f"MISMATCH: {URL} has sha256 {digest(data)}, expected {SHA256}. Nothing was written.")
        return 1
    out.write_bytes(data)
    print(f"wrote {out} (sha256 {SHA256}, greenbone/docs commit {COMMIT})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
