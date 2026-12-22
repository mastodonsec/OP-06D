#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Check a built OP-06D image. Standard library only; needs docker.

    python scripts/check_image.py op06d:dev [--platform linux/arm64]

Checks, each in a throwaway container with no network:
  * `op06d version` runs and prints the baked nmap, httpx, ffuf, nuclei and template pins;
  * the image runs as a non-root user;
  * no environment variable in the image has a secret-like name;
  * no key-shaped content under the paths the image adds for OP-06D: an
    Anthropic API key (sk-ant-), or a private key whose BEGIN ... PRIVATE KEY line
    is followed by a line break and base64 key material, or whose matching END
    line closes a base64 body; a bare BEGIN line, such as a constant in code,
    is not a key. A failure names the file and the kind of match;
  * the capability-carrying nmap holds exactly cap_net_admin and cap_net_raw,
    and the plain nmap holds none;
  * the entrypoint is tini running op06d (`op06d version` runs through it);
  * the OpenVAS egress gateway and probe can run from it: nft is installed,
    and `op06d egress-gateway --help` and `op06d egress-probe --help` run
    through the entrypoint;
  * `op06d launcher` prints the host launcher, stamped with the version
    `op06d version` prints, and that file runs (`--version`) with this python.
Exit 0 when every check passes, 1 otherwise.
"""

from __future__ import annotations

import argparse
import inspect
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_PINS = ("nmap 7.93", "httpx 1.13.1 (ProjectDiscovery)", "ffuf 2.3.0", "nuclei 3.11.1",
                 "nuclei-templates v10.5.1")
TINI_ENTRYPOINT = ["/usr/bin/tini", "--", "op06d"]
EGRESS_BINARIES = (("/usr/sbin/nft", "--version"),)
EGRESS_COMMANDS = ("egress-gateway", "egress-probe")
SECRET_NAME = r"(?i)(api_?key|token|secret|passw|credential)"
SCANNED = ("/opt/op06d", "/usr/share/op06d", "/usr/share/doc/op06d", "/work", "/usr/lib/op06d")

# Key shapes. The image's own python runs key_matches (its source goes into INSIDE),
# so it stays standard library and Python 3.11 compatible.
API_KEY = rb"sk-ant-[A-Za-z0-9_\-]{20,}"
PRIVATE_KEY_BEGIN = rb"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----"
# After the BEGIN line: a line break, optional RFC 1421 headers (Proc-Type, DEK-Info)
# and their blank line, then at least 40 base64 characters on one line.
KEY_MATERIAL = rb"\r?\n(?:[A-Za-z][A-Za-z0-9-]*:[^\r\n]*\r?\n)*(?:\r?\n)?[A-Za-z0-9+/=]{40,}"
MIN_BASE64 = 40
LOOKAHEAD = 65536


def key_matches(data: bytes) -> list[str]:
    """The kinds of key-shaped content in data, each once; empty when there is none."""
    kinds = []
    if re.search(API_KEY, data):
        kinds.append("Anthropic API key (sk-ant-)")
    for begin in re.finditer(PRIVATE_KEY_BEGIN, data):
        label = begin.group(1).decode("ascii")
        rest = data[begin.end():begin.end() + LOOKAHEAD]
        if re.match(KEY_MATERIAL, rest):
            kind = f"{label}: BEGIN line followed by base64 key material"
        else:
            block = re.match(rb"([A-Za-z0-9+/=\s]*?)-----END " + re.escape(begin.group(1)) + rb"-----", rest)
            if not block or len(re.sub(rb"\s", b"", block.group(1))) < MIN_BASE64:
                continue
            kind = f"{label}: BEGIN and END lines with base64 between"
        if kind not in kinds:
            kinds.append(kind)
    return kinds


def key_matcher_source() -> str:
    """key_matches and its constants as source for the image's python."""
    names = ("API_KEY", "PRIVATE_KEY_BEGIN", "KEY_MATERIAL", "MIN_BASE64", "LOOKAHEAD")
    return "".join(f"{n} = {globals()[n]!r}\n" for n in names) + inspect.getsource(key_matches)


# Runs inside the image with its own python: env names, key-shaped strings and
# file capabilities (security.capability xattr, VFS_CAP_REVISION_2 layout).
INSIDE = r"""
import os, re, struct, sys
problems = []
if os.geteuid() == 0:
    problems.append("the image runs as root")
names = [k for k in os.environ if re.search(SECRET_NAME, k)]
if names:
    problems.append(f"secret-like environment variables: {names}")
KEY_MATCHER
for root in SCANNED:
    for d, _, files in os.walk(root):
        for f in files:
            p = os.path.join(d, f)
            try:
                with open(p, "rb") as fh:
                    kinds = key_matches(fh.read())
                if kinds:
                    problems.append(f"key-shaped content in {p}: {'; '.join(kinds)}")
            except OSError:
                pass
def caps(path):
    try:
        raw = os.getxattr(path, "security.capability")
    except OSError:
        return set()
    magic, lo, _ilo, hi, _ihi = struct.unpack("<IIIII", raw[:20])
    bits = lo | (hi << 32)
    names = {12: "cap_net_admin", 13: "cap_net_raw"}
    return {names.get(b, str(b)) for b in range(64) if bits >> b & 1} | ({"effective"} if magic & 1 else set())
if caps("/usr/lib/op06d/nmap-raw") != {"cap_net_admin", "cap_net_raw", "effective"}:
    problems.append(f"/usr/lib/op06d/nmap-raw capabilities: {sorted(caps('/usr/lib/op06d/nmap-raw'))}")
if caps("/usr/bin/nmap"):
    problems.append(f"/usr/bin/nmap has capabilities: {sorted(caps('/usr/bin/nmap'))}")
print("\n".join(problems) if problems else "OK")
sys.exit(1 if problems else 0)
"""


def inside_code() -> str:
    """The script check_image runs with the image's python."""
    return (INSIDE.replace("SECRET_NAME", repr(SECRET_NAME)).replace("SCANNED", repr(SCANNED))
            .replace("KEY_MATCHER", key_matcher_source()))


def run(image: str, platform: str | None, entrypoint: str | None, *args: str) -> subprocess.CompletedProcess:
    argv = ["docker", "run", "--rm", "--network", "none"]
    if platform:
        argv += ["--platform", platform]
    if entrypoint:
        argv += ["--entrypoint", entrypoint]
    return subprocess.run([*argv, image, *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=600)


def launcher_problems(source: bytes, version_output: str) -> list[str]:
    """What is wrong with the host launcher the image prints; empty when nothing is."""
    match = re.match(r"op06d (\S+)", version_output)
    if not match:
        return ["op06d version prints no version to compare with"]
    if any(byte > 127 for byte in source) or b"\r" in source:
        return ["the launcher is not ASCII with LF line ends"]
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "op06d_launcher.py"
        path.write_bytes(source)
        ran = subprocess.run([sys.executable, "-I", str(path), "--version"], capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=60, stdin=subprocess.DEVNULL)
    wanted = f"op06d launcher {match.group(1)}"
    if ran.returncode != 0 or ran.stdout.strip() != wanted:
        return [f"--version printed {ran.stdout.strip()[:200]!r} (exit {ran.returncode}), expected {wanted!r} "
                f"{ran.stderr.strip()[-200:]}".strip()]
    return []


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Check a built OP-06D image.")
    p.add_argument("image")
    p.add_argument("--platform", default=None)
    args = p.parse_args(argv)
    failed = False

    v = run(args.image, args.platform, None, "version")
    print(v.stdout.strip())
    missing = [pin for pin in EXPECTED_PINS if pin not in v.stdout]
    if v.returncode != 0 or missing:
        print(f"FAIL  op06d version (exit {v.returncode}; missing {missing}) {v.stderr.strip()}")
        failed = True
    else:
        print("PASS  op06d version prints the baked pins")

    code = inside_code()
    c = run(args.image, args.platform, "python3", "-c", code)
    if c.returncode == 0:
        print("PASS  non-root, no secret-like env, no key-shaped content, nmap capabilities as expected")
    else:
        print(f"FAIL  {c.stdout.strip()} {c.stderr.strip()}")
        failed = True

    i = subprocess.run(["docker", "image", "inspect", "--format", "{{json .Config.Entrypoint}}", args.image],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    try:
        entrypoint = json.loads(i.stdout)
    except ValueError:
        entrypoint = i.stdout.strip()
    # `op06d version` above already ran through this entrypoint.
    if entrypoint == TINI_ENTRYPOINT and v.returncode == 0:
        print("PASS  entrypoint is tini -> op06d")
    else:
        print(f"FAIL  entrypoint {entrypoint} (expected {TINI_ENTRYPOINT})")
        failed = True

    problems = []
    for binary, flag in EGRESS_BINARIES:
        b = run(args.image, args.platform, binary, flag)
        if b.returncode != 0:
            problems.append(f"{binary} {flag} (exit {b.returncode}) {b.stderr.strip()[:200]}")
    for command in EGRESS_COMMANDS:
        h = run(args.image, args.platform, None, command, "--help")
        if h.returncode != 0 or "--socket" not in h.stdout:
            problems.append(f"op06d {command} --help (exit {h.returncode}) {h.stderr.strip()[:200]}")
    if problems:
        print(f"FAIL  egress gateway and probe: {'; '.join(problems)}")
        failed = True
    else:
        print("PASS  egress gateway and probe: nft installed, op06d egress-gateway and egress-probe run")

    # bytes, not text: the file must come out of the container as it is in the image
    printed = subprocess.run(["docker", "run", "--rm", "--network", "none",
                              *(["--platform", args.platform] if args.platform else []), args.image, "launcher"],
                             capture_output=True, timeout=600)
    problems = (launcher_problems(printed.stdout, v.stdout) if printed.returncode == 0
                else [f"exit {printed.returncode} {printed.stderr.decode('utf-8', 'replace').strip()[:200]}"])
    if problems:
        print(f"FAIL  op06d launcher: {'; '.join(problems)}")
        failed = True
    else:
        print("PASS  op06d launcher prints the host launcher, stamped with the image's version, and it runs")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
