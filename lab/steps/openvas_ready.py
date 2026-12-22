# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is Greenbone ready for an OpenVAS scan? The same readiness check the openvas
plugin makes before it creates anything, run on its own, with no scan.

Runs inside the scanner (with gvmd's socket mounted, see lab/README.md):

    python3 /lab/steps/openvas_ready.py [--engagement /captures/engagement-openvas.now.yaml] [--wait SECONDS]

It runs the openvas plugin's readiness check (its LongRunning.readiness, the
one op06d preflight runs): it reads gvmd's socket, user and password the
way the run does, from the engagement's tool_options.openvas and
tool_credentials.openvas, and asks gvmd: no feed loading, the OpenVAS scanner
answering, VTs loaded. With --wait it asks
again every 30 seconds until gvmd is ready or the time is up. It only reads:
it creates nothing on gvmd and sends nothing to a target.

Exit 0 when ready, 2 when not (wait and run it again), 1 when it cannot ask.
"""

from __future__ import annotations

import argparse
import sys
import time

POLL_S = 30.0


def ask(engagement: str) -> tuple[int, list[str]]:
    """The plugin's readiness check (``LongRunning.readiness``) as an exit code and lines."""
    from op06d.engagement import load_engagement
    from op06d.plugins import openvas
    from op06d.remote import NOT_READY, READY

    state, lines = openvas.LONG_RUNNING.readiness(load_engagement(engagement))
    return {READY: 0, NOT_READY: 2}.get(state, 1), lines


def main(argv: list[str] | None = None, sleep=time.sleep, clock=time.monotonic) -> int:
    parser = argparse.ArgumentParser(description="Is Greenbone ready for an OpenVAS scan?")
    parser.add_argument("--engagement", default="/captures/engagement-openvas.now.yaml")
    parser.add_argument("--wait", type=float, default=0.0, help="keep asking for up to this many seconds")
    args = parser.parse_args(argv)
    end = clock() + max(args.wait, 0.0)
    while True:
        code, lines = ask(args.engagement)
        if code != 2 or clock() + POLL_S > end:
            break
        print(lines[-1], flush=True)
        sleep(POLL_S)
    from op06d.redaction import scrub_text

    for line in lines:
        print(scrub_text(line), flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
