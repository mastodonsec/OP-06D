# SPDX-License-Identifier: AGPL-3.0-or-later
"""Is Greenbone ready for an OpenVAS scan? The same readiness check the openvas
plugin makes before it creates anything, run on its own, with no scan.

Runs inside the scanner (with gvmd's socket mounted, see lab/README.md):

    python3 /lab/steps/openvas_ready.py [--engagement /captures/engagement-openvas.now.yaml] [--wait SECONDS]

It reads gvmd's socket, user and password the way the run does, from the
engagement's tool_options.openvas and tool_credentials.openvas, and asks gvmd:
no feed loading, the OpenVAS scanner answering, VTs loaded. With --wait it asks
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
    from op06d.engagement import load_engagement
    from op06d.plugins import openvas

    eng = load_engagement(engagement)
    options = eng.tool_options_for(openvas.NAME)
    if options is None:
        return 1, ["CANNOT ASK - the engagement does not enable openvas (tool_options.openvas)"]
    credential = eng.credentials_for((options["credential"],)).get(options["credential"])
    if credential is None:
        return 1, [f"CANNOT ASK - tool_credentials.{options['credential']} was not read"]
    try:
        gmp = openvas.OpenvasHandle._open(options["gmp_socket"], options["gmp_username"], credential.reveal())
    except Exception as exc:
        return 1, [f"CANNOT ASK - no GMP session on {options['gmp_socket']} as {options['gmp_username']} "
                   f"({type(exc).__name__}: {exc})"]
    try:
        feeds, base = openvas.OpenvasHandle._readiness(gmp)
    except openvas.NotReady as exc:
        return 2, [f"NOT READY - {exc}"]
    except Exception as exc:
        return 1, [f"CANNOT ASK - {type(exc).__name__}: {exc}"]
    finally:
        openvas.OpenvasHandle._disconnect(gmp)
    state = openvas.config_state(base)
    return 0, ["feeds: " + ", ".join(f"{k} {feeds.get(k) or 'not reported'}" for k in openvas.FEED_TYPES),
               "scanner: OpenVAS Default answers",
               f"VTs: {state['nvt_count']} in Full and fast",
               "READY - OpenVAS can scan"]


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
