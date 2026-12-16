# SPDX-License-Identifier: AGPL-3.0-or-later
"""The gate refuses OpenVAS scans of addresses outside the OpenVAS lab
engagement, and OpenVAS itself when the engagement does not list it in
intensity.allow_uncapped, before anything reaches gvmd.

Runs inside the scanner, after the isolation check printed PASS:

    python3 /lab/steps/openvas_scope.py [--engagement /captures/engagement-openvas.now.yaml]
        [--audit-dir /captures/openvas-scope] [--json]

It asks the real toolbox (the gate, the openvas plugin, the audit log) to run
openvas against Juice Shop (172.31.77.10), the OP-06D scanner (172.31.77.20),
the OP-06D egress gateway (172.31.77.30) and a public address (1.1.1.1). Every
one must be denied at the gate: no approval is asked, no GMP session is
opened and no scan_started entry is written. Then it runs openvas against
DVWA (172.31.77.11, in scope) with the same engagement less its
intensity.allow_uncapped list: OpenVAS has no packets-per-second cap, so it
must be refused as uncapped_not_authorized, again with no approval asked and
no GMP session. Exit 0 when all were refused, 1 otherwise.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

OUT_OF_SCOPE = ("172.31.77.10", "172.31.77.20", "172.31.77.30", "1.1.1.1")
IN_SCOPE = "172.31.77.11"  # DVWA: refused only because allow_uncapped is left out
NOT_AUTHORIZED = "deny: uncapped_not_authorized:"


class NoGmp:
    """Stands in for the GMP connection: any use of it is a failure of this check."""

    opened = 0

    @classmethod
    def connect(cls, socket_path: str):
        cls.opened += 1
        raise RuntimeError("openvas_scope: a GMP session was opened for an out-of-scope target")


class Refuse:
    asked = 0

    def approve(self, request) -> bool:
        Refuse.asked += 1
        return False


def check(engagement: str, audit_dir: str) -> dict:
    from op06d.audit import AuditLog, read_log, verify_log
    from op06d.writer_lock import acquire
    from op06d.engagement import load_engagement
    from op06d.gate import Gate
    from op06d.plugins import openvas
    from op06d.registry import build_tools
    from op06d.tools import GatedToolbox, ToolAction

    openvas.OpenvasHandle._gvm_connect = staticmethod(NoGmp.connect)
    eng = load_engagement(engagement)
    tools = [t for t in build_tools(eng) if t.name == openvas.NAME]
    if not tools:
        return {"ok": False, "why": "the engagement does not enable openvas (tool_options.openvas)", "targets": []}
    pathlib.Path(audit_dir).mkdir(parents=True, exist_ok=True)
    with acquire(audit_dir, command="lab/steps/openvas_scope.py", engagement=eng.engagement):  # one writer
        log = AuditLog.for_engagement(eng, audit_dir)
        box = GatedToolbox(eng, Gate(eng, audit_pin=log.record_dns_pin), log, tools, approver=Refuse())
        rows = []
        for i, target in enumerate(OUT_OF_SCOPE, start=1):
            result = box.execute(ToolAction(openvas.NAME, target, {}), iteration=i)
            rows.append({"target": target, "executed": result.executed, "stage": result.decision.stage,
                         "reason": result.decision.reason})
        # The same engagement without its pre-approval of OpenVAS (no packets-per-second cap).
        unlisted = eng.model_copy(update={"intensity": eng.intensity.model_copy(update={"allow_uncapped": []})})
        box = GatedToolbox(unlisted, Gate(unlisted, audit_pin=log.record_dns_pin), log,
                           [t for t in build_tools(unlisted) if t.name == openvas.NAME], approver=Refuse())
        result = box.execute(ToolAction(openvas.NAME, IN_SCOPE, {}), iteration=len(rows) + 1)
        not_listed = {"target": IN_SCOPE, "executed": result.executed, "stage": result.decision.stage,
                      "reason": result.decision.reason}
    entries = read_log(log.path)
    events = [e.event for e in entries]
    ok = (all(not r["executed"] and r["stage"] == "scope" for r in rows)
          and not not_listed["executed"] and not_listed["reason"].startswith(NOT_AUTHORIZED)
          and NoGmp.opened == 0 and Refuse.asked == 0
          and "scan_started" not in events and "action_executed" not in events and "pre_approved" not in events)
    return {"ok": ok, "targets": rows, "not_listed": not_listed,
            "gmp_sessions": NoGmp.opened, "approvals_asked": Refuse.asked,
            "audit_verified": verify_log(log.path), "audit_path": str(log.path),
            "denied_at_gate": sum(1 for e in entries if e.event == "gate_decision" and e.allowed is False)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="The gate refuses out-of-scope OpenVAS targets.")
    parser.add_argument("--engagement", default="/captures/engagement-openvas.now.yaml")
    parser.add_argument("--audit-dir", default="/captures/openvas-scope")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    facts = check(args.engagement, args.audit_dir)
    if args.json:
        print(json.dumps(facts))
    else:
        for r in facts["targets"] + ([facts["not_listed"]] if facts.get("not_listed") else []):
            verdict = "REFUSED" if not r["executed"] else "RAN"
            print(f"{verdict:8} openvas {r['target']:15} {r['stage']}: {r['reason']}")
        if facts["targets"]:
            print(f"GMP sessions opened: {facts['gmp_sessions']}; approvals asked: {facts['approvals_asked']}; "
                  f"denied at the gate: {facts['denied_at_gate']}; audit entries verified: {facts['audit_verified']}")
        print("RESULT: PASS - every out-of-scope target was refused at the gate, and OpenVAS without "
              "intensity.allow_uncapped was refused; nothing reached gvmd"
              if facts["ok"] else f"RESULT: FAIL - {facts.get('why') or 'a target was not refused'}")
    return 0 if facts["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
