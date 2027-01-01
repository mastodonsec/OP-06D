# SPDX-License-Identifier: AGPL-3.0-or-later
"""The texts behind the "?" buttons of the web UI: key -> plain text.

The templates name a key and never hold a text themselves; the templates'
autoescape escapes the texts like any other value. A group (``status``,
``termination``, ``type``, ``risk``, ``outcome``) has one text per value the
code can store, and a value it does not know gets the ``unknown`` text.
"""

from __future__ import annotations

from typing import Iterable

UNKNOWN = "unknown"

TEXTS: dict[str, str] = {
    # The runs page.
    "runs.engagement": "The name from the engagement file; several runs can have the same one. The smaller text under "
                       "it is the output folder that holds the run.",
    "runs.active": "Runs whose process is known to be alive. \"Not confirmed\" counts the runs for which that cannot "
                   "be told from here.",
    "runs.status": "How the run ended, or whether it is still going.",
    "runs.planner": "What chose the run's actions: \"fixed\" is OP-06D's own list of steps, \"llm\" is a language "
                    "model that proposes one action at a time. The smaller text is the model.",
    "runs.findings": "The run's findings by severity, as the tools reported them. Findings collected while their "
                     "target was degraded (not answering normally) are not counted.",
    # A run's page.
    "run.planner": "What chose the run's actions: \"fixed\" is OP-06D's own list of steps, \"llm\" is a language "
                   "model that proposes one action at a time. OP-06D checks every action before it runs.",
    "run.provider": "Who ran the planner's model and so received the run's data. \"local\" is a model server on this "
                    "machine or on a private address the operator allowed.",
    "run.model": "The model that proposed the actions, by the name its provider uses.",
    "run.findings": "Findings as the tools reported them, without those collected while their target was degraded (not "
                    "answering normally). The report merges duplicates, so its count can be lower.",
    "run.actions": "Actions whose tool ran and finished without an error. \"Refused\" means OP-06D did not allow the "
                   "action, \"declined\" that it needed the operator's approval and did not get it.",
    # The Engagements page (op06d web --control).
    "start.targets": "What the engagement file puts in scope. \"not\" marks what it excludes, which always wins.",
    "start.window": "The authorized time window, from and to. A file can only be started inside it, and nothing runs "
                    "after its end.",
    "start.start": "Start checks the file again and shows its run brief. Nothing is sent to a target before RUN NOW.",
    "start.brief": "Every action this run would take and what the gate would decide, as the run itself worked it out. "
                   "Each action is checked again when it runs.",
    "live.now": "What the run is doing. This panel, the status and the counts are refreshed every two seconds. The "
                "table of findings or actions is not: use Refresh for new ones. It is loaded again once when the run "
                "ends.",
    "live.approval": "The gate allows this action, but its risk needs your decision. It runs only if you approve it.",
    # The findings tab.
    "findings.severity": "How serious the finding is: the tool's own rating, or a higher one when a rule of OP-06D's "
                         "severity mapping raised it.",
    "findings.type": "What kind of finding it is.",
    "findings.tool": "The tool that reported the finding.",
    # The actions tab.
    "actions.step": "The action's place in the run: its number in the fixed planner's list, or the LLM planner's step "
                    "that proposed it.",
    "actions.risk": "How invasive the action is, judged from its tool and parameters before it runs. INTRUSIVE and "
                    "EXPLOIT need the operator's approval; \"-\" means it was refused before it was judged.",
    "actions.gate": "Whether OP-06D let the action run; the smaller text names the check that decided and its reason. "
                    "An action whose approval was not granted shows as refused, with \"approval\".",
    "actions.outcome": "What came of the action. The smaller text is the status the tool ended with.",
    # The chat panel.
    "chat.model": "The provider, model and endpoint that answer questions here, chosen when op06d web was started. "
                  "They can differ from the planner's.",
    "chat.ai": "A model wrote this text, so it can be wrong or incomplete. The facts above it come from OP-06D's own "
               "records.",
    # The statuses: those of the evidence store, and the two a run stored as running can have instead.
    "status.running": "The run's process is alive: it holds the lock on the output folder.",
    "status.not_active": "The run's process is gone and the run was never closed. Close it with op06d runs --close.",
    "status.unconfirmed": "It cannot be told from here whether the run's process is alive: in a container, on macOS, "
                          "on a network drive, or while a run is starting. Check before you close it.",
    "status.completed": "The planner ended normally: the fixed planner went through its list, or the LLM planner met "
                        "its objective, reached a run limit or was told to stop. Single actions can still have failed.",
    "status.incomplete": "The LLM planner ended before its objective because of the time window, the model, the gate "
                         "or the audit log.",
    "status.targets_degraded": "Every address in scope was put off limits because it did not answer normally, which "
                               "ended the run.",
    "status.interrupted": "The operator stopped the run, in its terminal or with an outside request. What was stored before the stop is kept.",
    "status.exited": "The run ended at the run brief, without RUN NOW. No action ran.",
    "status.refused": "The LLM planner's settings could not be used, so the run was closed before its first action.",
    "status.failed": "OP-06D hit an internal error and closed the run itself. What was stored before the error is kept.",
    "status.crashed": "The run's process stopped without closing the run, and op06d runs --close closed it afterwards.",
    # Why the LLM planner ended.
    "termination.none": "No end is stored: the planner has not ended, or the run ended without an outcome from it.",
    "termination.objective_met": "The model said that the objective is met. That is the model's own judgement.",
    "termination.window_expired": "The end of the engagement's time window was reached.",
    "termination.window_not_open": "The engagement's time window had not started yet.",
    "termination.window_ending": "Too little of the engagement's time window was left for another action.",
    # Only in runs stored by versions that ended the planner this way.
    "termination.operator_stop": "A stop was requested between two steps, and the planner ended there.",
    "termination.max_iterations": "The run's limit on planner steps was reached.",
    "termination.max_actions": "The run's limit on actions was reached.",
    "termination.max_wall_clock": "The run's time limit was reached, or too little of it was left for another action.",
    "termination.max_tokens": "The run's token limit was reached, or the next request to the model would not fit in it.",
    "termination.max_cost": "The run's cost limit was reached, or the next request to the model would not fit in it.",
    "termination.planner_failure": "Several planner steps in a row failed: the model's reply was not valid, or the "
                                   "call to it broke.",
    "termination.gate_unusable": "The gate could not check the time window or the rate limit, so nothing more was "
                                 "allowed to run.",
    "termination.audit_failure": "An audit log entry could not be written, so nothing more was allowed to run.",
    "termination.model_failure": "The request to the model failed, and trying again did not help or was not possible.",
    "termination.model_refused": "The model declined to answer the request.",
    "termination.interrupted": "The operator stopped the run, in its terminal or with an outside request.",
    "termination.internal_error": "OP-06D itself failed while the planner was working.",
    "termination.targets_degraded": "Every address in scope was put off limits because it did not answer normally.",
    # The finding types.
    "type.open_port": "a port that answered; what runs on it was not confirmed.",
    "type.service": "a service that was identified on a port.",
    "type.technology": "software or a product recognised on the target.",
    "type.exposure": "a page, path or file that can be reached and may not be meant to be.",
    "type.misconfiguration": "a setting that weakens security.",
    "type.vulnerability": "a security weakness that the tool checks for.",
    "type.script_output": "details nmap's scripts gave about a host.",
    "type.other": "anything else, such as a redirect to another host.",
    # The risk tiers.
    "risk.passive_recon": "reads public data and never touches the target.",
    "risk.active_recon": "probes the target as a normal client could.",
    "risk.intrusive": "may slow or disturb a service, or looks like an attack.",
    "risk.exploit": "tries to gain access or change something, or its risk could not be judged.",
    # The outcomes of an action.
    "outcome.executed": "the tool ran and finished.",
    "outcome.tool_error": "the tool ran but failed, or was stopped early; partial results may be kept.",
    "outcome.denied": "refused by a check, so it did not run.",
    "outcome.rate_limited": "refused by the engagement's rate limit, so it did not run.",
    "outcome.declined": "needed the operator's approval and did not get it, so it did not run.",
    # A value with no text of its own.
    UNKNOWN: "OP-06D has no explanation for this value.",
}


def text(key: str) -> str:
    """The text of ``key``; a ``KeyError`` for a key that does not exist."""
    return TEXTS[key]


def key(group: str, value: str | None) -> str:
    """The key that explains ``value``, which may be anything a run stored."""
    found = f"{group}.{(value or 'none').lower()}"
    return found if found in TEXTS else UNKNOWN


def values(group: str, shown: Iterable[str | None] = ()) -> list[tuple[str | None, str]]:
    """Every value of ``group`` with its text, for a column header. When a
    value in ``shown`` has no text, the last pair is ``None`` and the
    ``unknown`` text."""
    pairs: list[tuple[str | None, str]] = [
        (name.split(".", 1)[1], words) for name, words in TEXTS.items() if name.startswith(f"{group}.")]
    if any(value is not None and key(group, value) == UNKNOWN for value in shown):
        pairs.append((None, TEXTS[UNKNOWN]))
    return pairs
