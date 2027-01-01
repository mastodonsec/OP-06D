# SPDX-License-Identifier: AGPL-3.0-or-later
"""``op06d web``: its arguments, and starting the web UI with or without the
chat. It loads no tool code; ``op06d.cli`` takes the arguments from here."""

from __future__ import annotations

import argparse
import sys
from typing import Any

HELP = "show runs, findings and reports in the browser; with --control also start, approve and stop runs"
DESCRIPTION = ("Serve a web page over one or more output folders: their runs, each run's findings, "
               "actions and gate decisions, and its report. It writes nothing to the folders. Every start "
               "prints a new access code, which the page asks for. It is read-only, unless --control names the control "
               "folder of op06d worker: then it also starts, approves and stops that worker's runs. With --model-profiles, --console-profile and "
               "--chat-log a run's page also has a chat, in which a model explains the run's records. "
               "Needs the web extra.")
CHAT_OPTIONS = ("--model-profiles", "--console-profile", "--chat-log")


def _port(text: str) -> int:
    value = int(text)
    if not 1 <= value <= 65535:
        raise argparse.ArgumentTypeError("must be between 1 and 65535")
    return value


def add_arguments(parser: argparse.ArgumentParser, *, tools_loaded: bool = False) -> None:
    """``tools_loaded``: the parser is ``op06d.cli``'s, whose process has the tools."""
    parser.set_defaults(tools_loaded=tools_loaded)
    parser.add_argument("--out", required=True, action="append", metavar="DIR",
                        help="an output folder of op06d run; repeat it for more folders")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on (default 127.0.0.1, this machine only); use 0.0.0.0 only inside a "
                             "container whose port is published on 127.0.0.1")
    parser.add_argument("--port", type=_port, default=8706, help="port to listen on (default 8706)")
    parser.add_argument("--control", default=None, metavar="DIR",
                        help="the control folder of op06d worker: adds the Engagements page, which starts, approves and "
                             "stops its runs")
    chat = parser.add_argument_group("chat", "All three together add the chat to a run's page.")
    chat.add_argument("--model-profiles", default=None, metavar="FILE", help="the model profiles file")
    chat.add_argument("--console-profile", default=None, metavar="NAME",
                      help="the profile of the model that answers; a run's console.allowed_providers must list its "
                           "provider")
    chat.add_argument("--chat-log", default=None, metavar="DIR",
                      help="folder for the chat's own audit log, apart from every --out folder")


def _error(text: object) -> int:
    print(f"error: {text}", file=sys.stderr)
    return 2


def run(args: argparse.Namespace) -> int:
    try:
        from op06d.web.server import serve
    except ModuleNotFoundError as exc:
        return _error(f"op06d web needs the web extra ({exc.name} is not installed): pip install 'op06d[web]'")
    if args.control is not None and args.tools_loaded:
        return _error("--control does not start in a process that has loaded the tools: use the op06d command "
                      "(or python -m op06d.entry), and reinstall OP-06D if it is an older one")
    values = (args.model_profiles, args.console_profile, args.chat_log)
    if all(v is None for v in values):
        return serve(args.out, host=args.host, port=args.port, control=args.control)
    missing = [name for name, value in zip(CHAT_OPTIONS, values) if not value]
    if missing:
        return _error(f"the chat needs {', '.join(CHAT_OPTIONS)} together (missing: {', '.join(missing)})")
    if args.tools_loaded:
        return _error("the chat does not start in a process that has loaded the tools: use the op06d command "
                      "(or python -m op06d.entry), and reinstall OP-06D if it is an older one")
    from op06d.console import ConsoleError, open_console

    console: Any = None
    try:
        console = open_console(args.model_profiles, args.console_profile, args.chat_log, args.out)
        return serve(args.out, host=args.host, port=args.port, console=console, control=args.control)
    except ConsoleError as exc:
        return _error(exc)
    finally:
        if console is not None:
            console.close()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="op06d web", description=DESCRIPTION)
    add_arguments(parser)
    return run(parser.parse_args(argv))
