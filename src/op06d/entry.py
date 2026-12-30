# SPDX-License-Identifier: AGPL-3.0-or-later
"""The ``op06d`` command. ``op06d web`` starts from here without loading
``op06d.cli``, and with it the tools; every other command is ``op06d.cli``'s."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["web"]:
        from op06d import web_command
        return web_command.main(argv[1:])
    from op06d.cli import main as cli_main
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())
