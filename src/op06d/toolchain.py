# SPDX-License-Identifier: AGPL-3.0-or-later
"""The toolchain baked into the OP-06D container image.

The image records, at build time, the versions of the tools it installed
(each registered plugin's ``toolchain_keys``: nmap, nuclei) and the pinned
nuclei template set, in a JSON file named by the environment variable
``OP06D_TOOLCHAIN``. ``op06d run`` inside the image uses those values
by default (template directory, template pin, tool versions in the report), so
an operator does not pass them. A flag that contradicts a baked value is
refused: the report must never claim versions that did not run.

Outside the image (no ``OP06D_TOOLCHAIN``) nothing is baked and the flags
behave as before.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from op06d import __version__
from op06d.toolplugin import active_registry

TOOLCHAIN_ENV = "OP06D_TOOLCHAIN"
# The keys the run itself uses: the template directory and its pin.
RUN_KEYS = ("templates_pin", "template_dir")


def required_keys() -> tuple[str, ...]:
    """The keys the image's toolchain file must carry: every registered
    plugin's ``toolchain_keys`` (in plugin order), then the run's own."""
    keys = list(active_registry().toolchain_keys())
    return tuple(keys + [k for k in RUN_KEYS if k not in keys])


class ToolchainError(Exception):
    """The baked toolchain is unreadable, or a flag contradicts it."""


@dataclass(frozen=True)
class Toolchain:
    values: Mapping[str, str]  # one per required key
    extra: Mapping[str, str]

    @property
    def templates_pin(self) -> str:
        return self.values["templates_pin"]

    @property
    def template_dir(self) -> str:
        return self.values["template_dir"]


def load_toolchain(environ: Mapping[str, str] | None = None) -> Toolchain | None:
    """The baked toolchain, or None when not running in the image."""
    environ = os.environ if environ is None else environ
    path = environ.get(TOOLCHAIN_ENV)
    if not path:
        return None
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ToolchainError(f"cannot read the image toolchain file {path}: {exc}") from None
    required = required_keys()
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) and data[k] for k in required):
        raise ToolchainError(f"the image toolchain file {path} must set {', '.join(required)}")
    extra = {k: str(v) for k, v in data.items() if k not in required}
    return Toolchain({k: data[k] for k in required}, extra)


def _same_version(a: str, b: str) -> bool:
    return a.strip().lower().removeprefix("v") == b.strip().lower().removeprefix("v")


def _same_path(a: str, b: str) -> bool:
    return os.path.normpath(a) == os.path.normpath(b)


@dataclass(frozen=True)
class RunToolchain:
    template_dir: str | None
    templates_pin: str
    tool_versions: dict[str, str]


def resolve_run_toolchain(
    baked: Toolchain | None,
    *,
    template_dir: str | None,
    templates_pin: str | None,
    **versions: str | None,
) -> RunToolchain:
    """What ``op06d run`` records and uses. ``versions``: ``<key>_version`` for
    each registered plugin's version key (``nmap_version=``, from
    ``--nmap-version``). Without a baked toolchain, the flags as given. With
    one, the baked values, and a refusal for any flag that names something
    else."""
    keys = active_registry().version_keys()
    unknown = sorted(set(versions) - {f"{k}_version" for k in keys})
    if unknown:
        raise TypeError(f"resolve_run_toolchain() got unknown version argument(s) {unknown}")
    given = {k: versions.get(f"{k}_version") for k in keys}
    if baked is None:
        return RunToolchain(template_dir, templates_pin or "", {k: v for k, v in given.items() if v})
    conflicts = []
    for flag, wanted, have, same in (
        ("--template-dir", template_dir, baked.template_dir, _same_path),
        ("--templates-pin", templates_pin, baked.templates_pin, _same_version),
        *((f"--{k}-version", given[k], baked.values[k], _same_version) for k in keys),
    ):
        if wanted and not same(wanted, have):
            conflicts.append(f"{flag} {wanted!r} (the image has {have!r})")
    if conflicts:
        raise ToolchainError(
            "this image runs a fixed toolchain, and these flags name something else: "
            + "; ".join(conflicts)
            + ". Omit them (the image's values are used and recorded in the report), or use an "
            "image built with the versions you want."
        )
    return RunToolchain(baked.template_dir, baked.templates_pin, {k: baked.values[k] for k in keys})


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def version_text(baked: Toolchain | None) -> str:
    lines = [f"op06d {__version__}"]
    plugins = active_registry().plugins
    if baked is None:
        names = [p.name for p in plugins if p.long_running is None]  # a remote tool is a service, not on PATH
        lines.append(f"toolchain: not baked (host install): {_and(names)} are whatever is on PATH")
        return "\n".join(lines)
    for p in plugins:
        if p.version_lines is not None:
            lines += p.version_lines(baked.values)
    lines += [f"{k} {v}" for k, v in sorted(baked.extra.items())]
    return "\n".join(lines)
