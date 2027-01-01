# SPDX-License-Identifier: AGPL-3.0-or-later
"""Gate chokepoint test: GatedToolbox.execute() is the only path to the tools.

Static (AST) checks over every module in ``src/op06d/``, subpackages included:

1. layout - ``src/op06d`` is flat except for the ``plugins`` subpackage, whose
   modules are tool modules, and the ``web`` subpackage (the web UI), whose
   modules are ordinary ones that import only the read API;
2. process creation - only the tool layer (the egress gateway and probe,
   in their own containers, and the web UI's report process) may start a process;
   aliased imports, attribute access, dynamic imports and third-party
   process launchers are all detected;
3. network use - only a tool's ``run`` (and private helpers reachable only
   from it), a long-running plugin's remote handle class and recovery-stop
   function, and the allowlisted model, DNS and egress-gateway functions may open a
   connection; the same alias and attribute detection as for processes;
   nothing else in a tool module reaches the handle or the recovery stop;
4. tool hooks - in a tool module the process runner and the network are
   touched only from ``run``; ``parameter_schema``, ``validate_parameters``,
   ``risk_for``, ``refusal_for``, ``describe`` and argv builders stay clean;
5. wrapper calls - inside ``tools.py`` a tool is invoked only from
   ``GatedToolbox.__execute``, reachable only from ``execute`` (call graph);
6. toolbox surface - ``GatedToolbox`` exposes ``execute`` plus an explicit
   read-only allowlist, and code outside ``tools.py`` uses nothing else;
7. concrete tools and plugins - a tool class is named only in its own module,
   a wrapper module is imported only by its plugin module, a plugin module
   only by the registry's pinned tuple, and only the registry's build_tools
   calls a plugin's ``build``;
8. the registry-loader slot - the one place a dynamic import may ever be
   allowed, reserved and empty;
9. the LLM-module checks formerly in ``test_llm_boundary.py``;
10. lab scripts that call a tool directly say so and stay out of the image.

Every allowlist is a module-level constant below. The fixtures in
``tests/fixtures/chokepoint/`` break one rule each (``plugin_clean.py`` is the
positive control); they are parsed, never imported. The concrete-tool import
check stays in ``test_chokepoint_boundary.py``. docs/plugin-boundary.md
describes the rules for contributors.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
SRC = ROOT / "src" / "op06d"
LAB = ROOT / "lab"
FIXTURES = Path(__file__).parent / "fixtures" / "chokepoint"

# --- allowlists ----------------------------------------------------------------

# The tool layer: the toolbox module, the wrappers it constructs, and every
# module in the plugins subpackage (src/op06d/plugins/). A plugin module is a
# tool module because of where it lives; no other subpackage is allowed.
WRAPPER_LAYER = frozenset({"tools.py", "nmap_tool.py", "nuclei_tool.py"})
PLUGIN_PACKAGE = "plugins"
# The web UI: ordinary modules, under every rule below, that reach OP-06D only through
# WEB_MAY_IMPORT: the read API, the report (built in another process), the chat and the version.
WEB_PACKAGE = "web"
# The Engagements page adds the control folder's client side and the live view of a run.
WEB_MAY_IMPORT = frozenset({"op06d.reader", "op06d.report_process", "op06d.console", "op06d.__version__",
                            "op06d.control", "op06d.live"})
CONCRETE_WRAPPER_MODULES = ("nmap_tool", "nuclei_tool")
CONCRETE_WRAPPER_CLASSES = frozenset({"NmapTool", "NucleiTool"})

# (module, function) that may build tools: call a plugin's ``build`` (which
# constructs its tool class in the class's own module) and reference a tool
# class. Exactly one entry: the registry builds every tool for the toolbox.
TOOL_CONSTRUCTORS = frozenset({
    ("registry.py", "build_tools"),  # builds each registered plugin's tool, for GatedToolbox only
})
# The one module that imports plugin modules: at module level, for its pinned
# tuple of plugins (SHIPPED_PLUGINS). Static imports only.
PLUGIN_REGISTRY_MODULE = "registry.py"
# (module, function) that may call build_tools: default_tools only delegates to it.
BUILD_TOOLS_CALLERS = frozenset({
    ("tools.py", "default_tools"),  # the run's entry point for the tools, kept for its callers
})
BUILD_ATTRIBUTE = "build"
BUILD_TOOLS = "build_tools"

# file -> {enclosing scope ("*" = anywhere in the file): subprocess attributes}
SUBPROCESS_USE_ALLOWLIST: dict[str, dict[str, frozenset[str]]] = {
    # the one function that starts a process (argv list, no shell)
    # (Popen rather than run, so an operator stop can terminate the process)
    "tools.py": {"run_subprocess": frozenset({"Popen", "PIPE", "DEVNULL", "TimeoutExpired"})},
    # the wrappers only catch the runner's timeout exception
    "nmap_tool.py": {"*": frozenset({"TimeoutExpired"})},
    "nuclei_tool.py": {"*": frozenset({"TimeoutExpired"})},
    # The OpenVAS egress gateway (op06d egress-gateway) runs nft in its own
    # container, never in an OP-06D run, and reaches no target.
    "egress_service.py": {"_run_command": frozenset({"run", "TimeoutExpired"})},
    # The web UI's process loads no tool code, and a report's wording comes from the
    # plugins: python -m op06d.run_report builds it, with a fixed argument list. It starts no tool.
    "report_process.py": {"_run_report": frozenset({"run", "PIPE", "DEVNULL", "TimeoutExpired"})},
    # The host launcher runs on the Docker host, never in an OP-06D run (no
    # module imports it: tests/test_host_launcher.py). It starts docker and
    # lab/check_isolation.py, with argument lists, in three methods.
    "host_launcher.py": {
        "": frozenset({"CompletedProcess"}),  # a type alias
        "Host.run": frozenset({"run", "PIPE", "DEVNULL", "TimeoutExpired"}),
        "Host.stream": frozenset({"Popen", "PIPE", "DEVNULL"}),
        "Host.attach": frozenset({"Popen", "TimeoutExpired"}),
    },
}
# Modules outside the tool layer in SUBPROCESS_USE_ALLOWLIST: the egress services.
EGRESS_SERVICE_MODULES = frozenset({"egress_service.py"})
# The web UI's report builder.
REPORT_PROCESS_MODULES = frozenset({"report_process.py"})
# The file op06d launcher prints for the Docker host.
HOST_MODULES = frozenset({"host_launcher.py"})
# What a plugin module may use from subprocess, anywhere in the module: it
# starts processes through tools.run_subprocess and only catches its timeout.
PLUGIN_SUBPROCESS_ATTRIBUTES = frozenset({"TimeoutExpired"})

# (file, scope, detail). Empty: src/op06d has no dynamic import, and nothing
# may be added here. A plugin registry loader uses REGISTRY_LOADER_SLOT.
DYNAMIC_IMPORT_ALLOWLIST: frozenset[tuple[str, str, str]] = frozenset()

# The one place a dynamic import may ever be allowed: (module, function) of a
# plugin-registry loader. Empty, and it holds at most one entry
# (check_registry_loader_slot); the exemption covers that one function in
# that one module. A registry that imports its plugins statically from a
# pinned tuple (PLUGIN_REGISTRY_MODULE) leaves it empty.
REGISTRY_LOADER_SLOT: tuple[tuple[str, str], ...] = ()

# (file, scope, top-level module) -> "use" | "probe"
THIRD_PARTY_LAUNCHER_ALLOWLIST: dict[tuple[str, str, str], str] = {
    # Alternative PDF backend: headless Chromium renders the report HTML.
    ("report_render.py", "_pdf_via_playwright", "playwright"): "use",
    # availability probe for that backend: an unused import inside
    # try/except ImportError, enforced structurally by the check.
    ("report_render.py", "render_pdf", "playwright"): "probe",
}

# file -> {enclosing scope: network modules it may use there}. Scope "" allows
# only the module-level import statement, never a module-level use. Outside
# this allowlist only a tool's run (and private helpers reachable only from
# run) in a tool module may use the network. The two files below are
# deliberate exceptions: neither reaches a scan target.
NETWORK_USE_ALLOWLIST: dict[str, dict[str, frozenset[str]]] = {
    # llm.py talks to the planner's model endpoint. That is the model, not a
    # target: the endpoint is fixed by operator configuration and validated
    # (validate_local_endpoint, providers.provider_of), and the planner never picks where it goes.
    "llm.py": {
        "": frozenset({"urllib.request"}),                 # the module-level import
        "_NoRedirect": frozenset({"urllib.request"}),      # refuses redirects from the model endpoint
        "_post_json": frozenset({"urllib.request"}),       # POST to the configured model endpoint
        "AnthropicLLM.__init__": frozenset({"anthropic"}),  # the hosted model's SDK client
    },
    # resolve.py is the resolve-once DNS lookup: the gate resolves a hostname
    # once and every tool gets the pinned address, so no tool resolves itself.
    "resolve.py": {
        "": frozenset({"socket"}),                # the module-level import
        "system_resolver": frozenset({"socket"}),  # socket.getaddrinfo for the pin
    },
    # egress.py is the run's client of the OpenVAS egress gateway and probe: one
    # request and answer on a Unix socket on a mounted volume, never a scan target.
    "egress.py": {
        "": frozenset({"socket"}),           # the module-level import
        "_exchange": frozenset({"socket"}),  # AF_UNIX connect, send, receive
    },
    # egress_service.py runs in the gateway and probe containers, not in a run: it
    # serves their Unix sockets, and the probe makes one TCP connect per request,
    # which the egress check sends (docs/openvas-tool.md) to see what ospd-openvas's
    # network namespace reaches.
    "egress_service.py": {
        "": frozenset({"socket"}),                   # the module-level import
        "serve": frozenset({"socket"}),              # AF_UNIX listen and accept
        "tcp_connect": frozenset({"socket"}),        # the probe's one TCP connect
        "interfaces": frozenset({"socket"}),         # the gateway's own addresses (SIOCGIFADDR)
        "add_local_route": frozenset({"socket"}),    # the gateway's stand-in pool route (rtnetlink)
    },
    # health_probe.py is the target health probes: the confirmation probe's and
    # the watchdog's TCP connect to a port the run saw open on a pinned address,
    # and the watchdog's one HTTP HEAD there, sent only after the gate allowed
    # them (GatedToolbox, scope, rate cap, audit).
    "health_probe.py": {
        "": frozenset({"socket", "ssl"}),             # the module-level imports
        "tcp_connect": frozenset({"socket"}),         # one TCP connect to an IP literal
        "http_head": frozenset({"socket", "ssl"}),    # one HEAD / to an IP literal, SNI from the action
    },
    # web/server.py is the web UI (op06d web), never part of a run: it listens on the
    # operator's address and connects to nothing.
    "web/server.py": {
        "serve": frozenset({"socket", "uvicorn"}),  # the imports, the sockets it listens on, and the server
    },
}

# GatedToolbox methods that may read the tool registry without being
# execute-only helpers: none of them may contain a tool invocation.
TOOL_REGISTRY_READERS = frozenset({
    "__init__",  # stores the tools
    "describe",  # name/description/risk/parameters for the system prompt
    "redact",    # sensitive-parameter names for audit redaction
    "__validate",      # looks a tool up to check the action's shape and parameters
    "__before_gate",   # the checks before the gate (hooks only), shared by execute and preview
})

# The public surface of GatedToolbox. A new public name fails
# test_gatedtoolbox_public_surface_is_exactly_the_allowlist until it is added here.
TOOLBOX_EXECUTE = "execute"
TOOLBOX_READ_ONLY = frozenset({
    "describe",  # read-only: builds the planner's tool list
    "redact",    # read-only: parameters as safe to log
    "preview",   # read-only: what execute would decide; no audit, rate slot, prompt or run
    "quarantined",      # read-only: the addresses found degraded in this run
    "all_quarantined",  # read-only: whether every in-scope address is quarantined
})
TOOLBOX_SURFACE = frozenset({TOOLBOX_EXECUTE}) | TOOLBOX_READ_ONLY
TOOLBOX_DUNDERS = frozenset({"__init__"})

# Modules outside tools.py that may call default_tools() to hand the result
# straight to GatedToolbox.
DEFAULT_TOOLS_CALLERS = frozenset({
    "cli.py",  # run_engagement wires the default tools into the toolbox
})
# What such a module may read from a raw tool object, and where it may pass one.
RAW_TOOL_ATTRIBUTES = frozenset({
    "name",  # cli.py lists tool names for the planner's action schema
})
RAW_TOOL_SINKS = frozenset({"GatedToolbox"})
RAW_TOOL_PASSTHROUGH = frozenset({"list", "tuple"})

# Lab scripts (paths under lab/) that call a tool's run directly, outside
# GatedToolbox.execute, to test a wrapper as built. Each carries
# LAB_ONLY_MARKER in its module docstring, and lab/ never enters the product
# image (tests/test_container_image.py).
LAB_DIRECT_TOOL_CALLERS = frozenset({
    "ambient_config_probe.py",    # nuclei as built against a hostile ambient config
    "steps/nmap_privilege.py",    # every nmap profile as root and unprivileged
    "steps/wrapper_argv.py",      # every argv the wrappers build (runner replaced, nothing executed)
})
LAB_ONLY_MARKER = "Lab-only:"

# --- rule tables -----------------------------------------------------------------

FORBIDDEN_PROCESS_MODULES = frozenset({
    "subprocess", "pty", "multiprocessing", "_posixsubprocess", "_winapi", "posix", "nt",
    "popen2", "commands", "pipes",
})
OS_FORBIDDEN_EXACT = frozenset({
    "system", "popen", "startfile", "fork", "forkpty", "posix_spawn", "posix_spawnp",
})
OS_FORBIDDEN_PREFIXES = ("exec", "spawn")
ASYNCIO_FORBIDDEN = frozenset({"create_subprocess_exec", "create_subprocess_shell", "subprocess"})
ANY_RECEIVER_FORBIDDEN = frozenset({
    "create_subprocess_exec", "create_subprocess_shell", "subprocess_exec", "subprocess_shell",
    "ProcessPoolExecutor",
})
DYNAMIC_IMPORT_MODULES = frozenset({"importlib", "runpy", "pkgutil", "zipimport", "imp", "builtins"})
DYNAMIC_BUILTINS = frozenset({"__import__", "eval", "exec", "compile", "__builtins__"})
THIRD_PARTY_LAUNCHERS = frozenset({
    "playwright", "pyppeteer", "selenium", "undetected_chromedriver", "splinter", "pexpect",
    "ptyprocess", "winpty", "sh", "plumbum", "docker", "podman", "invoke", "fabric", "delegator",
    "sarge", "psutil", "ansible_runner", "envoy",
})
REFLECTION_CALLS = frozenset({"getattr", "setattr", "delattr", "vars"})

# Dotted names that open or serve a network connection (a name matches itself
# and everything under it). urllib.parse, urllib.error and http.HTTPStatus do not.
NETWORK_MODULES = frozenset({
    # standard library
    "socket", "ssl", "socketserver", "http.client", "http.server", "http.cookiejar",
    "urllib.request", "xmlrpc", "ftplib", "smtplib", "smtpd", "telnetlib", "poplib", "imaplib",
    "nntplib", "asyncore", "asynchat",
    "asyncio.open_connection", "asyncio.open_unix_connection", "asyncio.start_server",
    "asyncio.start_unix_server", "asyncio.streams",
    # third-party clients
    "urllib3", "requests", "httpx", "aiohttp", "httplib2", "pycurl", "treq", "websockets",
    "websocket", "gvm", "paramiko", "fabric", "asyncssh", "grpc", "zmq", "twisted", "tornado",
    "dns", "scapy", "impacket", "ldap3", "pysnmp", "boto3", "botocore", "anthropic", "openai",
    # third-party servers
    "uvicorn", "hypercorn", "daphne", "granian", "gunicorn", "waitress",
})
# Attributes that open a connection or resolve a name on any receiver (an
# event loop, a socket module under another name).
NETWORK_ANY_RECEIVER = frozenset({
    "open_connection", "open_unix_connection", "create_connection", "create_unix_connection",
    "create_datagram_endpoint", "create_server", "create_unix_server", "start_server",
    "start_unix_server", "sock_connect", "getaddrinfo", "gethostbyname", "gethostbyname_ex",
    "gethostbyaddr", "urlopen",
})
# Tool hooks the toolbox calls before the gate (and describe). They never
# start a process or use the network, even as private helpers of run; nor
# does any method whose name contains ARGV_BUILDER_WORD.
TOOL_HOOKS = frozenset({
    "parameter_schema", "validate_parameters", "risk_for", "destructive_for", "approval_reason",
    "refusal_for", "window_refusal", "describe", "check_available", "target_problem",
    "health_signals",
})
ARGV_BUILDER_WORD = "argv"
TOOL_RUN = "run"
PROCESS_RUNNER = "run_subprocess"
# A long-running remote tool (op06d.remote): in a tool module, the methods of a
# class derived from REMOTE_HANDLE_BASE, and the function a LONG_RUNNING_CALL
# names as its RECOVERY_STOP keyword, may use the network as run does. They are
# reached only from each other, from run scopes and from the LongRunning(...)
# declaration itself.
REMOTE_HANDLE_BASE = "RemoteHandle"
LONG_RUNNING_CALL = "LongRunning"
RECOVERY_STOP = "recovery_stop"

LAYOUT = "layout"
PROCESS = "process"
DYNAMIC = "dynamic-import"
LAUNCHER = "third-party-launcher"
NETWORK = "network"
RUN_ONLY = "run-only"
REGISTRY_SLOT = "registry-loader-slot"
WRAPPER_REF = "wrapper-reference"
WRAPPER_CALL = "wrapper-call"
SURFACE = "toolbox-surface"
TOOLBOX_USE = "toolbox-use"
RAW_TOOL = "raw-tool-use"
REGISTRY_BINDING = "registry-binding"
REMOTE_REF = "remote-reference"

@dataclass(frozen=True)
class Violation:
    file: str
    line: int
    rule: str
    detail: str

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: [{self.rule}] {self.detail}"


# --- AST helpers -------------------------------------------------------------------

_DEFS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)


def parse(path: Path) -> ast.Module:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    _annotate(tree, None, "", None)
    return tree


def _annotate(node: ast.AST, parent: ast.AST | None, scope: str, func: ast.AST | None) -> None:
    node._parent = parent  # type: ignore[attr-defined]
    node._scope = scope  # type: ignore[attr-defined]
    node._func = func  # type: ignore[attr-defined]
    child_scope, child_func = scope, func
    if isinstance(node, _DEFS):
        child_scope = f"{scope}.{node.name}" if scope else node.name
        if isinstance(node, _FUNCS):
            child_func = node
    for child in ast.iter_child_nodes(node):
        _annotate(child, node, child_scope, child_func)


def _line(node: ast.AST) -> int:
    return getattr(node, "lineno", 0)


def _is_load(node: ast.AST) -> bool:
    return isinstance(getattr(node, "ctx", None), ast.Load)


def _call_name(call: ast.Call) -> str | None:
    f = call.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return None


def _os_forbidden(attr: str) -> bool:
    return attr in OS_FORBIDDEN_EXACT or attr.startswith(OS_FORBIDDEN_PREFIXES)


def src_modules(root: Path = SRC) -> dict[str, ast.Module]:
    """Every module under ``root``, subpackages included, keyed by its posix
    path relative to ``root`` (``plugins/httpx_tool.py``)."""
    return {p.relative_to(root).as_posix(): parse(p) for p in sorted(root.rglob("*.py"))}


def is_plugin_module(filename: str) -> bool:
    return filename.startswith(f"{PLUGIN_PACKAGE}/")


def is_tool_module(filename: str) -> bool:
    return filename in WRAPPER_LAYER or is_plugin_module(filename)


def _subprocess_scopes(filename: str) -> dict[str, frozenset[str]] | None:
    if filename in SUBPROCESS_USE_ALLOWLIST:
        return SUBPROCESS_USE_ALLOWLIST[filename]
    if is_plugin_module(filename):
        return {"*": PLUGIN_SUBPROCESS_ATTRIBUTES}
    return None


# --- 1. layout -------------------------------------------------------------------

def check_layout(root: Path) -> list[Violation]:
    """Modules directly in ``root`` or anywhere under ``root/plugins`` or ``root/web``; any
    other directory holding Python code is a subpackage the scan would treat
    as an ordinary module, so it fails."""
    out: list[Violation] = []
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).parts
        if len(parts) > 1 and parts[0] not in (PLUGIN_PACKAGE, WEB_PACKAGE):
            out.append(Violation(path.relative_to(root).as_posix(), 0, LAYOUT,
                                 f"module in subpackage {parts[0]!r}: only {PLUGIN_PACKAGE}/ and {WEB_PACKAGE}/ may be "
                                 f"subpackages of src/op06d"))
    return out


# --- 2. process creation --------------------------------------------------------

def _probe_ok(node: ast.AST, bound: str) -> bool:
    parent = node._parent  # type: ignore[attr-defined]
    if not isinstance(parent, ast.Try) or node not in parent.body:
        return False
    catches_import_error = any(
        isinstance(h.type, ast.Name) and h.type.id in ("ImportError", "ModuleNotFoundError")
        for h in parent.handlers
    )
    func = node._func  # type: ignore[attr-defined]
    used = func is not None and any(
        isinstance(n, ast.Name) and n.id == bound and _is_load(n) for n in ast.walk(func)
    )
    return catches_import_error and not used


def check_process(tree: ast.Module, filename: str,
                  slot: tuple[tuple[str, str], ...] = REGISTRY_LOADER_SLOT) -> list[Violation]:
    out: list[Violation] = []
    sp_scopes = _subprocess_scopes(filename)
    # the registry-loader exemption applies only while the slot holds exactly one entry
    loader = slot[0] if len(slot) == 1 else None
    os_alias: set[str] = set()
    sp_alias: set[str] = set()
    asyncio_alias: set[str] = set()

    def add(node: ast.AST, rule: str, detail: str) -> None:
        out.append(Violation(filename, _line(node), rule, detail))

    def dynamic(node: ast.AST, detail: str) -> None:
        scope = node._scope  # type: ignore[attr-defined]
        if (filename, scope, detail) in DYNAMIC_IMPORT_ALLOWLIST or (filename, scope) == loader:
            return
        add(node, DYNAMIC, f"dynamic import/evaluation: {detail}")

    def launcher(node: ast.AST, root: str, bound: str) -> None:
        kind = THIRD_PARTY_LAUNCHER_ALLOWLIST.get((filename, node._scope, root))  # type: ignore[attr-defined]
        if kind == "use" or (kind == "probe" and _probe_ok(node, bound)):
            return
        add(node, LAUNCHER, f"third-party process launcher {root!r}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                root = a.name.split(".")[0]
                bound = a.asname or root
                if root == "os":
                    os_alias.add(bound)
                elif root == "subprocess":
                    if sp_scopes is not None:
                        sp_alias.add(bound)
                    else:
                        add(node, PROCESS, f"imports subprocess (as {bound!r})")
                elif root == "asyncio":
                    asyncio_alias.add(bound)
                    if a.name.startswith("asyncio.subprocess"):
                        add(node, PROCESS, "imports asyncio.subprocess")
                elif root in FORBIDDEN_PROCESS_MODULES:
                    add(node, PROCESS, f"imports {a.name}")
                elif root in DYNAMIC_IMPORT_MODULES:
                    dynamic(node, a.name)
                elif root in THIRD_PARTY_LAUNCHERS:
                    launcher(node, root, bound)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            module = node.module or ""
            root = module.split(".")[0]
            names = [a.name for a in node.names]
            if module == "os":
                for name in names:
                    if name == "*" or _os_forbidden(name):
                        add(node, PROCESS, f"from os import {name}")
            elif root == "subprocess" or root in FORBIDDEN_PROCESS_MODULES:
                add(node, PROCESS, f"from {module} import {', '.join(names)}")
            elif root == "asyncio":
                if module.startswith("asyncio.subprocess"):
                    add(node, PROCESS, f"from {module} import {', '.join(names)}")
                for name in names:
                    if name in ASYNCIO_FORBIDDEN or name == "*":
                        add(node, PROCESS, f"from {module} import {name}")
            elif root == "concurrent":
                for name in names:
                    if name in ANY_RECEIVER_FORBIDDEN or name == "*":
                        add(node, PROCESS, f"from {module} import {name}")
            elif root in DYNAMIC_IMPORT_MODULES:
                dynamic(node, f"{module}.{','.join(names)}")
            elif root in THIRD_PARTY_LAUNCHERS:
                launcher(node, root, node.names[0].asname or node.names[0].name)

    module_aliases = os_alias | sp_alias | asyncio_alias
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = node.value.id if isinstance(node.value, ast.Name) else None
            if base in os_alias and _os_forbidden(node.attr):
                add(node, PROCESS, f"os.{node.attr}")
            elif base in sp_alias:
                scopes = sp_scopes or {}
                allowed = scopes.get("*", frozenset()) | scopes.get(node._scope, frozenset())  # type: ignore[attr-defined]
                if node.attr not in allowed:
                    add(node, PROCESS, f"subprocess.{node.attr} in {node._scope or '<module>'}")  # type: ignore[attr-defined]
            elif base in asyncio_alias and node.attr in ASYNCIO_FORBIDDEN:
                add(node, PROCESS, f"asyncio.{node.attr}")
            elif node.attr in ANY_RECEIVER_FORBIDDEN:
                add(node, PROCESS, f".{node.attr}")
            if base == "sys" and node.attr == "modules":
                dynamic(node, "sys.modules")
        elif isinstance(node, ast.Name) and _is_load(node):
            if node.id in DYNAMIC_BUILTINS:
                dynamic(node, node.id)
            elif node.id in module_aliases:
                parent = node._parent  # type: ignore[attr-defined]
                if not (isinstance(parent, ast.Attribute) and parent.value is node):
                    add(node, PROCESS, f"module object {node.id!r} used as a value")
    return out


# --- 3. network use ------------------------------------------------------------------

def _under(dotted: str, prefix: str) -> bool:
    return dotted == prefix or dotted.startswith(prefix + ".")


def _is_network(dotted: str) -> bool:
    return any(_under(dotted, m) for m in NETWORK_MODULES)


def _within(scope: str, scopes: frozenset[str]) -> bool:
    return any(_under(scope, s) for s in scopes)


def _import_aliases(tree: ast.Module) -> dict[str, set[str]]:
    """Name bound by an import, anywhere in the module -> the dotted names it may stand for."""
    aliases: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                bound, target = (a.asname, a.name) if a.asname else ((root := a.name.split(".")[0]), root)
                aliases.setdefault(bound, set()).add(target)
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            for a in node.names:
                if a.name != "*":
                    aliases.setdefault(a.asname or a.name, set()).add(f"{node.module}.{a.name}")
    return aliases


def _attribute_chain(node: ast.Name) -> tuple[list[str], ast.AST]:
    """``urllib`` in ``urllib.request.urlopen`` -> (["request", "urlopen"], outermost node)."""
    attrs: list[str] = []
    cur: ast.AST = node
    while isinstance(cur._parent, ast.Attribute) and cur._parent.value is cur:  # type: ignore[attr-defined]
        cur = cur._parent  # type: ignore[attr-defined]
        attrs.append(cur.attr)  # type: ignore[attr-defined]
    return attrs, cur


def _method_name(scope: str) -> str:
    """The function a scope names: ``HttpxTool.validate_parameters.inner`` -> its
    outermost function below the class, ``validate_parameters``."""
    parts = scope.split(".")
    return parts[1] if len(parts) > 1 else parts[0]


def _is_hook(name: str) -> bool:
    return name.lstrip("_") in TOOL_HOOKS or ARGV_BUILDER_WORD in name


def _where(scope: str) -> str:
    if not scope:
        return "<module>"
    return f"hook {scope}" if any(_is_hook(part) for part in scope.split(".")) else scope


def network_uses(tree: ast.Module) -> list[tuple[ast.AST, str, bool]]:
    """(node, dotted name, is an import) for every network import and use."""
    found: list[tuple[ast.AST, str, bool]] = []
    aliases = _import_aliases(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found += [(node, a.name, True) for a in node.names if _is_network(a.name)]
        elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
            dotted = [f"{node.module}.{a.name}" for a in node.names]
            found += [(node, d, True) for d in dotted if _is_network(d) or _is_network(node.module)]
        elif isinstance(node, ast.Name) and _is_load(node) and node.id in aliases:
            attrs, _ = _attribute_chain(node)
            for target in sorted(aliases[node.id]):
                dotted = ".".join([target, *attrs])
                if _is_network(dotted):
                    found.append((node, dotted, False))
                    break
        elif isinstance(node, ast.Attribute) and node.attr in NETWORK_ANY_RECEIVER:
            root = node.value
            while isinstance(root, ast.Attribute):
                root = root.value
            if not (isinstance(root, ast.Name) and root.id in aliases):
                found.append((node, f"<any>.{node.attr}", False))
    return found


def _long_running_calls(tree: ast.Module) -> list[ast.Call]:
    return [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _call_name(n) == LONG_RUNNING_CALL]


def remote_handle_classes(tree: ast.Module) -> set[str]:
    """Top-level classes derived from ``RemoteHandle`` (by name or attribute)."""
    return {
        n.name for n in tree.body if isinstance(n, ast.ClassDef)
        and any((isinstance(b, ast.Name) and b.id == REMOTE_HANDLE_BASE)
                or (isinstance(b, ast.Attribute) and b.attr == REMOTE_HANDLE_BASE) for b in n.bases)
    }


def recovery_stop_functions(tree: ast.Module) -> set[str]:
    """Top-level functions a ``LongRunning(...)`` call names as ``recovery_stop``."""
    functions = {n.name for n in tree.body if isinstance(n, _FUNCS)}
    return {
        k.value.id for call in _long_running_calls(tree) for k in call.keywords
        if k.arg == RECOVERY_STOP and isinstance(k.value, ast.Name) and k.value.id in functions
    }


def remote_scopes(tree: ast.Module) -> set[str]:
    """Where a long-running plugin may use the network besides run: its remote
    handle classes and its recovery-stop function."""
    return remote_handle_classes(tree) | recovery_stop_functions(tree)


def _in_long_running_call(node: ast.AST) -> bool:
    cur = getattr(node, "_parent", None)
    while cur is not None:
        if isinstance(cur, ast.Call) and _call_name(cur) == LONG_RUNNING_CALL:
            return True
        cur = getattr(cur, "_parent", None)
    return False


def check_remote_references(tree: ast.Module, filename: str) -> list[Violation]:
    """In a tool module, a remote handle class or recovery-stop function is
    named only inside the remote scopes, the run scopes and the
    ``LongRunning(...)`` declaration: a hook, a normalizer or any other code
    that reached one would use the network outside them."""
    if not is_tool_module(filename):
        return []
    names = remote_scopes(tree)
    allowed = frozenset(names) | tool_run_scopes(tree)
    out: list[Violation] = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Name) and _is_load(node) and node.id in names):
            continue
        scope = node._scope  # type: ignore[attr-defined]
        if _within(scope, allowed) or _in_long_running_call(node):
            continue
        out.append(Violation(filename, _line(node), REMOTE_REF,
                             f"{node.id} (remote handle or recovery stop) named in {_where(scope)}: only run, "
                             "the remote handle, the recovery stop and the LongRunning declaration reach them"))
    return out


def check_network(tree: ast.Module, filename: str) -> list[Violation]:
    """Network use only in a tool's run scopes and a long-running plugin's
    remote scopes (tool modules) or where NETWORK_USE_ALLOWLIST says."""
    out: list[Violation] = []
    run = (tool_run_scopes(tree) | remote_scopes(tree)) if is_tool_module(filename) else frozenset()
    allowed = NETWORK_USE_ALLOWLIST.get(filename, {})
    for node, dotted, is_import in network_uses(tree):
        scope = node._scope  # type: ignore[attr-defined]
        if _within(scope, run):
            continue
        modules = allowed.get(scope)
        if modules is not None and (scope or is_import) and any(_under(dotted, m) for m in modules):
            continue
        what = f"imports network module {dotted!r}" if is_import else f"network use {dotted}"
        if is_tool_module(filename):
            why = ("a tool uses the network only in run or a private helper reachable only from run "
                   "(a long-running tool also in its remote handle and recovery stop)")
        else:
            why = "only a tool's run and the allowlisted llm.py/resolve.py functions may use the network"
        out.append(Violation(filename, _line(node), NETWORK, f"{what} in {_where(scope)}: {why}"))
    return out


# --- 4. tool modules: run scopes, the process runner, hooks ---------------------------

def _graph_nodes(tree: ast.Module) -> dict[str, ast.AST]:
    nodes: dict[str, ast.AST] = {}
    for top in tree.body:
        if isinstance(top, _FUNCS):
            nodes[top.name] = top
        elif isinstance(top, ast.ClassDef):
            for item in top.body:
                if isinstance(item, _FUNCS):
                    nodes[f"{top.name}.{item.name}"] = item
    return nodes


MODULE_ENTRY = "<module>"


def _containing(scope: str, nodes: dict[str, ast.AST]) -> str:
    best = MODULE_ENTRY
    for name in nodes:
        if _under(scope, name) and (best == MODULE_ENTRY or len(name) > len(best)):
            best = name
    return best


def tool_call_graph(tree: ast.Module) -> dict[str, set[str]]:
    """Edges between module functions and methods of top-level classes, by
    reference (a call or the bare name): ``f``, ``self.m``, ``cls.m``,
    ``Class.m``. Code at module or class-body level is ``<module>``."""
    nodes = _graph_nodes(tree)
    classes = {n.name for n in tree.body if isinstance(n, ast.ClassDef)}
    edges: dict[str, set[str]] = {name: set() for name in [*nodes, MODULE_ENTRY]}
    for node in ast.walk(tree):
        target = None
        scope = getattr(node, "_scope", "")
        if isinstance(node, ast.Name) and _is_load(node) and node.id in nodes:
            target = node.id
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            receiver = node.value.id
            owner = scope.split(".")[0] if receiver in ("self", "cls") else receiver
            if owner in classes and f"{owner}.{node.attr}" in nodes:
                target = f"{owner}.{node.attr}"
        if target is not None:
            edges[_containing(scope, nodes)].add(target)
    return edges


def _is_entry(name: str) -> bool:
    last = name.rsplit(".", 1)[-1]
    return name == MODULE_ENTRY or not last.startswith("_") or (last.startswith("__") and last.endswith("__"))


def _reached_from(edges: dict[str, set[str]]) -> dict[str, set[str]]:
    reached: dict[str, set[str]] = {name: set() for name in edges}
    for start in (n for n in edges if _is_entry(n)):
        seen, stack = set(), list(edges[start])
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            reached[cur].add(start)
            stack.extend(edges.get(cur, ()))
    return reached


def tool_classes(tree: ast.Module) -> set[str]:
    """Top-level classes defining ``run``: the tools a module provides."""
    return {
        n.name for n in tree.body if isinstance(n, ast.ClassDef)
        and any(isinstance(m, _FUNCS) and m.name == TOOL_RUN for m in n.body)
    }


def tool_run_scopes(tree: ast.Module) -> frozenset[str]:
    """Each tool class's ``run`` plus the private helpers reached only from
    ``run`` methods. A hook or argv builder is never a run scope."""
    edges = tool_call_graph(tree)
    runs = {f"{c}.{TOOL_RUN}" for c in tool_classes(tree)}
    reached = _reached_from(edges)
    helpers = {
        name for name, sources in reached.items()
        if not _is_entry(name) and not _is_hook(_method_name(name)) and sources and sources <= runs
    }
    return frozenset(runs | helpers)


def runner_attributes(tree: ast.Module) -> set[str]:
    """``self.<attr>`` that holds the process runner: assigned run_subprocess or
    a parameter whose default is run_subprocess (``self._runner = runner``)."""
    attrs: set[str] = set()
    for fn in (n for n in ast.walk(tree) if isinstance(n, _FUNCS)):
        args = fn.args
        positional = [*args.posonlyargs, *args.args]
        pairs = list(zip(positional[len(positional) - len(args.defaults):], args.defaults))
        pairs += [(a, d) for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None]
        holders = {a.arg for a, d in pairs if isinstance(d, ast.Name) and d.id == PROCESS_RUNNER}
        holders.add(PROCESS_RUNNER)
        for node in ast.walk(fn):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                pairs_ = (zip(target.elts, node.value.elts)
                          if isinstance(target, ast.Tuple) and isinstance(node.value, ast.Tuple)
                          else [(target, node.value)])
                for t, v in pairs_:
                    if (isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self"
                            and isinstance(v, ast.Name) and v.id in holders):
                        attrs.add(t.attr)
    return attrs


def check_tool_runner(tree: ast.Module, filename: str) -> list[Violation]:
    """In a tool module the process runner is touched only from run scopes:
    ``run_subprocess`` (other than as a parameter default) and any
    ``self.<attr>`` holding it. And no method or function in the module may
    reach a tool's run."""
    if not is_tool_module(filename):
        return []
    out: list[Violation] = []
    run = tool_run_scopes(tree)
    holders = runner_attributes(tree)
    for node in ast.walk(tree):
        scope = getattr(node, "_scope", "")
        if isinstance(node, ast.Name) and _is_load(node) and node.id == PROCESS_RUNNER:
            if isinstance(node._parent, ast.arguments) or scope == PROCESS_RUNNER:  # type: ignore[attr-defined]
                continue
            what = PROCESS_RUNNER
        elif (isinstance(node, ast.Attribute) and _is_load(node) and node.attr in holders
              and isinstance(node.value, ast.Name) and node.value.id == "self"):
            what = f"self.{node.attr} (the process runner)"
        elif isinstance(node, ast.Call) and _call_name(node) in REFLECTION_CALLS and any(
                isinstance(a, ast.Constant) and a.value in holders | {PROCESS_RUNNER, TOOL_RUN} for a in node.args):
            what = f"{_call_name(node)}() on the process runner or run"
        else:
            continue
        if not _within(scope, run):
            out.append(Violation(filename, _line(node), RUN_ONLY,
                                 f"{what} in {_where(scope)}: only run, or a private helper reachable "
                                 f"only from run, may start a process"))
    reached = _reached_from(tool_call_graph(tree))
    for cls in sorted(tool_classes(tree)):
        callers = sorted(reached.get(f"{cls}.{TOOL_RUN}", set()))
        if callers:
            out.append(Violation(filename, 0, RUN_ONLY,
                                 f"{cls}.{TOOL_RUN} is reachable from {callers}: only the toolbox calls run"))
    return out


# --- 8. the registry-loader slot ---------------------------------------------------------

def check_registry_loader_slot(slot: object, source: str = "REGISTRY_LOADER_SLOT") -> list[Violation]:
    """At most one entry, and it names one function in one module."""
    out: list[Violation] = []
    entries = list(slot) if isinstance(slot, tuple) else None
    if entries is None:
        return [Violation(source, 0, REGISTRY_SLOT, "the registry-loader slot must be a tuple")]
    if len(entries) > 1:
        out.append(Violation(source, 0, REGISTRY_SLOT,
                             f"{len(entries)} registry-loader entries {entries}: the slot holds at most one "
                             f"(module, function)"))
    for entry in entries:
        ok = (isinstance(entry, tuple) and len(entry) == 2 and all(isinstance(x, str) and x for x in entry)
              and entry[0].endswith(".py") and entry[1] != "*")
        if not ok:
            out.append(Violation(source, 0, REGISTRY_SLOT,
                                 f"registry-loader entry {entry!r} must be (module.py, function)"))
    return out


# --- 8b. the registry binding -------------------------------------------------------------

# The registry the run uses is ``op06d.registry.REGISTRY``, read through
# ``op06d.toolplugin.active_registry``. Each is bound once, in its own module;
# nothing else in src/ may bind, rebind or replace either (a test may, with
# monkeypatch). A read-only import of the same name from its module is not a binding.
REGISTRY_NAME = "REGISTRY"
ACTIVE_REGISTRY = "active_registry"
REGISTRY_BINDERS = {
    REGISTRY_NAME: ("registry.py", "op06d.registry"),  # REGISTRY = Registry(SHIPPED_PLUGINS)
    ACTIVE_REGISTRY: ("toolplugin.py", "op06d.toolplugin"),  # def active_registry(): reads REGISTRY
}


def _binds(node: ast.AST) -> list[tuple[str, str]]:
    """(name, how) for each binding of a registry name by ``node``."""
    names = REGISTRY_BINDERS
    if isinstance(node, ast.Name) and node.id in names and isinstance(node.ctx, (ast.Store, ast.Del)):
        return [(node.id, "assigned" if isinstance(node.ctx, ast.Store) else "deleted")]
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in names:
        return [(node.name, "defined")]
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return [(n, "declared global") for n in node.names if n in names]
    if isinstance(node, ast.Import):
        return [(a.asname, "imported as") for a in node.names if a.asname in names]
    if isinstance(node, ast.ImportFrom):
        out = []
        for a in node.names:
            bound = a.asname or a.name
            if bound in names and not (a.name == bound and node.module == names[bound][1]):
                out.append((bound, f"imported from {node.module or '.'} as"))
        return out
    return []


def _rebinds(node: ast.AST) -> str | None:
    """How ``node`` replaces a registry name on another object, or None."""
    names = REGISTRY_BINDERS
    if isinstance(node, ast.Attribute) and node.attr in names and isinstance(node.ctx, (ast.Store, ast.Del)):
        return f"attribute .{node.attr} {'assigned' if isinstance(node.ctx, ast.Store) else 'deleted'}"
    if (isinstance(node, ast.Subscript) and isinstance(node.ctx, (ast.Store, ast.Del))
            and isinstance(node.slice, ast.Constant) and node.slice.value in names):
        return f"item [{node.slice.value!r}] assigned"
    if isinstance(node, ast.Call) and _call_name(node) in ("setattr", "delattr") and len(node.args) >= 2:
        name = node.args[1]
        if isinstance(name, ast.Constant) and name.value in names:
            return f"{_call_name(node)}() on {name.value!r}"
    return None


def check_registry_binding(tree: ast.Module, filename: str) -> list[Violation]:
    """``REGISTRY`` is bound only in registry.py and ``active_registry`` only in
    toolplugin.py, each once at module level; nothing anywhere rebinds either on
    another object (``op06d.registry.REGISTRY = ...``, setattr, ``__dict__``)."""
    out: list[Violation] = []
    seen = {name: 0 for name in REGISTRY_BINDERS}
    for node in ast.walk(tree):
        scope = getattr(node, "_scope", "") or "<module>"
        for name, how in _binds(node):
            home = REGISTRY_BINDERS[name][0]
            at_module_level = scope == "<module>"
            if filename == home and how in ("assigned", "defined") and at_module_level:
                seen[name] += 1
                continue
            out.append(Violation(filename, _line(node), REGISTRY_BINDING,
                                 f"{name} {how} in {scope}: only {home} binds it, once, at module level"))
        how = _rebinds(node)
        if how:
            out.append(Violation(filename, _line(node), REGISTRY_BINDING,
                                 f"{how} in {scope}: nothing in src/ replaces the registry"))
    for name, count in seen.items():
        if count > 1:
            out.append(Violation(filename, 0, REGISTRY_BINDING, f"{name} is bound {count} times"))
    return out


# --- 7. tool references (who may name a wrapper, a plugin, the runner, default_tools) --

PLUGIN_MODULE_PREFIX = f"op06d.{PLUGIN_PACKAGE}"


def _absolute_module(node: ast.ImportFrom, filename: str) -> str:
    """The absolute module of a ``from ... import``, resolving relative imports
    against ``filename``'s package (``plugins/x.py`` is in ``op06d.plugins``)."""
    if not node.level:
        return node.module or ""
    package = ["op06d", *filename.split("/")[:-1]]
    base = package[:len(package) - (node.level - 1)]
    return ".".join([*base, *([node.module] if node.module else [])])


def imported_modules(node: ast.AST, filename: str) -> list[str]:
    """Every module an import statement may load, in absolute form."""
    if isinstance(node, ast.Import):
        return [a.name for a in node.names]
    if isinstance(node, ast.ImportFrom):
        module = _absolute_module(node, filename)
        return [module, *(f"{module}.{a.name}" for a in node.names)]
    return []


def _is_plugin_import(module: str) -> bool:
    return _under(module, PLUGIN_MODULE_PREFIX)


def plugin_classes(modules: dict[str, ast.Module]) -> set[str]:
    """The tool classes defined in plugin modules."""
    return {c for name, tree in modules.items() if is_plugin_module(name) for c in tool_classes(tree)}


def check_wrapper_references(tree: ast.Module, filename: str,
                             plugins: frozenset[str] | set[str] = frozenset()) -> list[Violation]:
    """``run_subprocess`` only in tool modules; ``default_tools`` only in tools.py
    and its allowed callers; ``build_tools`` only in BUILD_TOOLS_CALLERS; a
    plugin's ``.build`` only in plugin modules and TOOL_CONSTRUCTORS; a tool
    class (a concrete wrapper, a class in ``plugins``, or any name imported
    from a plugin module) only in its own module or a TOOL_CONSTRUCTORS
    function; a plugin module imported only by another plugin module, by
    PLUGIN_REGISTRY_MODULE at module level, or by a TOOL_CONSTRUCTORS function."""
    out: list[Violation] = []

    def add(node: ast.AST, detail: str) -> None:
        out.append(Violation(filename, _line(node), WRAPPER_REF, detail))

    def constructor(node: ast.AST) -> bool:
        return (filename, node._scope) in TOOL_CONSTRUCTORS  # type: ignore[attr-defined]

    def where(node: ast.AST) -> str:
        return node._scope or "<module>"  # type: ignore[attr-defined]

    own = {n.name for n in tree.body if isinstance(n, ast.ClassDef)} if is_tool_module(filename) else set()
    classes = set(CONCRETE_WRAPPER_CLASSES) | set(plugins)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            loaded = imported_modules(node, filename)
            if any(_is_plugin_import(m) for m in loaded):
                if isinstance(node, ast.ImportFrom) and _absolute_module(node, filename) != PLUGIN_MODULE_PREFIX:
                    classes |= {a.asname or a.name for a in node.names}  # names from inside a plugin module
                registry = filename == PLUGIN_REGISTRY_MODULE and not node._scope  # type: ignore[attr-defined]
                if not (is_plugin_module(filename) or registry or constructor(node)):
                    add(node, f"plugin module imported in {where(node)}, outside the registry's pinned "
                              f"tuple ({PLUGIN_REGISTRY_MODULE}) and {sorted(TOOL_CONSTRUCTORS)}")
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Name):
            names = [node.id]
        elif isinstance(node, ast.Attribute):
            names = [node.attr]
            if (node.attr == BUILD_ATTRIBUTE and not is_plugin_module(filename) and not constructor(node)):
                add(node, f".{BUILD_ATTRIBUTE} in {where(node)}: only {sorted(TOOL_CONSTRUCTORS)} builds a tool")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name.split(".")[-1] for a in node.names]
        elif (isinstance(node, ast.Call) and _call_name(node) in REFLECTION_CALLS
              and any(isinstance(a, ast.Constant) and a.value == BUILD_ATTRIBUTE for a in node.args)
              and not constructor(node)):
            add(node, f"{_call_name(node)}() on {BUILD_ATTRIBUTE!r} in {where(node)}: only "
                      f"{sorted(TOOL_CONSTRUCTORS)} builds a tool")
        for name in names:
            if name == PROCESS_RUNNER and not is_tool_module(filename):
                add(node, "run_subprocess referenced outside the tool layer")
            elif name in classes and name not in own and not constructor(node):
                add(node, f"tool class {name} referenced in {where(node)}, outside its own module and the "
                          f"sanctioned constructor {sorted(TOOL_CONSTRUCTORS)}")
            elif name == "default_tools" and filename != "tools.py" and filename not in DEFAULT_TOOLS_CALLERS:
                add(node, "default_tools referenced by a module that is not an allowed caller")
            elif (name == BUILD_TOOLS and filename != PLUGIN_REGISTRY_MODULE
                  and (filename, node._scope) not in BUILD_TOOLS_CALLERS):  # type: ignore[attr-defined]
                add(node, f"build_tools referenced in {where(node)}: only {sorted(BUILD_TOOLS_CALLERS)} "
                          "delegates to it")
    return out


# --- 5. wrapper calls inside tools.py (call graph) -------------------------------------

def _toolbox_class(tree: ast.Module) -> ast.ClassDef:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "GatedToolbox":
            return node
    raise AssertionError("GatedToolbox class not found")


def _is_tool_invocation(node: ast.AST, sp_alias: set[str]) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "run":
        return not (isinstance(node.value, ast.Name) and node.value.id in sp_alias)
    if isinstance(node, ast.Call) and _call_name(node) in REFLECTION_CALLS:
        return any(isinstance(a, ast.Constant) and a.value == "run" for a in node.args)
    return False


def check_tools_module(tree: ast.Module, filename: str = "tools.py") -> list[Violation]:
    out: list[Violation] = []

    def add(node: ast.AST, rule: str, detail: str) -> None:
        out.append(Violation(filename, _line(node), rule, detail))

    sp_alias = {
        (a.asname or a.name) for n in ast.walk(tree) if isinstance(n, ast.Import)
        for a in n.names if a.name == "subprocess"
    }
    cls = _toolbox_class(tree)
    methods = {n.name: n for n in cls.body if isinstance(n, _FUNCS)}

    for name in methods:
        if name.startswith("__") and name.endswith("__") and name not in TOOLBOX_DUNDERS:
            add(methods[name], SURFACE, f"GatedToolbox defines special method {name}")

    invoke_scope = "GatedToolbox.__execute"
    for node in ast.walk(tree):
        if _is_tool_invocation(node, sp_alias) and node._scope != invoke_scope:  # type: ignore[attr-defined]
            add(node, WRAPPER_CALL,
                f"tool invocation in {node._scope or '<module>'}, outside {invoke_scope}")  # type: ignore[attr-defined]

    edges: dict[str, set[str]] = {name: set() for name in methods}
    touches_registry: set[str] = set()
    for name, fn in methods.items():
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
                if node.attr in methods:
                    edges[name].add(node.attr)
                if node.attr == "__tools":
                    touches_registry.add(name)

    def entry_points(target: str) -> set[str]:
        found: set[str] = set()
        for start in methods:
            if start.startswith("_") and not (start.startswith("__") and start.endswith("__")):
                continue
            seen, stack = set(), [start]
            while stack:
                cur = stack.pop()
                if cur in seen:
                    continue
                seen.add(cur)
                stack.extend(edges[cur])
            if target in seen and start != "__init__":
                found.add(start)
        return found

    if "__execute" not in methods or TOOLBOX_EXECUTE not in methods:
        add(cls, WRAPPER_CALL, "GatedToolbox must define execute and __execute")
        return out
    guarded = (touches_registry - TOOL_REGISTRY_READERS) | {"__execute"}
    for name in sorted(guarded):
        entries = entry_points(name)
        if entries != {TOOLBOX_EXECUTE}:
            add(methods[name], WRAPPER_CALL,
                f"GatedToolbox.{name} reaches the tools and is reachable from {sorted(entries)}, "
                f"not only from {TOOLBOX_EXECUTE}")
    return out


# --- 6. toolbox surface ------------------------------------------------------------------

def toolbox_public_surface(tree: ast.Module) -> set[str]:
    cls = _toolbox_class(tree)
    names: set[str] = set()
    for node in cls.body:
        if isinstance(node, _DEFS):
            names.add(node.name)
        elif isinstance(node, ast.Assign):
            names |= {t.id for t in node.targets if isinstance(t, ast.Name)}
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            names.add(node.target.id)
    for node in ast.walk(cls):
        if (isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store)
                and isinstance(node.value, ast.Name) and node.value.id == "self"):
            names.add(node.attr)
    return {n for n in names if not n.startswith("_")}


def _mangled_access(tree: ast.Module, filename: str) -> list[Violation]:
    out = []
    for node in ast.walk(tree):
        text = None
        if isinstance(node, ast.Attribute):
            text = node.attr
        elif isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        if text and text.startswith("_GatedToolbox__"):
            out.append(Violation(filename, _line(node), TOOLBOX_USE, f"name-mangled access {text!r}"))
    return out


def _assigned_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for t in target.elts for n in _assigned_names(t)]
    if isinstance(target, ast.Starred):
        return _assigned_names(target.value)
    return []


class _Taint:
    """Names (and ``self.<attr>``) in one module that hold a tracked object."""

    def __init__(self) -> None:
        self.names: set[str] = set()
        self.self_attrs: set[str] = set()

    def is_tainted(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.names
        if isinstance(node, ast.Attribute):
            return (isinstance(node.value, ast.Name) and node.value.id == "self"
                    and node.attr in self.self_attrs)
        if isinstance(node, (ast.Subscript, ast.Starred)):
            return self.is_tainted(node.value)
        return False

    def carries(self, node: ast.AST, is_source) -> bool:
        """True if evaluating ``node`` yields a tracked object itself."""
        if is_source(node, False) or self.is_tainted(node):
            return True
        if isinstance(node, ast.IfExp):
            return self.carries(node.body, is_source) or self.carries(node.orelse, is_source)
        if isinstance(node, ast.BoolOp):
            return any(self.carries(v, is_source) for v in node.values)
        if isinstance(node, ast.NamedExpr):
            return self.carries(node.value, is_source)
        if isinstance(node, ast.Call) and _call_name(node) in RAW_TOOL_PASSTHROUGH:
            return any(self.carries(a, is_source) for a in node.args)
        return False

    def bind(self, target: ast.AST) -> bool:
        before = (len(self.names), len(self.self_attrs))
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id == "self":
            self.self_attrs.add(target.attr)
        self.names.update(_assigned_names(target))
        return before != (len(self.names), len(self.self_attrs))


def _propagate(tree: ast.Module, taint: _Taint, is_source) -> None:
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation is not None and is_source(node.annotation, True):
            taint.names.add(node.arg)
    changed = True
    while changed:
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                if taint.carries(node.value, is_source):
                    changed |= any([taint.bind(t) for t in node.targets])
            elif isinstance(node, ast.AnnAssign):
                if (is_source(node.annotation, True)
                        or (node.value is not None and taint.carries(node.value, is_source))):
                    changed |= taint.bind(node.target)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                if taint.is_tainted(node.iter):
                    changed |= taint.bind(node.target)
            elif isinstance(node, ast.NamedExpr):
                if taint.carries(node.value, is_source):
                    changed |= taint.bind(node.target)


def _annotation_text(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ast.unparse(node)


def check_toolbox_use(tree: ast.Module, filename: str) -> tuple[list[Violation], set[str]]:
    """Attribute use of GatedToolbox instances outside tools.py. Returns
    (violations, attributes used)."""
    def is_source(node: ast.AST, annotation: bool) -> bool:
        if annotation:
            return bool(re.search(r"\bGatedToolbox\b", _annotation_text(node)))
        return isinstance(node, ast.Call) and _call_name(node) == "GatedToolbox"

    taint = _Taint()
    _propagate(tree, taint, is_source)
    out = _mangled_access(tree, filename)
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and taint.is_tainted(node.value):
            used.add(node.attr)
            if node.attr not in TOOLBOX_SURFACE:
                out.append(Violation(filename, _line(node), TOOLBOX_USE,
                                     f"toolbox attribute .{node.attr} is not on the allowlist"))
        elif isinstance(node, ast.Call) and _call_name(node) in REFLECTION_CALLS:
            if any(taint.is_tainted(a) for a in node.args):
                out.append(Violation(filename, _line(node), TOOLBOX_USE,
                                     f"{_call_name(node)}() on a toolbox"))
    return out, used


def check_raw_tool_use(tree: ast.Module, filename: str) -> list[Violation]:
    """Outside tools.py, raw tool objects (``default_tools()`` or ``build_tools()`` results or
    anything annotated ``Tool``) may only be read for RAW_TOOL_ATTRIBUTES and
    passed to RAW_TOOL_SINKS."""
    def is_source(node: ast.AST, annotation: bool) -> bool:
        if annotation:
            return bool(re.search(r"\bTool\b", _annotation_text(node)))
        return isinstance(node, ast.Call) and _call_name(node) in ("default_tools", BUILD_TOOLS)

    taint = _Taint()
    _propagate(tree, taint, is_source)
    out: list[Violation] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and taint.is_tainted(node.value):
            if node.attr not in RAW_TOOL_ATTRIBUTES:
                out.append(Violation(filename, _line(node), RAW_TOOL,
                                     f"raw tool attribute .{node.attr} used outside the toolbox"))
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            args = [*node.args, *(k.value for k in node.keywords)]
            if any(taint.is_tainted(a) for a in args) and name not in RAW_TOOL_SINKS | RAW_TOOL_PASSTHROUGH:
                out.append(Violation(filename, _line(node), RAW_TOOL,
                                     f"raw tool object passed to {name or '<call>'}()"))
    return out


# --- the suite on today's code -------------------------------------------------------

def _report(violations: list[Violation]) -> str:
    return "\n" + "\n".join(str(v) for v in violations)


def test_only_the_plugins_subpackage_may_exist_and_every_module_is_scanned():
    assert not check_layout(SRC), _report(check_layout(SRC))
    modules = src_modules()
    assert WRAPPER_LAYER <= set(modules)
    assert set(modules) == {p.relative_to(SRC).as_posix() for p in SRC.rglob("*.py")}


def test_only_the_wrapper_layer_can_start_a_process():
    found = [v for name, tree in src_modules().items() for v in check_process(tree, name)]
    assert not found, _report(found)


def test_process_allowlists_are_not_stale():
    modules = src_modules()
    assert set(SUBPROCESS_USE_ALLOWLIST) == (WRAPPER_LAYER | EGRESS_SERVICE_MODULES | HOST_MODULES
                                             | REPORT_PROCESS_MODULES)
    for filename, scopes in SUBPROCESS_USE_ALLOWLIST.items():
        attrs = {
            (n._scope, n.attr) for n in ast.walk(modules[filename])
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "subprocess"
        }
        for scope, allowed in scopes.items():
            seen = {a for s, a in attrs if scope == "*" or s == scope}
            assert seen == set(allowed), (filename, scope, seen)
    for (filename, scope, module) in THIRD_PARTY_LAUNCHER_ALLOWLIST:
        imports = [
            n for n in ast.walk(modules[filename])
            if isinstance(n, (ast.Import, ast.ImportFrom)) and n._scope == scope
            and any((getattr(n, "module", None) or a.name).split(".")[0] == module for a in n.names)
        ]
        assert imports, (filename, scope, module)


def test_remote_handles_and_recovery_stops_are_reached_only_where_allowed():
    found = [v for name, tree in src_modules().items() for v in check_remote_references(tree, name)]
    assert not found, _report(found)


def test_only_allowed_places_use_the_network():
    found = [v for name, tree in src_modules().items() for v in check_network(tree, name)]
    assert not found, _report(found)


def test_network_allowlist_is_not_stale():
    modules = src_modules()
    assert set(NETWORK_USE_ALLOWLIST) == {"llm.py", "resolve.py", "egress.py", "egress_service.py",
                                          "health_probe.py", "web/server.py"}
    for filename, scopes in NETWORK_USE_ALLOWLIST.items():
        uses = network_uses(modules[filename])
        for scope, allowed in scopes.items():
            for module in allowed:
                assert any(n._scope == scope and _under(d, module) and (scope or imp)  # type: ignore[attr-defined]
                           for n, d, imp in uses), (filename, scope, module)


def test_tool_modules_start_processes_only_from_run():
    modules = src_modules()
    found = [v for name, tree in modules.items() for v in check_tool_runner(tree, name)]
    assert not found, _report(found)
    # the check is not vacuous: both wrappers hold the runner and use it from run only
    for filename, cls in (("nmap_tool.py", "NmapTool"), ("nuclei_tool.py", "NucleiTool")):
        tree = modules[filename]
        assert "_runner" in runner_attributes(tree), filename
        assert {f"{cls}.run", f"{cls}._run"} <= tool_run_scopes(tree), filename
        assert not {f"{cls}.{h}" for h in TOOL_HOOKS} & tool_run_scopes(tree), filename


def test_only_the_registry_module_binds_the_registry_and_nothing_replaces_it():
    modules = src_modules()
    found = [v for name, tree in modules.items() for v in check_registry_binding(tree, name)]
    assert not found, _report(found)
    for name, (home, _) in REGISTRY_BINDERS.items():
        tree = modules[home]
        bound = [n for n in tree.body if (isinstance(n, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == name for t in n.targets)) or (
            isinstance(n, _FUNCS) and n.name == name)]
        assert len(bound) == 1, (home, name)


def test_registry_loader_slot_is_reserved_and_dynamic_imports_stay_forbidden():
    assert not check_registry_loader_slot(REGISTRY_LOADER_SLOT), _report(
        check_registry_loader_slot(REGISTRY_LOADER_SLOT))
    assert REGISTRY_LOADER_SLOT == ()
    assert DYNAMIC_IMPORT_ALLOWLIST == frozenset()


def test_wrappers_plugins_runner_and_default_tools_are_named_only_where_allowed():
    modules = src_modules()
    plugins = plugin_classes(modules)
    found = [v for name, tree in modules.items() for v in check_wrapper_references(tree, name, plugins)]
    assert not found, _report(found)


def test_wrappers_are_imported_only_by_plugins_and_plugins_only_by_the_registry():
    importers: dict[str, set[str]] = {"wrapper": set(), "plugin": set()}
    for name, tree in src_modules().items():
        for node in ast.walk(tree):
            mods = imported_modules(node, name)
            if isinstance(node, ast.ImportFrom):
                mods += [a.name for a in node.names]
            if any(m.split(".")[-1] in CONCRETE_WRAPPER_MODULES for m in mods):
                importers["wrapper"].add(name)
            if any(_is_plugin_import(m) for m in mods) and not is_plugin_module(name):
                importers["plugin"].add(name)
                assert name == PLUGIN_REGISTRY_MODULE and not node._scope, (name, _line(node))  # type: ignore[attr-defined]
    assert importers["wrapper"] == {f"{PLUGIN_PACKAGE}/nmap.py", f"{PLUGIN_PACKAGE}/nuclei.py"}
    assert importers["plugin"] == {PLUGIN_REGISTRY_MODULE}


def test_default_tools_only_delegates_to_the_registry():
    tree = src_modules()["tools.py"]
    [fn] = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "default_tools"]
    calls = {_call_name(n) for n in ast.walk(fn) if isinstance(n, ast.Call)}
    assert BUILD_TOOLS in calls
    assert not calls & (CONCRETE_WRAPPER_CLASSES | {"from_engagement", BUILD_ATTRIBUTE}), calls


def test_tools_are_invoked_only_from_execute():
    found = check_tools_module(src_modules()["tools.py"])
    assert not found, _report(found)


def test_gatedtoolbox_public_surface_is_exactly_the_allowlist():
    assert toolbox_public_surface(src_modules()["tools.py"]) == set(TOOLBOX_SURFACE)


def test_code_outside_tools_py_uses_only_the_allowed_toolbox_surface():
    found: list[Violation] = []
    used_by: dict[str, set[str]] = {}
    for name, tree in src_modules().items():
        if name == "tools.py":
            found += _mangled_access(tree, name)
            continue
        violations, used = check_toolbox_use(tree, name)
        found += violations
        if used:
            used_by[name] = used
    assert not found, _report(found)
    assert TOOLBOX_EXECUTE in used_by.get("orchestrator.py", set())
    assert TOOLBOX_EXECUTE in used_by.get("cli.py", set())
    assert set().union(*used_by.values()) <= TOOLBOX_SURFACE


def test_raw_tool_objects_never_run_outside_the_toolbox():
    # The registry module builds the tools and hands the list back, so it holds
    # raw tools by design; test_the_registry_never_runs_a_tool checks it instead.
    found = [v for name, tree in src_modules().items()
             if not is_tool_module(name) and name != PLUGIN_REGISTRY_MODULE
             for v in check_raw_tool_use(tree, name)]
    assert not found, _report(found)


def test_the_registry_never_runs_a_tool():
    tree = src_modules()[PLUGIN_REGISTRY_MODULE]
    runs = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == TOOL_RUN]
    reflective = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _call_name(n) in REFLECTION_CALLS]
    assert not runs and not reflective, [_line(n) for n in runs + reflective]
    builds = [n for n in ast.walk(tree) if isinstance(n, ast.Attribute) and n.attr == BUILD_ATTRIBUTE]
    assert builds and all((PLUGIN_REGISTRY_MODULE, n._scope) in TOOL_CONSTRUCTORS for n in builds)  # type: ignore[attr-defined]


# --- LLM planner modules (from test_llm_boundary.py) ---------------------------------

LLM_FORBIDDEN_IMPORTS = {"subprocess", "op06d.tools", "op06d.nmap_tool", "op06d.nuclei_tool", "pty", "shlex"}


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            names.add(module)
            names |= {f"{module}.{a.name}" for a in node.names}
    return names


def test_model_adapters_cannot_reach_a_tool_or_a_process():
    for name in ("llm.py", "redaction.py"):
        found = _imports(SRC / name)
        assert not (found & LLM_FORBIDDEN_IMPORTS), (name, sorted(found & LLM_FORBIDDEN_IMPORTS))
        assert not [m for m in found if _is_plugin_import(m)], name
        source = (SRC / name).read_text(encoding="utf-8")
        for call in ("os.system", "os.popen", "os.exec", "os.spawn"):
            assert call not in source, (name, call)


def test_orchestrator_uses_the_toolbox_only_through_execute():
    tree = ast.parse((SRC / "orchestrator.py").read_text(encoding="utf-8"))
    used = {
        node.attr for node in ast.walk(tree)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute)
        and node.value.attr == "_toolbox"
    }
    assert used <= TOOLBOX_SURFACE, used
    assert TOOLBOX_EXECUTE in used
    assert not (_imports(SRC / "orchestrator.py") & {"subprocess", "op06d.nmap_tool", "op06d.nuclei_tool"})


def test_new_modules_are_where_the_chokepoint_scan_covers_them():
    assert (SRC / "llm.py").exists() and (SRC / "redaction.py").exists()
    assert all((SRC / name).exists() for name in (*READ_MODULES, REPORT_READ_MODULE))
    assert not check_layout(SRC)


# --- the read side: what a frontend uses never reaches the tools -----------------------

# The read API and the store's read side: no import, at any depth, of a module that runs or describes tools.
READ_MODULES = ("reader.py", "evidence_read.py")
# Report building for frontends: it needs the plugins' wording, through the registry, and nothing that runs them.
REPORT_READ_MODULE = "run_report.py"
READ_SIDE_FORBIDDEN = frozenset({"tools.py", "orchestrator.py", "registry.py", "nmap_tool.py", "nuclei_tool.py"})
TOOLBOX_NAMES = frozenset({"GatedToolbox", "default_tools", BUILD_TOOLS, "run_engagement"})


def module_level_imports(modules: dict[str, ast.Module], start: str) -> set[str]:
    """The files of ``modules`` that importing ``start`` loads, itself included."""
    seen: set[str] = set()
    todo = [start]
    while todo:
        name = todo.pop()
        if name in seen:
            continue
        seen.add(name)
        for node in ast.walk(modules[name]):
            if node._scope == "" and isinstance(node, (ast.Import, ast.ImportFrom)):  # type: ignore[attr-defined]
                for module in imported_modules(node, name):
                    path = module.removeprefix("op06d.").replace(".", "/") + ".py"
                    if module.startswith("op06d.") and path in modules:
                        todo.append(path)
    return seen


def names_used(tree: ast.Module) -> set[str]:
    return {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} \
        | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} \
        | {a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}


def test_the_read_modules_load_no_tool_code_and_build_no_toolbox():
    modules = src_modules()
    for name in READ_MODULES:
        loaded = module_level_imports(modules, name)
        assert not loaded & READ_SIDE_FORBIDDEN and not any(is_plugin_module(m) for m in loaded), (name, loaded)
        assert REPORT_READ_MODULE not in loaded and "report.py" not in loaded
    for name in (*READ_MODULES, REPORT_READ_MODULE):
        assert not names_used(modules[name]) & TOOLBOX_NAMES, name
        assert name not in SUBPROCESS_USE_ALLOWLIST and name not in NETWORK_USE_ALLOWLIST
    # Not vacuous: the store's write side does load the tool runner.
    assert "tools.py" in module_level_imports(modules, "evidence.py")
    assert "GatedToolbox" in names_used(modules["cli.py"])


def _op06d_names(node: ast.AST, filename: str) -> set[str]:
    """What an import statement takes from op06d, each as a dotted name."""
    if isinstance(node, ast.Import):
        return {a.name for a in node.names if a.name.split(".")[0] == "op06d"}
    if not isinstance(node, ast.ImportFrom):
        return set()
    package = ["op06d", *filename.split("/")[:-1]]
    base = ".".join([*package[:len(package) - node.level + 1], *([node.module] if node.module else [])]) \
        if node.level else (node.module or "")
    if base.split(".")[0] != "op06d":
        return set()
    whole = base == "op06d"  # from op06d import reader names a module; from op06d.reader import x is in one
    return {f"op06d.{a.name}" for a in node.names} if whole else {base}


def web_import_problems(modules: dict[str, ast.Module]) -> list[str]:
    return [f"{name}: {taken}" for name, tree in modules.items() if name.startswith(f"{WEB_PACKAGE}/")
            for node in ast.walk(tree) for taken in sorted(_op06d_names(node, name))
            if taken not in WEB_MAY_IMPORT and not f"{taken}.".startswith(f"op06d.{WEB_PACKAGE}.")]


def test_the_web_ui_reaches_op06d_only_through_the_read_api():
    modules = src_modules()
    assert {"web/__init__.py", "web/app.py", "web/server.py"} <= set(modules)
    assert not web_import_problems(modules)
    # Nothing of a run is reachable from the read API either, and only op06d web starts the web UI.
    assert "tools.py" not in module_level_imports(modules, "reader.py")
    users = {name for name, tree in modules.items() for node in ast.walk(tree)
             if any(f"{t}.".startswith(f"op06d.{WEB_PACKAGE}.") for t in _op06d_names(node, name))}
    assert {u for u in users if not u.startswith(f"{WEB_PACKAGE}/")} == {"web_command.py"}


@pytest.mark.parametrize("line", [
    "from op06d.gate import Gate", "from op06d import tools", "import op06d.orchestrator", "from op06d.cli import main",
    "from ..evidence import EvidenceStore", "from .. import writer_lock",
])
def test_the_web_import_check_catches_a_direct_import(tmp_path, line):
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "app.py").write_text(f"def f():\n    {line}\n", encoding="utf-8")
    assert web_import_problems(src_modules(tmp_path))


# The web UI's process: what it starts from, the web package and the chat.
WEB_PROCESS_MODULES = ("entry.py", "web_command.py", "console.py", "report_process.py")
WEB_PROCESS_FORBIDDEN = READ_SIDE_FORBIDDEN | {"gate.py", "toolplugin.py", "remote.py", "evidence.py", "cli.py",
                                               "report.py", REPORT_READ_MODULE}


def web_process_problems(modules: dict[str, ast.Module]) -> list[str]:
    """What the web UI's process would load of the tools, at any depth, or name of the toolbox."""
    out: list[str] = []
    for name in [*(m for m in WEB_PROCESS_MODULES if m in modules),
                 *(m for m in modules if m.startswith(f"{WEB_PACKAGE}/"))]:
        loaded = module_level_imports(modules, name)
        for node in ast.walk(modules[name]):  # and what a function of its own imports
            for module in imported_modules(node, name) if isinstance(node, (ast.Import, ast.ImportFrom)) else ():
                path = module.removeprefix("op06d.").replace(".", "/") + ".py"
                if module.startswith("op06d.") and path in modules and (name, path) != ("entry.py", "cli.py"):
                    loaded |= module_level_imports(modules, path)
        out += [f"{name} loads {m}" for m in sorted(loaded) if m in WEB_PROCESS_FORBIDDEN or is_plugin_module(m)]
        out += [f"{name} names {n}" for n in sorted(names_used(modules[name]) & TOOLBOX_NAMES)]
    return out


def test_the_web_process_and_the_chat_load_no_tool_code_at_any_depth():
    modules = src_modules()
    assert set(WEB_PROCESS_MODULES) <= set(modules)
    assert not web_process_problems(modules)
    # entry.py reaches op06d.cli for every other command, and only after it has turned op06d web away.
    main = next(n for n in modules["entry.py"].body if isinstance(n, ast.FunctionDef))
    kinds = [type(n).__name__ for n in main.body]
    assert kinds.index("If") < kinds.index("ImportFrom") and isinstance(main.body[kinds.index("If")].body[-1], ast.Return)
    assert "op06d.entry:main" in (ROOT / "pyproject.toml").read_text(encoding="utf-8")


@pytest.mark.parametrize("line", [
    "from op06d.gate import Gate", "from op06d import tools", "from op06d.plugins import nmap", "import op06d.registry",
    "from op06d.evidence import EvidenceStore", "from op06d.helper import x",
])
def test_the_web_process_check_catches_tool_code(tmp_path, line):
    for name in ("gate", "tools", "registry", "evidence"):
        (tmp_path / f"{name}.py").write_text("", encoding="utf-8")
    (tmp_path / "plugins").mkdir()
    (tmp_path / "plugins" / "nmap.py").write_text("", encoding="utf-8")
    (tmp_path / "helper.py").write_text("from op06d import tools\n", encoding="utf-8")
    for text in (line, f"def f():\n    {line}"):
        (tmp_path / "console.py").write_text(text + "\n", encoding="utf-8")
        assert web_process_problems(src_modules(tmp_path)), text
    (tmp_path / "console.py").write_text("GatedToolbox\n", encoding="utf-8")
    assert web_process_problems(src_modules(tmp_path)) == ["console.py names GatedToolbox"]


def test_the_chat_reads_a_run_only_through_the_read_api():
    taken = {t for node in ast.walk(src_modules()["console.py"]) for t in _op06d_names(node, "console.py")}
    assert taken == {"op06d.reader", "op06d.writer_lock", "op06d.audit", "op06d.llm", "op06d.model_profiles",
                     "op06d.providers", "op06d.redaction", "op06d.sanitize",
                     "op06d.report_process"}  # the report's own statement, built in another process
    assert "sqlite3" not in names_used(src_modules()["console.py"])


WEB_PROCESS_RUN = """
import sys, threading, time
from pathlib import Path
from op06d import entry, console
from op06d.web import server
out, run_id, profiles, log = sys.argv[1:]
class Model:
    last_usage = None
    def complete(self, system, messages): return "text"
def serve(outs, *, host, port, console, control):
    console._build = lambda settings, reply: Model()
    turn = console.ask("s", outs[0], run_id, "/activity")
    while turn.state != "done": time.sleep(.01)
    assert turn.answer == "text", turn.note
    from op06d.report_process import report_html
    assert b"<html" in report_html(outs[0], run_id)
    return 0
server.serve = serve
code = entry.main(["web", "--out", out, "--model-profiles", profiles, "--console-profile", "p", "--chat-log", log])
bad = [m for m in sys.modules if m.startswith("op06d.") and m.split(".")[1] in (
    "tools", "registry", "orchestrator", "gate", "plugins", "toolplugin", "remote", "cli", "evidence", "nmap_tool",
    "nuclei_tool")]
print(code, bad)
"""


def test_the_running_web_process_has_loaded_no_tool_code(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("jinja2")
    import os
    import subprocess
    import sys

    from op06d.engagement import load_engagement
    from op06d.evidence import EvidenceStore
    (tmp_path / "out").mkdir()
    store = EvidenceStore(tmp_path / "out" / "evidence.db")
    run_id = store.start_run(load_engagement(ROOT / "examples" / "engagement.yaml"))
    store.finish_run(run_id, status="completed")
    profiles = tmp_path / "profiles.yaml"
    profiles.write_text("profiles:\n  p: {format: ollama, base_url: 'http://127.0.0.1:9', model: m}\n", encoding="utf-8")
    done = subprocess.run([sys.executable, "-c", WEB_PROCESS_RUN, str(tmp_path / "out"), run_id, str(profiles),
                           str(tmp_path / "log")], env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
                          capture_output=True, text=True, timeout=120)
    assert (done.returncode, done.stdout.strip()) == (0, "0 []"), done.stderr


def test_a_web_server_anywhere_else_is_a_network_use(tmp_path):
    (tmp_path / "other.py").write_text("import uvicorn\nuvicorn.run(None)\n", encoding="utf-8")
    [tree] = src_modules(tmp_path).values()
    assert check_network(tree, "other.py") and check_network(tree, "web/app.py")


# --- health_signals hooks are data only ----------------------------------------------

DATA_ONLY = "data-only"
HEALTH_HOOK = "health_signals"
HEALTH_HELPERS_MODULE = "target_health.py"
# Names a health_signals hook, and every function it reaches, may not use: files,
# processes, the network, the environment, output, reflection and dynamic code.
# The hook reads the result it is given and returns data.
SIDE_EFFECT_NAMES = frozenset({
    "open", "print", "input", "Path", "PurePath", "pathlib", "os", "sys", "io", "shutil", "tempfile",
    "glob", "subprocess", "socket", "run_subprocess", "tool_environment", "getattr", "setattr", "delattr",
    "vars", "exec", "eval", "compile", "__import__", "importlib", "globals",
})
SIDE_EFFECT_ATTRIBUTES = frozenset({
    "read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "mkdir", "rmdir", "touch",
    "_runner", TOOL_RUN,
})
# Shipped plugins that read target health from their results.
HEALTH_PLUGINS = frozenset({"nmap", "httpx", "ffuf", "nuclei"})


def _health_roots(tree: ast.Module) -> set[str]:
    """Functions a module offers as its health_signals hook: any function of that
    name, and a name passed as ``health_signals=`` (the ToolPlugin field)."""
    roots = {n.name for n in ast.walk(tree) if isinstance(n, _FUNCS) and n.name == HEALTH_HOOK}
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == HEALTH_HOOK and isinstance(node.value, ast.Name):
            roots.add(node.value.id)
    return roots


def _reached_functions(tree: ast.Module, roots: set[str]) -> list[ast.AST]:
    """The functions named in ``roots`` and every function of the module they
    call by name (module functions) or through ``self`` (methods of their class)."""
    functions = [n for n in ast.walk(tree) if isinstance(n, _FUNCS)]
    module_level = {n.name: n for n in tree.body if isinstance(n, _FUNCS)}
    seen: dict[int, ast.AST] = {}
    todo = [n for n in functions if n.name in roots]
    while todo:
        fn = todo.pop()
        if id(fn) in seen:
            continue
        seen[id(fn)] = fn
        cls = fn._scope.split(".")[0] if fn._scope else ""  # type: ignore[attr-defined]
        for node in ast.walk(fn):
            if isinstance(node, ast.Name) and node.id in module_level:
                todo.append(module_level[node.id])
            elif (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                  and node.value.id == "self"):
                todo += [m for m in functions if m.name == node.attr and m._scope == cls]  # type: ignore[attr-defined]
    return list(seen.values())


def check_data_only(tree: ast.Module, filename: str, roots: set[str] | None = None) -> list[Violation]:
    """A health_signals hook, and every function it reaches in its module, uses
    no file, process, network, environment, output or reflection."""
    found: list[Violation] = []
    why = "a health_signals hook reads the result it is given and returns data"
    for fn in _reached_functions(tree, _health_roots(tree) if roots is None else roots):
        where = f"{fn._scope}.{fn.name}" if fn._scope else fn.name  # type: ignore[attr-defined]
        for node in ast.walk(fn):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                found.append(Violation(filename, _line(node), DATA_ONLY, f"import in {where}: {why}"))
            elif isinstance(node, ast.Name) and node.id in SIDE_EFFECT_NAMES:
                found.append(Violation(filename, _line(node), DATA_ONLY, f"{node.id} in {where}: {why}"))
            elif isinstance(node, ast.Attribute) and node.attr in SIDE_EFFECT_ATTRIBUTES:
                found.append(Violation(filename, _line(node), DATA_ONLY, f".{node.attr} in {where}: {why}"))
    return found


def _health_helpers(tree: ast.Module) -> set[str]:
    """Names a module imports from op06d.target_health."""
    return {a.asname or a.name for n in tree.body if isinstance(n, ast.ImportFrom)
            and n.module == f"op06d.{HEALTH_HELPERS_MODULE[:-3]}" for a in n.names}


def test_health_signals_hooks_and_their_helpers_are_data_only():
    modules = src_modules()
    found: list[Violation] = []
    hooked: set[str] = set()
    helpers: set[str] = set()
    for name, tree in modules.items():
        if not is_plugin_module(name):
            continue
        if _health_roots(tree):
            hooked.add(name.split("/")[-1][:-3])
            helpers |= _health_helpers(tree)
        found += check_data_only(tree, name)
    found += check_data_only(modules[HEALTH_HELPERS_MODULE], HEALTH_HELPERS_MODULE, helpers)
    assert not found, _report(found)
    assert HEALTH_PLUGINS <= hooked, hooked
    assert {"connection_state", "failed_connection"} <= helpers, helpers


def test_fixture_plugin_health_signals_reading_a_file_is_caught():
    tree = _fixture("plugin_health_signals_file.py")
    details = _details(check_data_only(tree, _as_plugin("plugin_health_signals_file.py")), DATA_ONLY)
    why = "a health_signals hook reads the result it is given and returns data"
    assert sorted(details) == sorted([
        f"Path in health_signals: {why}",
        f".read_text in health_signals: {why}",
        f"open in _last_status: {why}",
        f"import in _last_status: {why}",
        f"socket in _last_status: {why}",
    ]), details


# --- negative fixtures: each must make its check fail ---------------------------------

def _fixture(name: str) -> ast.Module:
    return parse(FIXTURES / name)


def _details(violations: list[Violation], rule: str) -> list[str]:
    assert violations and all(v.rule == rule for v in violations), _report(violations)
    return [v.detail for v in violations]


def test_fixture_aliased_subprocess_is_caught():
    details = _details(check_process(_fixture("aliased_subprocess.py"), "aliased_subprocess.py"), PROCESS)
    assert any("imports subprocess (as 'sp')" in d for d in details)
    assert any("from subprocess import Popen" in d for d in details)


def test_fixture_aliased_subprocess_is_caught_even_inside_the_wrapper_layer():
    for wrapper in [*sorted(WRAPPER_LAYER), f"{PLUGIN_PACKAGE}/aliased_subprocess.py"]:
        details = _details(check_process(_fixture("aliased_subprocess.py"), wrapper), PROCESS)
        assert any("subprocess.run" in d for d in details), wrapper
        assert any("from subprocess import Popen" in d for d in details), wrapper


def test_fixture_from_os_import_system_is_caught():
    details = _details(check_process(_fixture("from_os_import_system.py"), "from_os_import_system.py"), PROCESS)
    assert "from os import system" in details


def test_fixture_os_attribute_access_is_caught():
    details = _details(check_process(_fixture("os_attribute_access.py"), "os_attribute_access.py"), PROCESS)
    for expected in ("os.system", "os.popen", "os.execv", "os.spawnl", "os.posix_spawn", "os.startfile"):
        assert expected in details, expected
    assert any("used as a value" in d for d in details)


def test_fixture_dynamic_import_is_caught():
    details = _details(check_process(_fixture("dynamic_import.py"), "dynamic_import.py"), DYNAMIC)
    joined = " | ".join(details)
    for expected in ("importlib", "__import__", "exec", "eval", "sys.modules"):
        assert expected in joined, expected


def test_fixture_other_process_mechanisms_are_caught():
    details = _details(check_process(_fixture("other_process_mechanisms.py"), "other_process_mechanisms.py"),
                       PROCESS)
    joined = " | ".join(details)
    for expected in ("imports pty", "multiprocessing", "create_subprocess_exec", "create_subprocess_shell",
                     "subprocess_exec", "ProcessPoolExecutor", "asyncio.subprocess"):
        assert expected in joined, expected


def test_fixture_third_party_launcher_is_caught_outside_its_allowlisted_function():
    for filename in ("third_party_launcher.py", "report_render.py"):
        details = _details(check_process(_fixture("third_party_launcher.py"), filename), LAUNCHER)
        joined = " | ".join(details)
        for expected in ("playwright", "selenium", "pexpect", "docker", "sh", "plumbum"):
            assert repr(expected) in joined, (filename, expected)


def test_fixture_probe_import_that_is_used_is_caught():
    details = _details(check_process(_fixture("launcher_probe_misuse.py"), "report_render.py"), LAUNCHER)
    assert len(details) == 1 and "'playwright'" in details[0]


def test_fixture_direct_wrapper_call_bypassing_execute_is_caught():
    tree = _fixture("direct_wrapper_call.py")
    raw = _details(check_raw_tool_use(tree, "direct_wrapper_call.py"), RAW_TOOL)
    assert any(".run" in d for d in raw) and any("passed to" in d for d in raw)
    refs = _details(check_wrapper_references(tree, "direct_wrapper_call.py"), WRAPPER_REF)
    joined = " | ".join(refs)
    for expected in ("default_tools", "NmapTool", "run_subprocess"):
        assert expected in joined, expected
    assert check_raw_tool_use(tree, "cli.py")  # an allowed default_tools caller still may not run a tool


def test_fixture_tool_invoked_from_a_second_toolbox_method_is_caught():
    tree = _fixture("tools_second_invocation.py")
    details = _details(check_tools_module(tree, "tools_second_invocation.py"), WRAPPER_CALL)
    assert any("tool invocation in GatedToolbox.run_unchecked" in d for d in details)
    assert any("GatedToolbox.run_unchecked reaches the tools" in d for d in details)
    assert "run_unchecked" in toolbox_public_surface(tree) - TOOLBOX_SURFACE


def test_fixture_second_entry_point_into_the_execute_helper_is_caught():
    tree = _fixture("tools_second_entry_point.py")
    details = _details(check_tools_module(tree, "tools_second_entry_point.py"), WRAPPER_CALL)
    assert any("reachable from ['execute', 'replay']" in d for d in details)


def test_fixture_module_level_tool_invocation_in_tools_is_caught():
    details = _details(check_tools_module(_fixture("tools_module_level_call.py"), "tools_module_level_call.py"),
                       WRAPPER_CALL)
    assert any("tool invocation in quick_scan" in d for d in details)


def test_fixture_new_toolbox_method_used_from_outside_is_caught():
    violations, used = check_toolbox_use(_fixture("new_toolbox_method_used.py"), "new_toolbox_method_used.py")
    joined = " | ".join(_details(violations, TOOLBOX_USE))
    for expected in (".run_tool", ".tools", "getattr() on a toolbox", "_GatedToolbox__tools"):
        assert expected in joined, expected
    assert {"run_tool", "tools", "execute"} <= used


def test_fixture_new_public_name_on_the_toolbox_fails_the_surface_check():
    tree = _fixture("tools_new_public_surface.py")
    assert toolbox_public_surface(tree) - TOOLBOX_SURFACE == {"tools", "peek", "DEFAULT"}
    found = check_tools_module(tree, "tools_new_public_surface.py")
    assert any(v.rule == SURFACE and "__getitem__" in v.detail for v in found)
    assert any(v.rule == WRAPPER_CALL and "GatedToolbox.peek" in v.detail for v in found)


def _as_plugin(name: str) -> str:
    return f"{PLUGIN_PACKAGE}/{name}"


def _literal(tree: ast.Module, name: str) -> object:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} not found")


def test_fixture_plugin_socket_outside_run_is_caught():
    filename = _as_plugin("plugin_socket_outside_run.py")
    details = _details(check_network(_fixture("plugin_socket_outside_run.py"), filename), NETWORK)
    assert len(details) == 2, details
    assert any("imports network module 'socket' in hook GmpProbeTool.check_available" in d for d in details)
    assert any("network use socket.create_connection in hook GmpProbeTool.check_available" in d for d in details)
    assert all("only in run" in d for d in details)


def test_fixture_plugin_network_import_at_module_level_is_caught():
    tree = _fixture("plugin_network_import_at_module_level.py")
    details = _details(check_network(tree, _as_plugin("plugin_network_import_at_module_level.py")), NETWORK)
    why = ("a tool uses the network only in run or a private helper reachable only from run (a long-running "
           "tool also in its remote handle and recovery stop)")
    assert sorted(details) == sorted([
        f"imports network module 'requests' in <module>: {why}",
        f"imports network module 'httpx.Client' in <module>: {why}",
    ])


def test_fixture_plugin_process_in_validate_parameters_is_caught():
    tree = _fixture("plugin_process_in_validate_parameters.py")
    filename = _as_plugin("plugin_process_in_validate_parameters.py")
    details = _details(check_tool_runner(tree, filename), RUN_ONLY)
    assert len(details) == 2, details
    assert any(d.startswith("run_subprocess in hook HttpxTool.validate_parameters") for d in details)
    assert any(d.startswith("self._runner (the process runner) in hook HttpxTool.validate_parameters")
               for d in details)
    assert not check_process(tree, filename) and not check_network(tree, filename)


def test_hooks_and_argv_builders_are_never_run_scopes_even_when_private():
    tree = ast.parse(
        "class T:\n"
        "    def run(self, target, parameters):\n"
        "        return self._build_argv(target), self._validate_parameters(parameters), self._go()\n"
        "    def _build_argv(self, target):\n        return [target]\n"
        "    def _validate_parameters(self, parameters):\n        return None\n"
        "    def _go(self):\n        return None\n"
        "    def describe(self):\n        return self._shared()\n"
        "    def _shared(self):\n        return None\n"
    )
    _annotate(tree, None, "", None)
    assert tool_run_scopes(tree) == {"T.run", "T._go"}


def test_a_method_that_reaches_run_is_caught():
    tree = ast.parse(
        "class T:\n"
        "    def validate_parameters(self, parameters):\n        return self.run('x', parameters)\n"
        "    def run(self, target, parameters):\n        return None\n"
    )
    _annotate(tree, None, "", None)
    details = _details(check_tool_runner(tree, _as_plugin("t.py")), RUN_ONLY)
    assert details == ["T.run is reachable from ['T.validate_parameters']: only the toolbox calls run"]
    reflective = ast.parse(
        "from op06d.tools import run_subprocess\n"
        "class T:\n"
        "    def __init__(self, runner=run_subprocess):\n        self._runner = runner\n"
        "    def risk_for(self, parameters):\n        return getattr(self, '_runner')(['x'], 1.0)\n"
        "    def refusal_for(self, parameters):\n        return getattr(self, 'run')('x', parameters)\n"
        "    def run(self, target, parameters):\n        return self._runner([target], 1.0)\n"
    )
    _annotate(reflective, None, "", None)
    details = _details(check_tool_runner(reflective, _as_plugin("t.py")), RUN_ONLY)
    assert [d.split(":")[0] for d in details] == [
        "getattr() on the process runner or run in hook T.risk_for",
        "getattr() on the process runner or run in hook T.refusal_for",
    ]


def test_fixture_plugin_instantiated_outside_the_sanctioned_constructor_is_caught():
    tree = _fixture("orchestrator_instantiates_plugin.py")
    for filename in ("orchestrator.py", "tools.py"):
        details = _details(check_wrapper_references(tree, filename), WRAPPER_REF)
        assert any(d.startswith("plugin module imported in <module>") for d in details), filename
        assert any(d.startswith("tool class HttpxTool referenced in extra_tool") for d in details), filename
    # the same class is still caught when it is known only from the plugin scan
    stripped = ast.parse("def extra_tool(engagement):\n    return HttpxTool(1)\n")
    _annotate(stripped, None, "", None)
    assert check_wrapper_references(stripped, "orchestrator.py", {"HttpxTool"})
    assert not check_wrapper_references(stripped, "orchestrator.py")


def test_fixture_plugin_build_outside_the_registry_is_caught():
    tree = _fixture("plugin_build_outside_registry.py")
    details = _details(check_wrapper_references(tree, "cli.py"), WRAPPER_REF)
    assert any(d.startswith(".build in sneak: only") for d in details), details
    assert any(d.startswith("getattr() on 'build' in sneak") for d in details), details
    assert sum(d.startswith("build_tools referenced in") for d in details) == 2, details  # import and call


def test_fixture_network_in_an_ordinary_module_is_caught():
    tree = _fixture("network_in_ordinary_module.py")
    details = _details(check_network(tree, "report.py"), NETWORK)
    assert len(details) == 2, details
    assert any("imports network module 'urllib.request' in fetch_logo" in d for d in details)
    assert any("network use urllib.request.urlopen in fetch_logo" in d for d in details)
    assert all("allowlisted llm.py/resolve.py" in d for d in details)
    # the allowlisted files are scoped to their functions, not whole-file
    assert _details(check_network(tree, "llm.py"), NETWORK)
    assert _details(check_network(tree, "resolve.py"), NETWORK)


def test_network_detection_covers_aliases_and_any_receiver():
    tree = ast.parse(
        "import socket as s\nfrom urllib import request as r\nimport asyncio\n"
        "from urllib.parse import urlsplit\nimport urllib.error\n"
        "def f(loop):\n"
        "    s.socket()\n    r.urlopen('u')\n    asyncio.open_connection('h', 1)\n"
        "    loop.create_connection(None, 'h', 1)\n    sock = s\n"
        "    urlsplit('u')\n    urllib.error.URLError\n"
    )
    _annotate(tree, None, "", None)
    details = _details(check_network(tree, "report.py"), NETWORK)
    joined = " | ".join(details)
    for expected in ("'socket'", "'urllib.request'", "socket.socket", "urllib.request.urlopen",
                     "asyncio.open_connection", "<any>.create_connection"):
        assert expected in joined, expected
    assert sum("network use socket in f" in d for d in details) == 1  # the module object as a value
    assert "urlsplit" not in joined and "URLError" not in joined


def test_fixture_registry_rebound_is_caught():
    details = _details(check_registry_binding(_fixture("registry_rebound.py"), "cli.py"), REGISTRY_BINDING)
    joined = " | ".join(details)
    for expected in (
        "attribute .REGISTRY assigned in widen",
        "setattr() on 'REGISTRY' in widen",
        "item ['REGISTRY'] assigned in widen",
        "attribute .active_registry assigned in swap",
        "REGISTRY assigned in <module>: only registry.py binds it",
        "active_registry defined in <module>: only toolplugin.py binds it",
        "REGISTRY imported from op06d.toolplugin as in <module>",
    ):
        assert expected in joined, expected
    assert not [d for d in details if "from op06d.registry import REGISTRY" in d]
    # in its own module, one module-level binding is the registry itself
    assert not check_registry_binding(ast.parse("REGISTRY = Registry(())\n"), "registry.py")
    twice = ast.parse("REGISTRY = Registry(())\nREGISTRY = Registry(())\n")
    _annotate(twice, None, "", None)
    assert _details(check_registry_binding(twice, "registry.py"), REGISTRY_BINDING) == [
        "REGISTRY is bound 2 times"]
    nested = ast.parse("def f():\n    global REGISTRY\n    REGISTRY = None\n")
    _annotate(nested, None, "", None)
    assert len(_details(check_registry_binding(nested, "registry.py"), REGISTRY_BINDING)) == 2


def test_fixture_registry_loader_second_entry_is_caught():
    slot = _literal(_fixture("registry_loader_second_entry.py"), "REGISTRY_LOADER_SLOT")
    details = _details(check_registry_loader_slot(slot, "registry_loader_second_entry.py"), REGISTRY_SLOT)
    assert details == [f"2 registry-loader entries {list(slot)}: the slot holds at most one (module, function)"]


def test_registry_loader_slot_covers_one_function_in_one_module():
    tree = ast.parse(
        "def load_plugins(names):\n    import importlib\n    return [importlib.import_module(n) for n in names]\n"
        "def other(name):\n    import importlib\n    return importlib.import_module(name)\n"
    )
    _annotate(tree, None, "", None)
    slot = (("plugins/__init__.py", "load_plugins"),)
    assert not check_registry_loader_slot(slot)
    lines = {v.line for v in check_process(tree, "plugins/__init__.py", slot)}
    assert lines == {5}  # other(); load_plugins is exempt
    assert {v.line for v in check_process(tree, "cli.py", slot)} == {2, 5}
    two = (*slot, ("cli.py", "other"))
    assert {v.line for v in check_process(tree, "plugins/__init__.py", two)} == {2, 5}
    for bad in ((("plugins/__init__.py", "*"),), (("plugins", "load"),), ("plugins/__init__.py",)):
        assert check_registry_loader_slot(bad), bad


def test_fixture_non_plugin_subpackage_is_caught():
    root = FIXTURES / "layout_other_subpackage"
    found = check_layout(root)
    assert {v.file for v in found} == {"helpers/__init__.py", "helpers/fetch.py"}, _report(found)
    assert all(v.rule == LAYOUT and "subpackage 'helpers'" in v.detail for v in found)
    assert {"plugins/__init__.py", "plugins/banner_tool.py", "helpers/fetch.py"} <= set(src_modules(root))


def test_positive_fixture_clean_plugin_passes_every_check():
    tree = _fixture(POSITIVE_FIXTURE)
    filename = _as_plugin(POSITIVE_FIXTURE)
    assert tool_run_scopes(tree) == {"BannerTool.run", "BannerTool._read_banner"}
    assert [d for _, d, _ in network_uses(tree)]  # it does use the network, from run
    found = _all_checks(tree, filename)
    assert not found, _report(found)
    assert plugin_classes({filename: tree}) == {"BannerTool"}


POSITIVE_FIXTURE = "plugin_clean.py"
POSITIVE_REMOTE_FIXTURE = "plugin_remote_clean.py"
POSITIVE_FIXTURES = frozenset({POSITIVE_FIXTURE, POSITIVE_REMOTE_FIXTURE})


def _fixture_filename(name: str) -> str:
    return _as_plugin(name) if name.startswith("plugin_") else name


def _all_checks(tree: ast.Module, name: str) -> list[Violation]:
    found = check_process(tree, name) + check_wrapper_references(tree, name) + check_raw_tool_use(tree, name)
    found += check_network(tree, name) + check_tool_runner(tree, name)
    found += check_toolbox_use(tree, name)[0] + check_registry_binding(tree, name)
    found += check_remote_references(tree, name) + check_data_only(tree, name)
    if any(isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "REGISTRY_LOADER_SLOT"
                                             for t in n.targets) for n in tree.body):
        found += check_registry_loader_slot(_literal(tree, "REGISTRY_LOADER_SLOT"), name)
    return found


@pytest.mark.parametrize("path", sorted(p for p in FIXTURES.glob("*.py") if p.name not in POSITIVE_FIXTURES),
                         ids=lambda p: p.name)
def test_every_fixture_fails_at_least_one_check(path):
    tree = parse(path)
    name = _fixture_filename(path.name)
    found = _all_checks(tree, name)
    if name.startswith("tools_"):
        found += check_tools_module(tree, name)
        if toolbox_public_surface(tree) != set(TOOLBOX_SURFACE):
            found.append(Violation(name, 0, SURFACE, "public surface differs from the allowlist"))
    assert found, name


def test_positive_fixture_clean_remote_plugin_passes_every_check():
    tree = _fixture(POSITIVE_REMOTE_FIXTURE)
    filename = _as_plugin(POSITIVE_REMOTE_FIXTURE)
    assert remote_scopes(tree) == {"GmpHandle", "stop_left_task"}
    uses = {n._scope.split(".")[0] for n, _, _ in network_uses(tree)}  # type: ignore[attr-defined]
    assert uses == {"GmpHandle", "stop_left_task"}  # it uses the network, from the handle and the stop
    found = _all_checks(tree, filename)
    assert not found, _report(found)


def test_fixture_network_in_a_remote_plugins_normalizer_is_caught():
    filename = _as_plugin("plugin_remote_network_in_normalizer.py")
    tree = _fixture("plugin_remote_network_in_normalizer.py")
    details = _details(check_network(tree, filename), NETWORK)
    why = ("a tool uses the network only in run or a private helper reachable only from run (a long-running "
           "tool also in its remote handle and recovery stop)")
    assert sorted(details) == [f"imports network module 'socket' in normalize: {why}",
                               f"network use socket.create_connection in normalize: {why}"], details


def test_fixture_a_hook_reaching_the_remote_handle_is_caught():
    filename = _as_plugin("plugin_remote_handle_from_hook.py")
    tree = _fixture("plugin_remote_handle_from_hook.py")
    assert not check_network(tree, filename)  # the network use itself is in the handle
    details = _details(check_remote_references(tree, filename), REMOTE_REF)
    assert sorted(details) == [
        "GmpHandle (remote handle or recovery stop) named in hook GmpTool.refusal_for: only run, the remote "
        "handle, the recovery stop and the LongRunning declaration reach them",
        "stop_left_task (remote handle or recovery stop) named in hook GmpTool.check_available: only run, the "
        "remote handle, the recovery stop and the LongRunning declaration reach them",
    ], details


def test_a_remote_handle_outside_a_tool_module_gets_no_exception():
    tree = _fixture(POSITIVE_REMOTE_FIXTURE)
    details = _details(check_network(tree, "report.py"), NETWORK)
    assert details and all("only a tool's run" in d for d in details)


def test_fixtures_exist():
    assert len(list(FIXTURES.glob("*.py"))) >= 25
    assert (FIXTURES / POSITIVE_FIXTURE).exists() and (FIXTURES / "layout_other_subpackage").is_dir()


# --- 10. lab scripts that call a tool directly ------------------------------------------

def lab_direct_tool_callers() -> set[str]:
    """Lab scripts that import a tool class (a concrete wrapper or anything from
    a plugin module) and call ``.run`` on something other than subprocess."""
    found: set[str] = set()
    for path in sorted(LAB.rglob("*.py")):
        name = path.relative_to(LAB).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        imports_tool = any(
            isinstance(n, ast.ImportFrom) and (
                any(a.name in CONCRETE_WRAPPER_CLASSES for a in n.names) or _is_plugin_import(n.module or ""))
            for n in ast.walk(tree)
        )
        calls_run = any(
            isinstance(n, ast.Attribute) and n.attr == TOOL_RUN
            and not (isinstance(n.value, ast.Name) and n.value.id == "subprocess")
            for n in ast.walk(tree)
        )
        if imports_tool and calls_run:
            found.add(name)
    return found


def test_lab_scripts_that_call_a_tool_directly_are_pinned_and_marked_lab_only():
    assert lab_direct_tool_callers() == set(LAB_DIRECT_TOOL_CALLERS)
    for name in sorted(LAB_DIRECT_TOOL_CALLERS):
        doc = ast.get_docstring(ast.parse((LAB / name).read_text(encoding="utf-8"))) or ""
        assert LAB_ONLY_MARKER in doc, name
