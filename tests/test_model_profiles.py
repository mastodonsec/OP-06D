# SPDX-License-Identifier: AGPL-3.0-or-later
"""Model profiles: provider identity, the engagement's policy per role, the
profiles file, and where a key and the engagement's data go. The network tests
use fake servers on loopback and fake keys; no model service is contacted."""

from __future__ import annotations

import http.server
import json
import os
import re
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

import op06d.cli as cli
import op06d.llm as llm_module
from op06d.audit import EVENT_PLANNER_CONFIG, read_log
from op06d.engagement import EngagementError, load_engagement, parse_engagement
from op06d.evidence import EvidenceStore
from op06d.launch_checks import PreflightOptions, run_preflight
from op06d.launch_info import info_lines, launch_info
from op06d.llm import (
    AnthropicLLM, ChatLLM, LLMConfigError, LLMSettings, LLMUnavailable, ReplyFormat, RetryPolicy, Usage, action_reply,
    build_llm,
)
from op06d.model_profiles import ProfileError, load_model_profiles, read_profile_key, request_url
from op06d.providers import ProviderError, endpoint_host, normalize_provider, provider_of
from op06d.redaction import MIN_SECRET_CHARS, clear_registered_secrets
from op06d.report import PlannerSection, _planner_section, planner_rows
from op06d.toolchain import TOOLCHAIN_ENV
from op06d.tools import TOOL_ENV_ALLOWLIST, Risk, ToolOutput, tool_environment

ROOT = Path(__file__).resolve().parents[1]
IP = "203.0.113.5"
KEY = "distinctive-fake-key-9f3b7c"
ANTHROPIC_SHAPED = "sk-ant-" + "api03-" + "K" * 48
KEY_VAR = "OP06D_TEST_MODEL_KEY"
NO_SLEEP = RetryPolicy(attempts=2, base_delay=0.0, sleep=lambda s: None, jitter=lambda: 0.0)
DONE = json.dumps({"type": "done", "summary": "finished"})
ACT = json.dumps({"type": "action", "tool": "nmap", "target": IP, "parameters": {}, "reason": "recon"})
GO = [{"role": "user", "content": "go"}]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    clear_registered_secrets()
    for name in list(os.environ):
        if name.upper().startswith("ANTHROPIC_") or name.upper().endswith("_PROXY"):
            monkeypatch.delenv(name)
    monkeypatch.delenv(TOOLCHAIN_ENV, raising=False)
    monkeypatch.setenv(KEY_VAR, KEY)
    yield
    clear_registered_secrets()


def write_profiles(tmp_path, **profiles) -> Path:
    path = tmp_path / "model-profiles.yaml"
    path.write_text(yaml.safe_dump({"profiles": profiles}), encoding="utf-8")
    return path


def profile(tmp_path, **fields):
    return load_model_profiles(write_profiles(tmp_path, p=fields)).get("p")


CLOUD = {"format": "openai", "base_url": "https://api.example.com/v1", "model": "m", "key": f"env:{KEY_VAR}"}
LOCAL = {"format": "ollama", "base_url": "http://127.0.0.1:11434", "model": "m"}


def write_engagement(tmp_path, **blocks) -> Path:
    now = datetime.now(timezone.utc)
    path = tmp_path / "engagement.yaml"
    path.write_text(yaml.safe_dump({
        "engagement": "profile-test",
        "authorization": {"client": "Test Client", "signed_scope_ref": "SOW-1", "authorized_by": "ops@example.com",
                          "window": [(now - timedelta(hours=1)).isoformat(), (now + timedelta(hours=2)).isoformat()]},
        "scope": {"in_scope": [IP]}, "intensity": {"max_rps": 50}, "objective": "recon", **blocks,
    }), encoding="utf-8")
    return path


# --- provider identity ----------------------------------------------------------------

@pytest.mark.parametrize("url, private, provider", [
    ("http://localhost:11434", (), "local"),
    ("http://LOCALHOST", (), "local"),
    ("http://127.0.0.1:11434/v1", (), "local"),
    ("https://127.9.9.9", (), "local"),
    ("http://[::1]:8080", (), "local"),
    ("http://10.0.0.5:11434", ("10.0.0.5",), "local"),
    ("https://api.anthropic.com", (), "anthropic"),
    ("https://API.Anthropic.com:443/", (), "anthropic"),
    ("https://api.anthropic.com:8443", (), "api.anthropic.com:8443"),
    ("https://api.anthropic.com.example.org", (), "api.anthropic.com.example.org"),
    ("https://xapi.anthropic.com", (), "xapi.anthropic.com"),
    ("https://Api.Example.com/openai/v1", (), "api.example.com"),
    ("https://api.example.com:8443/v1", (), "api.example.com:8443"),
    ("https://localhost.example.com", (), "localhost.example.com"),
])
def test_the_provider_is_where_the_url_goes(url, private, provider):
    assert provider_of(url, private) == provider


@pytest.mark.parametrize("url, says", [
    ("https://api.anthropic.com.", "trailing dot"),
    ("http://api.example.com/v1", "https://"),
    ("https://8.8.8.8/v1", "host name"),
    ("https://10.0.0.5/v1", "allow_private"),
    ("https://0.0.0.0", "host name"),
    ("https://[::ffff:8.8.8.8]", "host name"),
    ("http://127.1:11434", "usual form"),
    ("http://2130706433", "usual form"),
    ("http://0x7f000001", "usual form"),
    ("http://127.0.0.0x1", "usual form"),
    ("http://foo.localhost:11434", "full host name"),
    ("https://openai/v1", "full host name"),
    ("https://*.example.com", "wildcards"),
    ("https://api.examp\u043be.com", "ASCII"),
    ("https://api.example.com\\@evil.example", "credentials"),
    ("https://api.example.com\\.evil.example", "backslashes"),
    ("https://api.exa\nmple.com", "ASCII"),
    ("https://api.example.com:99999", "not valid"),
    ("https://api.example.com:0", "port"),
    ("ftp://api.example.com", "http://"),
    ("api.example.com/v1", "http://"),
    ("https://user:hunter2hunter2@api.example.com", "credentials"),
    ("https://api.example.com/v1?key=hunter2hunter2", "query"),
    ("https://api.example.com/v1#hunter2hunter2", "fragment"),
])
def test_urls_that_name_no_usable_provider_are_refused(url, says):
    with pytest.raises(ProviderError, match=re.escape(says)) as exc:
        provider_of(url)
    assert "hunter2" not in str(exc.value)


def test_a_shown_endpoint_has_no_path():
    assert endpoint_host("https://API.example.com:8443/v1/x") == "api.example.com:8443"
    assert endpoint_host("http://127.0.0.1:11434") == "127.0.0.1:11434"


# --- the engagement's policy ------------------------------------------------------------

@pytest.mark.parametrize("entry, provider", [
    ("local", "local"), ("anthropic", "anthropic"), ("API.Example.com", "api.example.com"),
    ("api.example.com:443", "api.example.com"), ("api.example.com:8443", "api.example.com:8443"),
    ("api.anthropic.com", "anthropic"),
])
def test_policy_entries_have_the_providers_form(entry, provider):
    assert normalize_provider(entry) == provider


@pytest.mark.parametrize("entry", [
    "openai", "*.example.com", "*", "https://api.example.com", "api.example.com/v1", "api.example.com.",
    "10.0.0.5", "127.0.0.1", "localhost", "u:p@api.example.com", "",
])
@pytest.mark.parametrize("role", ["planner", "console"])
def test_policy_entries_that_are_no_provider_are_refused(tmp_path, role, entry):
    with pytest.raises(EngagementError, match=f"{role}.allowed_providers"):
        load_engagement(write_engagement(tmp_path, **{role: {"allowed_providers": [entry]}}))


def test_a_provider_allowed_for_one_role_is_not_allowed_for_the_other(tmp_path):
    eng = load_engagement(write_engagement(tmp_path, planner={"allowed_providers": ["API.example.com"]}))
    assert eng.provider_allowed("api.example.com") and eng.provider_allowed("api.example.com", "planner")
    assert not eng.provider_allowed("api.example.com", "console") and eng.provider_allowed("local", "console")
    assert not eng.provider_allowed("local", "planner")  # a block replaces the default
    eng = load_engagement(write_engagement(tmp_path, console={"allowed_providers": ["anthropic"]}))
    assert eng.provider_allowed("anthropic", "console") and not eng.provider_allowed("anthropic", "planner")
    assert eng.provider_allowed("local", "planner") and not eng.provider_allowed("local", "console")
    with pytest.raises(ValueError, match="role"):
        eng.provider_allowed("local", "report")


@pytest.mark.parametrize("url", ["https://api.anthropic.com.example.org", "https://api.anthropic.com:8443",
                                 "https://xapi.anthropic.com"])
def test_a_look_alike_is_not_the_allowed_provider(tmp_path, url):
    eng = load_engagement(write_engagement(tmp_path, planner={"allowed_providers": ["anthropic", "local"]}))
    assert not eng.provider_allowed(provider_of(url))


def test_a_refusal_names_the_provider_and_the_block(tmp_path):
    eng = load_engagement(write_engagement(tmp_path, planner={"allowed_providers": ["local"]}))
    assert "'api.example.com'" in eng.provider_refusal("api.example.com")
    assert "planner.allowed_providers" in eng.provider_refusal("api.example.com")
    said = eng.provider_refusal("api.example.com", "console")
    assert "no console block" in said and "console.allowed_providers" in said and "planner" not in said
    assert eng.provider_refusal("local") is None


def test_the_example_engagements_still_load():
    for path in sorted((ROOT / "examples").glob("engagement*.yaml")):
        eng = parse_engagement(path.read_text(encoding="utf-8"), read_credentials=False)
        assert eng.allowed_providers("planner") == eng.allowed_providers("console") == ("local",)


# --- the profiles file ----------------------------------------------------------------------

def test_the_example_profiles_load_and_hold_no_key():
    path = ROOT / "examples" / "model-profiles.yaml"
    loaded = load_model_profiles(path)
    assert {p.format for p in loaded.profiles.values()} == {"anthropic", "openai", "ollama", "llamacpp"}
    assert all(p.key is None or p.key.startswith(("env:", "file:")) for p in loaded.profiles.values())


def test_a_profile_named_local_that_goes_to_a_cloud_host_is_not_local(tmp_path):
    loaded = load_model_profiles(write_profiles(tmp_path, local=CLOUD, anthropic=CLOUD))
    assert {p.provider for p in loaded.profiles.values()} == {"api.example.com"}


@pytest.mark.parametrize("change, says", [
    ({"formats": "x"}, "formats: Extra inputs"),
    ({"format": "gemini"}, "format"),
    ({"model": ""}, "model"),
    ({"model": "a\nb"}, "model"),
    ({"key": None}, "key is required"),
    ({"key": KEY}, "never accepted in a model profile"),
    ({"key": "env:bad name"}, "environment variable name"),
    ({"key": "file:relative/key"}, "absolute path"),
    ({"timeout": 0}, "timeout"),
    ({"context_tokens": "8192"}, "context_tokens"),
    ({"price_input_per_mtok": 1.0}, "both"),
    ({"output": "strict"}, "output"),
    ({"temperature": 1}, "temperature"),
    ({"allow_private": ["8.8.8.8"]}, "not a private IP"),
    ({"base_url": "http://api.example.com/v1"}, "https://"),
    ({"format": "ollama", "token_limit_field": "max_tokens"}, "token_limit_field applies to format openai"),
    ({"format": "anthropic", "base_url": "https://api.anthropic.com", "output": "none"}, "output applies to"),
    ({"format": "anthropic", "base_url": "https://api.anthropic.com", "temperature": 0}, "temperature applies to"),
    ({"format": "anthropic", "base_url": "http://127.0.0.1:8080", "key": None}, "key is required"),
    # a key goes over plain http to a loopback address only
    ({"base_url": "http://10.0.0.5/v1", "allow_private": ["10.0.0.5"]}, "over http only to a loopback"),
])
def test_a_profile_that_cannot_be_used_is_refused_by_field_and_reason(tmp_path, change, says):
    fields = {k: v for k, v in {**CLOUD, **change}.items() if v is not None}
    with pytest.raises(ProfileError, match=re.escape(says)) as exc:
        profile(tmp_path, **fields)
    assert "profile p" in str(exc.value) and KEY not in str(exc.value)


@pytest.mark.parametrize("fields", [
    {**CLOUD, "base_url": "https://10.0.0.5/v1", "allow_private": ["10.0.0.5"]},
    {**CLOUD, "base_url": "http://127.0.0.1:1234/v1"},
    {**CLOUD, "base_url": "http://10.0.0.5/v1", "allow_private": ["10.0.0.5"], "key": None},
])
def test_local_profiles_with_and_without_a_key(tmp_path, fields):
    assert profile(tmp_path, **{k: v for k, v in fields.items() if v is not None}).provider == "local"


@pytest.mark.parametrize("format, base, ending", [
    ("anthropic", "https://api.anthropic.com/v1", "/v1"),
    ("anthropic", "https://api.anthropic.com/v1/messages/", "/v1/messages"),
    ("openai", "https://api.example.com/v1/chat/completions", "/chat/completions"),
    ("openai", "https://api.example.com/v1/chat", "/chat"),
    ("ollama", "http://127.0.0.1:11434/api", "/api"),
    ("ollama", "http://127.0.0.1:11434/api/chat", "/api/chat"),
    ("llamacpp", "http://127.0.0.1:8080/v1/", "/v1"),
])
def test_a_base_url_whose_path_would_be_doubled_is_refused(tmp_path, format, base, ending):
    with pytest.raises(ProfileError, match=f"base_url ends in {ending}, but"):
        profile(tmp_path, format=format, base_url=base, model="m", key=f"env:{KEY_VAR}")


@pytest.mark.parametrize("format, base, url", [
    ("anthropic", "https://api.anthropic.com", "https://api.anthropic.com/v1/messages"),
    ("openai", "https://api.example.com", "https://api.example.com/chat/completions"),
    ("openai", "https://api.example.com/openai/v1/", "https://api.example.com/openai/v1/chat/completions"),
    ("ollama", "http://127.0.0.1:11434", "http://127.0.0.1:11434/api/chat"),
    ("llamacpp", "http://127.0.0.1:8080", "http://127.0.0.1:8080/v1/chat/completions"),
])
def test_the_base_url_is_used_as_written(tmp_path, format, base, url):
    assert request_url(format, profile(tmp_path, format=format, base_url=base, model="m",
                                       key=f"env:{KEY_VAR}").base_url) == url


@pytest.mark.parametrize("text, says", [
    (f"profiles:\n  p:\n    key: [{KEY}\n", "invalid YAML (line"),
    (f"profiles:\n  p:\n    key: {KEY}: {KEY}\n", "invalid YAML (line 3)"),
    ("profiles:\n  p: {model: a, model: b}\n", "a key is given twice (line 2)"),
    ("profiles:\n  p: {}\n  p: {}\n", "a key is given twice (line 3)"),
    (f"profiles:\n  p:\n    {KEY}: x\n", "(a key not shown): Extra inputs"),
    ("profiles: {}\n", "at least one"),
    ("profiles: [a]\n", "at least one"),
    ("profiles:\n  p: x\n", "mapping"),
    ("profiles:\n  'a b': {}\n", "profile 1: a name is"),
    ("engagement: x\n", "one key, profiles"),
    ("profiles: {}\nextra: 1\n", "one key, profiles"),
    ("", "one key, profiles"),
    ("profiles: !!python/object/apply:os.getcwd []\n", "invalid YAML"),
])
def test_a_malformed_file_is_refused_without_quoting_it(tmp_path, text, says):
    path = tmp_path / "profiles.yaml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ProfileError, match=re.escape(says)) as exc:
        load_model_profiles(path)
    assert KEY not in str(exc.value)


def test_an_unreadable_file_and_an_unknown_name(tmp_path):
    with pytest.raises(ProfileError, match="cannot read"):
        load_model_profiles(tmp_path / "none.yaml")
    with pytest.raises(ProfileError, match="it has: p"):
        load_model_profiles(write_profiles(tmp_path, p=LOCAL)).get("q")


# --- keys -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", TOOL_ENV_ALLOWLIST)
def test_a_key_is_never_kept_in_a_variable_that_tools_inherit(tmp_path, name, monkeypatch):
    for spelled in {name, name.lower()}:
        with pytest.raises(ProfileError, match="every tool process"):
            profile(tmp_path, **{**CLOUD, "key": f"env:{spelled}"})


def test_the_refused_names_follow_the_tools_own_list(tmp_path, monkeypatch):
    import op06d.model_profiles as module

    assert module.TOOL_ENV_ALLOWLIST is TOOL_ENV_ALLOWLIST  # the constant itself, not a copy
    assert KEY_VAR not in tool_environment(home="h") and KEY not in tool_environment(home="h").values()


@pytest.mark.parametrize("value, says", [
    (None, "not set"), ("tiny-k", str(MIN_SECRET_CHARS)), ("has a space in it", "whitespace"),
    ("tab\tin-the-key", "whitespace"), ("not-ascii-k\u00e9y", "HTTP header"),
])
def test_a_key_that_cannot_be_used_is_refused_without_its_value(tmp_path, monkeypatch, value, says):
    if value is None:
        monkeypatch.delenv(KEY_VAR)
    else:
        monkeypatch.setenv(KEY_VAR, value)
    with pytest.raises(ProfileError, match=says) as exc:
        read_profile_key(profile(tmp_path, **CLOUD))
    assert value is None or value not in str(exc.value)


def test_a_key_file_is_read_and_its_mode_checked(tmp_path):
    path = tmp_path / "key"
    path.write_text(KEY + "\n", encoding="ascii")
    path.chmod(0o600)
    p = profile(tmp_path, **{**CLOUD, "key": f"file:{path.as_posix()}"})
    assert read_profile_key(p) == KEY
    if os.name == "posix":
        path.chmod(0o644)
        with pytest.raises(ProfileError, match="0600"):
            read_profile_key(p)
    path.unlink()
    with pytest.raises(ProfileError, match="cannot read"):
        read_profile_key(p)


def test_only_the_chosen_profiles_key_is_read(tmp_path, monkeypatch):
    read = []
    real = llm_module.read_profile_key
    monkeypatch.setattr(llm_module, "read_profile_key", lambda p: read.append(p.name) or real(p))
    other = {**CLOUD, "key": "env:NOT_SET_ANYWHERE"}
    loaded = load_model_profiles(write_profiles(tmp_path, a=CLOUD, b=other))
    build_llm(LLMSettings.from_profile(loaded.get("a")))
    assert read == ["a"]


def test_the_anthropic_provider_needs_an_anthropic_key(tmp_path):
    p = profile(tmp_path, format="anthropic", base_url="https://api.anthropic.com", model="m", key=f"env:{KEY_VAR}")
    with pytest.raises(LLMConfigError, match="does not look like an Anthropic API key") as exc:
        build_llm(LLMSettings.from_profile(p))
    assert KEY not in str(exc.value)


# --- the request ------------------------------------------------------------------------------------

class Endpoint:
    """A fake model server on loopback: records requests, answers with ``answers`` (the last one repeats)."""

    def __init__(self, *answers):
        self.answers, self.seen = list(answers), []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                outer.seen.append((self.path, {k.lower(): v for k, v in self.headers.items()}, body))
                status, headers, payload = (outer.answers.pop(0) if len(outer.answers) > 1 else outer.answers[0])
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def endpoint():
    made = []

    def make(*answers):
        made.append(Endpoint(*answers))
        return made[-1]

    yield make
    for e in made:
        e.close()


def chat(text, usage=True):
    return 200, {}, {"choices": [{"message": {"content": text}}],
                     **({"usage": {"prompt_tokens": 5, "completion_tokens": 2}} if usage else {})}


def message(text):
    return 200, {}, {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "end_turn",
                     "stop_sequence": None, "content": [{"type": "text", "text": text}],
                     "usage": {"input_tokens": 5, "output_tokens": 2}}


def adapter(tmp_path, format, base_url, **fields):
    built = build_llm(LLMSettings.from_profile(profile(
        tmp_path, format=format, base_url=base_url, model="some-model", key=f"env:{KEY_VAR}", **fields)),
        tool_names=["nmap"])
    built._retry = NO_SLEEP
    return built


def base_for(format, url):
    return url + "/v1" if format == "openai" else url


FORMATS = ["openai", pytest.param("anthropic", id="anthropic")]


def needs_sdk(format):
    if format == "anthropic":
        pytest.importorskip("anthropic")


@pytest.mark.parametrize("format, answer, path", [
    ("openai", chat(DONE), "/v1/chat/completions"), ("anthropic", message(DONE), "/v1/messages")])
def test_the_key_and_the_request_go_to_the_profiles_endpoint(tmp_path, endpoint, monkeypatch, format, answer, path):
    needs_sdk(format)
    ours, other = endpoint(answer), endpoint(answer)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", other.url)
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_SHAPED)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "another-fake-token")
    monkeypatch.setenv("HTTP_PROXY", other.url)  # a local endpoint ignores proxies
    monkeypatch.setenv("ALL_PROXY", other.url)
    llm = adapter(tmp_path, format, base_for(format, ours.url))
    assert llm.complete("SYS", GO) == DONE and llm.last_usage == Usage(5, 2)
    assert other.seen == []
    [(got, headers, body)] = ours.seen
    assert got == path and body["model"] == "some-model"
    sent = " ".join(headers.values())
    assert KEY in sent and ANTHROPIC_SHAPED not in sent and "another-fake-token" not in sent


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("format", FORMATS)
def test_a_redirect_is_an_error_and_not_followed(tmp_path, endpoint, format, status):
    needs_sdk(format)
    other = endpoint(chat(DONE) if format == "openai" else message(DONE))
    ours = endpoint((status, {"Location": other.url + "/v1/messages"}, b""))
    with pytest.raises(LLMUnavailable, match=f"HTTP {status}"):
        adapter(tmp_path, format, base_for(format, ours.url)).complete("SYS", GO)
    assert len(ours.seen) == 1 and other.seen == []


def test_no_sdk_variable_changes_the_request(tmp_path, endpoint, monkeypatch):
    """Every ANTHROPIC_* variable the installed SDK names, set at once, changes nothing that is sent."""
    sdk = pytest.importorskip("anthropic")
    names = set()
    for path in Path(sdk.__file__).parent.rglob("*.py"):
        names |= set(re.findall(r"\bANTHROPIC_[A-Z_]*[A-Z]\b", path.read_text(encoding="utf-8")))
    assert {"ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS"} <= names
    ours, other = endpoint(message(DONE)), endpoint(message(DONE))
    adapter(tmp_path, "anthropic", ours.url).complete("SYS", GO)
    for name in names - {"ANTHROPIC_CUSTOM_HEADERS"}:
        monkeypatch.setenv(name, other.url if name.endswith("_URL") else "from-the-environment")
    adapter(tmp_path, "anthropic", ours.url).complete("SYS", GO)
    assert other.seen == [] and len(ours.seen) == 2
    assert ours.seen[0] == ours.seen[1]


def test_custom_headers_stop_the_anthropic_format_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ANTHROPIC_CUSTOM_HEADERS", "x-api-key: hunter2hunter2")
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_SHAPED)
    eng = write_engagement(tmp_path, planner={"allowed_providers": ["anthropic", "local"]})
    out = tmp_path / "out"
    for command in (["plan"], ["run", "--run-now", "--out", str(out)]):
        assert cli.main([*command, "--engagement", str(eng), "--planner", "llm", "--llm-provider", "anthropic"]) == 2
        err = capsys.readouterr().err
        assert "ANTHROPIC_CUSTOM_HEADERS" in err and "hunter2" not in err
    assert not out.exists()
    for options in ([], ["--planner", "llm", "--llm-provider", "local"]):
        assert cli.main(["plan", "--engagement", str(eng), *options]) == 0
    pytest.importorskip("anthropic")
    with pytest.raises(LLMConfigError, match="ANTHROPIC_CUSTOM_HEADERS"):
        AnthropicLLM()


def test_the_flags_anthropic_client_has_a_fixed_address_and_follows_no_redirect(monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", ANTHROPIC_SHAPED)
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://elsewhere.example.com")
    client = build_llm(LLMSettings("anthropic"))._client
    assert str(client.base_url).rstrip("/") == "https://api.anthropic.com"
    assert client._client.follow_redirects is False
    assert client.open_telemetry["traces"]["enabled"] is False
    with pytest.raises(LLMConfigError, match="only"):
        AnthropicLLM(base_url="https://elsewhere.example.com")


@pytest.mark.parametrize("format, base", [("openai", "https://api.example.com/v1"),
                                          ("anthropic", "https://api.example.com")])
def test_a_cloud_endpoint_honours_the_https_proxy(tmp_path, monkeypatch, format, base):
    needs_sdk(format)
    asked = []

    class Proxy(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_CONNECT(self):
            asked.append((self.path, dict(self.headers)))
            self.send_error(403)

    server = http.server.HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{server.server_port}")
        monkeypatch.setenv("NO_PROXY", "")
        with pytest.raises(LLMUnavailable):
            adapter(tmp_path, format, base).complete("SYS", GO)
    finally:
        server.shutdown()
        server.server_close()
    assert {path for path, _ in asked} == {"api.example.com:443"}
    assert KEY not in repr(asked)  # the key is inside the tunnel, never shown to the proxy


@pytest.mark.parametrize("fields, sent, absent, mode", [
    ({}, {"max_tokens": 1024, "temperature": 0}, ["max_completion_tokens"], "json_schema"),
    ({"output": "json_object", "token_limit_field": "max_completion_tokens", "temperature": "omit"},
     {"max_completion_tokens": 1024, "response_format": {"type": "json_object"}}, ["max_tokens", "temperature"],
     "json_object"),
    ({"output": "none"}, {}, ["response_format"], "none"),
])
def test_the_openai_format_sends_what_the_profile_says(tmp_path, endpoint, fields, sent, absent, mode):
    ours = endpoint(chat(DONE))
    llm = adapter(tmp_path, "openai", ours.url + "/v1", **fields)
    llm.complete("SYS", GO)
    [(_, _, body)] = ours.seen
    assert {k: body[k] for k in sent} == sent and not set(absent) & set(body)
    assert llm.output_mode == mode
    if mode == "json_schema":
        assert body["response_format"]["json_schema"]["schema"] == action_reply(["nmap"]).schema


@pytest.mark.parametrize("output, wanted", [("json_schema", action_reply(["nmap"]).schema), ("json_object", "json"),
                                            ("none", None)])
def test_the_ollama_format_sends_what_the_profile_says(tmp_path, endpoint, output, wanted):
    ours = endpoint((200, {}, {"message": {"content": DONE}, "prompt_eval_count": 1, "eval_count": 1}))
    llm = adapter(tmp_path, "ollama", ours.url, output=output, temperature="omit")
    llm.complete("SYS", GO)
    [(path, _, body)] = ours.seen
    assert path == "/api/chat" and body.get("format") == wanted and "temperature" not in body["options"]
    assert llm.output_mode == output


def test_a_profile_never_drops_its_constraint(tmp_path, endpoint):
    for format, path in (("ollama", ""), ("openai", "/v1")):
        ours = endpoint((400, {}, {"error": "no schema support"}))
        llm = adapter(tmp_path, format, ours.url + path)
        with pytest.raises(LLMUnavailable, match="output json_schema"):
            llm.complete("SYS", GO)
        assert len(ours.seen) == 1 and llm.output_mode == "json_schema"


def test_the_caller_gives_the_reply_format(tmp_path, endpoint):
    ours = endpoint(chat("{}"))
    reply = ReplyFormat("another_reply", {"type": "object"}, lambda: 'root ::= "{}"')
    for format in ("openai", "llamacpp"):
        p = profile(tmp_path, format=format, base_url=base_for(format, ours.url), model="m")
        build_llm(LLMSettings.from_profile(p), reply=reply).complete("SYS", GO)
    schema, grammar = (body for _, _, body in ours.seen)
    assert schema["response_format"]["json_schema"]["name"] == "another_reply"
    assert schema["response_format"]["json_schema"]["schema"] == {"type": "object"}
    assert grammar["grammar"] == 'root ::= "{}"'


@pytest.mark.parametrize("status", [400, 401, 404, 500])
@pytest.mark.parametrize("format", FORMATS)
def test_a_failed_calls_response_body_is_not_kept(tmp_path, endpoint, format, status):
    needs_sdk(format)
    ours = endpoint((status, {}, {"error": {"type": "x y", "message": f"RESPONSE-TEXT {KEY}"}}))
    with pytest.raises(LLMUnavailable) as exc:
        adapter(tmp_path, format, base_for(format, ours.url)).complete("SYS", GO)
    assert "RESPONSE-TEXT" not in str(exc.value) and KEY not in str(exc.value)
    assert exc.value.http_status == status


def test_a_reply_that_is_no_http_does_not_reach_the_error(tmp_path):
    import http.client

    def broken(url, body, timeout):
        raise http.client.BadStatusLine(f"RESPONSE-TEXT {KEY}")

    llm = ChatLLM("m", url="http://127.0.0.1:1/x", format="openai", provider="local", reply=action_reply([]),
                  transport=broken, retry=NO_SLEEP)
    with pytest.raises(LLMUnavailable, match="BadStatusLine") as exc:
        llm.complete("S", GO)
    assert "RESPONSE-TEXT" not in str(exc.value)


def test_a_reply_without_token_counts_is_left_to_the_callers_estimate(tmp_path, endpoint):
    ours = endpoint(chat(DONE, usage=False))
    llm = adapter(tmp_path, "openai", ours.url + "/v1")
    llm.complete("SYS", GO)
    assert llm.last_usage is None


# --- the CLI options ----------------------------------------------------------------------------------

def options(tmp_path, name="p", **profiles):
    return ["--planner", "llm", "--model-profiles", str(write_profiles(tmp_path, **profiles)),
            "--planner-profile", name]


@pytest.mark.parametrize("extra", [
    ["--llm-provider", "local"], ["--model", "m"], ["--llm-endpoint", "http://127.0.0.1:1"],
    ["--llm-runtime", "ollama"], ["--llm-allow-private", "10.0.0.5"], ["--context-tokens", "8192"],
    ["--max-output-tokens", "512"], ["--llm-timeout", "5"], ["--price-input-per-mtok", "1"],
    ["--price-output-per-mtok", "1"],
])
def test_a_profile_and_an_endpoint_flag_are_refused_together(tmp_path, capsys, extra):
    eng = write_engagement(tmp_path)
    assert cli.main(["plan", "--engagement", str(eng), *options(tmp_path, p=LOCAL), *extra]) == 2
    err = capsys.readouterr().err
    assert extra[0] in err and "--planner-profile" in err


def test_the_two_profile_options_go_together_and_need_the_llm_planner(tmp_path, capsys):
    eng = str(write_engagement(tmp_path))
    given = options(tmp_path, p=LOCAL)
    for argv, says in ((given[:4], "go together"), ([*given[:2], *given[4:]], "go together"),
                       (given[2:], "need --planner llm"), ([*given[:5], "q"], "it has: p")):
        assert cli.main(["plan", "--engagement", eng, *argv]) == 2
        assert says in capsys.readouterr().err


def test_a_cost_cap_needs_prices_unless_local(tmp_path, capsys):
    eng = str(write_engagement(tmp_path, planner={"allowed_providers": ["local", "api.example.com"]}))
    cap = ["--max-cost-usd", "1"]
    assert cli.main(["plan", "--engagement", eng, *options(tmp_path, p=CLOUD), *cap]) == 2
    assert "needs input and output prices" in capsys.readouterr().err
    priced = {**CLOUD, "price_input_per_mtok": 1, "price_output_per_mtok": 2.5}
    assert cli.main(["plan", "--engagement", eng, *options(tmp_path, p=priced), *cap]) == 0
    assert cli.main(["plan", "--engagement", eng, *options(tmp_path, p=LOCAL), *cap]) == 0
    # a model that shares a built-in price's name, somewhere else, has no known price
    named = {**CLOUD, "model": "claude-opus-5-5"}
    assert cli.main(["plan", "--engagement", eng, *options(tmp_path, p=named), *cap]) == 2


def test_a_provider_that_is_not_allowed_is_refused_before_anything_runs(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(llm_module, "read_profile_key", lambda p: pytest.fail("the key was read"))
    out = tmp_path / "out"
    for blocks in ({}, {"planner": {"allowed_providers": ["anthropic", "local"]}},
                   {"console": {"allowed_providers": ["api.example.com"]}}):
        eng = write_engagement(tmp_path, **blocks)
        code = cli.main(["run", "--run-now", "--engagement", str(eng), "--out", str(out),
                         *options(tmp_path, name="local", local=CLOUD)])
        err = capsys.readouterr().err
        assert code == 2 and "'api.example.com'" in err and "planner.allowed_providers" in err
        assert not out.exists()


def test_plan_shows_the_profile_and_where_findings_go_without_the_key(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv(KEY_VAR)  # plan needs no key
    eng = write_engagement(tmp_path, planner={"allowed_providers": ["local", "api.example.com"]})
    assert cli.main(["plan", "--engagement", str(eng), *options(tmp_path, p=CLOUD)]) == 0
    out = capsys.readouterr().out
    assert ("planner: api.example.com/m (profile p, hosted endpoint api.example.com, format openai), context 32000 "
            "tokens") in out
    assert "data: findings about the client's systems will be sent to api.example.com" in out
    assert "/v1" not in out and KEY_VAR not in out
    assert cli.main(["plan", "--engagement", str(eng), *options(tmp_path, p=LOCAL)]) == 0
    assert "will be sent" not in capsys.readouterr().out


# --- a whole run --------------------------------------------------------------------------------------------

class Nmap:
    name, description, risk, destructive = "nmap", "fake nmap", Risk.ACTIVE_RECON, False
    allowed_parameters = frozenset()

    def __init__(self):
        self.environments = []

    def run(self, target, parameters, *, hostname=None, deadline=None):
        self.environments.append(tool_environment(home="h"))
        return ToolOutput({"scanner": "nmap", "version": "7.93", "hosts": []}, raw="<nmap/>", status="ok")


def run_with(tmp_path, monkeypatch, capsys, fields, answers_from):
    tool = Nmap()
    monkeypatch.setattr(cli, "default_tools", lambda *a, **k: [tool])
    provider = provider_of(fields["base_url"])
    eng = write_engagement(tmp_path, planner={"allowed_providers": [provider]})
    code = cli.main(["run", "--run-now", "--engagement", str(eng), "--out", str(tmp_path / "out"),
                     *options(tmp_path, name="my-profile", **{"my-profile": fields})])
    return code, tool, capsys.readouterr()


@pytest.mark.parametrize("format", FORMATS)
def test_a_profile_run_records_the_model_and_never_the_key(tmp_path, monkeypatch, capsys, endpoint, format):
    needs_sdk(format)
    make = chat if format == "openai" else message
    # a server that puts the key in its reply: it is still kept nowhere
    ours = endpoint(make(ACT.replace("recon", f"recon {KEY}")), make(DONE))
    key_file = tmp_path / "the-key-file"
    key_file.write_text(KEY, encoding="ascii")
    key_file.chmod(0o600)
    base = base_for(format, ours.url)
    code, tool, printed = run_with(tmp_path, monkeypatch, capsys, {
        "format": format, "base_url": base, "model": "some-model", "key": f"file:{key_file.as_posix()}"}, ours)
    assert code == 0, printed.err
    assert len(ours.seen) == 2 and all(KEY in " ".join(h.values()) for _, h, _ in ours.seen)

    host = ours.url.removeprefix("http://")
    store = EvidenceStore(tmp_path / "out" / "evidence.db")
    row = store.reconstruct_run(store.list_runs()[-1].run_id).planner
    wanted = {"role": "planner", "profile": "my-profile", "provider": "local", "endpoint": host, "format": format,
              "model": "some-model"}
    assert {k: row[k] for k in wanted} == wanted
    assert row["output_mode"] == ("json_schema" if format == "openai" else "none")
    [log_path] = (tmp_path / "out" / "audit").glob("*.jsonl")
    [config] = [e for e in read_log(log_path) if e.event == EVENT_PLANNER_CONFIG]
    assert {k: config.parameters[k] for k in wanted} == wanted
    [report] = (tmp_path / "out").glob("*.html")
    html = report.read_text(encoding="utf-8")
    assert "my-profile" in html and host in html and "the-key-file" not in html
    assert f"profile=my-profile endpoint=local host={host} format={format}" in printed.out

    assert len(tool.environments) == 1 and KEY not in repr(tool.environments)
    assert KEY not in printed.out + printed.err
    files = [p for p in (tmp_path / "out").rglob("*") if p.is_file()]
    assert files and not [p.name for p in files if KEY.encode() in p.read_bytes()]
    assert not [p.name for p in files if b"/v1" in p.read_bytes()]


def test_a_failed_call_leaves_no_response_text_and_no_key(tmp_path, monkeypatch, capsys, endpoint):
    ours = endpoint((401, {}, {"error": {"message": f"RESPONSE-TEXT {KEY}"}}))
    fields = {**CLOUD, "base_url": ours.url + "/v1"}
    _, _, printed = run_with(tmp_path, monkeypatch, capsys, fields, ours)
    text = printed.out + printed.err
    blob = b"".join(p.read_bytes() for p in (tmp_path / "out").rglob("*") if p.is_file())
    assert "model_failure" in text
    assert "RESPONSE-TEXT" not in text and b"RESPONSE-TEXT" not in blob
    assert KEY not in text and KEY.encode() not in blob


# --- preflight, launch-info and the report -------------------------------------------------------------------

def test_preflight_reads_the_key_and_records_the_model_without_it(tmp_path, monkeypatch):
    eng = write_engagement(tmp_path, planner={"allowed_providers": ["api.example.com"]})
    settings = LLMSettings.from_profile(profile(tmp_path, **CLOUD))

    def check():
        events = []
        outcome = run_preflight(PreflightOptions(engagement=eng, out=tmp_path / "out", planner_mode="llm",
                                                 llm_settings=settings, tools=[Nmap()]), events.append)
        plan = next(e for e in events if e["event"] == "verdict" and e["id"] == "plan")
        return outcome, plan, outcome.record_path.read_text(encoding="utf-8")

    outcome, plan, record = check()
    assert outcome.exit_code == 0 and KEY not in record and "/v1" not in record
    recorded = json.loads(record)["options"]
    assert {k: recorded[k] for k in ("llm_role", "llm_profile", "llm_provider", "llm_endpoint", "llm_format",
                                     "model")} == {
        "llm_role": "planner", "llm_profile": "p", "llm_provider": "api.example.com",
        "llm_endpoint": "api.example.com", "llm_format": "openai", "model": "m"}
    assert "will be sent to api.example.com" in "\n".join(plan["detail"])
    monkeypatch.delenv(KEY_VAR)
    outcome, plan, _ = check()
    assert outcome.exit_code == 1 and f"{KEY_VAR} is not set" in "\n".join(plan["detail"])


def test_launch_info_reports_the_profile_and_reads_no_key(tmp_path, monkeypatch, capsys):
    key_file = tmp_path / "key"
    key_file.write_text(KEY, encoding="ascii")
    eng = write_engagement(tmp_path, planner={"allowed_providers": ["api.example.com"]})
    path = write_profiles(tmp_path, cloud=CLOUD, file={**CLOUD, "key": f"file:{key_file.as_posix()}"}, home=LOCAL)
    info = launch_info(eng, model_profiles=path, planner_profile="cloud")["planner_profile"]
    assert info["refusal"] is None and info["key"] == {"ref": "cloud", "source": "env", "name": KEY_VAR}
    assert (info["provider"], info["endpoint"], info["format"]) == ("api.example.com", "api.example.com", "openai")
    assert launch_info(eng, model_profiles=path, planner_profile="file")["planner_profile"]["key"]["state"] == "file"
    home = launch_info(eng, model_profiles=path, planner_profile="home")
    assert "'local'" in home["planner_profile"]["refusal"] and home["planner_profile"]["key"] is None
    assert any("key: none" in line for line in info_lines(home))
    for name in ("cloud", "file"):
        assert cli.main(["launch-info", "--engagement", str(eng), "--model-profiles", str(path),
                         "--planner-profile", name]) == 0
    got = capsys.readouterr()
    assert KEY not in got.out + got.err
    assert cli.main(["launch-info", "--engagement", str(eng), "--model-profiles", str(path)]) == 2
    assert "go together" in capsys.readouterr().err


def test_a_planner_record_of_an_earlier_version_still_renders():
    old = {"planner": "llm", "provider": "local", "model": "m", "endpoint_class": "local", "runtime": "ollama",
           "context_tokens": 8192, "iterations": 2, "actions": 1, "termination": "objective_met",
           "input_tokens": 1, "output_tokens": 1, "limits": {"max_actions": 20}}
    section = _planner_section(old)
    assert isinstance(section, PlannerSection)
    rows = dict(planner_rows(section))
    assert rows["Provider"] == "local" and rows["Endpoint"] == "local"
    assert not {"Role", "Profile", "Endpoint host", "Format"} & set(rows)
