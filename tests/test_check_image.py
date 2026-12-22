"""scripts/check_image.py's key-shaped content check, without docker: the matcher,
and the script it runs with the image's python, run here against a temporary tree.
Private keys are built at test time (random base64 in each key format's shape, and
real keys from ssh-keygen and openssl where they are installed), so the repository
holds no key-shaped file and the tests need no cryptography package."""

from __future__ import annotations

import base64
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_image  # noqa: E402

key_matches = check_image.key_matches
API_KEY = b"sk-ant-" + b"api03-" + b"A1b2C3d4" * 6
# Built here so no file in the repository holds the header next to key material.
HEADER = b"-----BEGIN " + b"OPENSSH PRIVATE KEY-----"
FOOTER = b"-----END " + b"OPENSSH PRIVATE KEY-----"


def _pem(label: str, size: int, headers: bytes = b"", width: int = 64) -> bytes:
    """A key-shaped block: the label's BEGIN line, optional headers, random base64 and END."""
    body = base64.b64encode(os.urandom(size))
    lines = b"\n".join(body[i:i + width] for i in range(0, len(body), width))
    tag = label.encode()
    return (b"-----BEGIN " + tag + b"-----\n" + headers + lines + b"\n"
            + b"-----END " + tag + b"-----\n")


@pytest.fixture(scope="module")
def keys() -> dict[str, bytes]:
    encrypted = b"Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC," + os.urandom(16).hex().upper().encode() + b"\n\n"
    return {
        "RSA PRIVATE KEY": _pem("RSA PRIVATE KEY", 1190),
        "EC PRIVATE KEY": _pem("EC PRIVATE KEY", 121),
        "PRIVATE KEY": _pem("PRIVATE KEY", 138),
        "ENCRYPTED PRIVATE KEY": _pem("ENCRYPTED PRIVATE KEY", 230),
        "OPENSSH PRIVATE KEY": _pem("OPENSSH PRIVATE KEY", 300, width=70),
        "encrypted RSA PRIVATE KEY": _pem("RSA PRIVATE KEY", 1200, headers=encrypted),
    }


@pytest.mark.parametrize("name", ["RSA PRIVATE KEY", "EC PRIVATE KEY", "PRIVATE KEY", "ENCRYPTED PRIVATE KEY",
                                  "OPENSSH PRIVATE KEY", "encrypted RSA PRIVATE KEY"])
def test_a_generated_private_key_is_flagged(keys, name):
    label = name.removeprefix("encrypted ")
    assert key_matches(b"prefix\n" + keys[name] + b"suffix\n") == [
        f"{label}: BEGIN line followed by base64 key material"]


def _generated(tool: str, argv: list[str], tmp_path: Path) -> bytes:
    if not shutil.which(tool):
        pytest.skip(f"{tool} is not installed")
    out = tmp_path / "key"
    result = subprocess.run([tool, *argv, str(out)], capture_output=True, text=True, timeout=120,
                            stdin=subprocess.DEVNULL)
    if result.returncode != 0 or not out.is_file():
        pytest.skip(f"{tool} could not write a key: {result.stderr.strip()[:200]}")
    return out.read_bytes()


@pytest.mark.parametrize("tool, argv, label", [
    ("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "test", "-f"], "OPENSSH PRIVATE KEY"),
    ("openssl", ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out"], "PRIVATE KEY"),
    ("openssl", ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out"], "PRIVATE KEY"),
])
def test_a_key_from_ssh_keygen_or_openssl_is_flagged(tool, argv, label, tmp_path):
    key = _generated(tool, argv, tmp_path)
    assert key_matches(key.replace(b"\r\n", b"\n")) == [f"{label}: BEGIN line followed by base64 key material"]


def test_a_private_key_with_crlf_line_ends_is_flagged(keys):
    assert key_matches(keys["RSA PRIVATE KEY"].replace(b"\n", b"\r\n")) == [
        "RSA PRIVATE KEY: BEGIN line followed by base64 key material"]


def test_a_key_whose_body_starts_on_the_begin_line_is_flagged_by_its_end_line(keys):
    one_line = keys["OPENSSH PRIVATE KEY"].replace(b"\n", b" ")
    assert key_matches(one_line) == ["OPENSSH PRIVATE KEY: BEGIN and END lines with base64 between"]


def test_short_lines_between_begin_and_end_are_flagged_by_the_end_line():
    body = b"\n".join([b"QUJDREVGR0hJSktMTU5PUA=="] * 3)  # 24-character lines, 72 in all
    assert key_matches(HEADER + b"\n" + body + b"\n" + FOOTER) == [
        "OPENSSH PRIVATE KEY: BEGIN and END lines with base64 between"]


def test_an_api_key_is_flagged():
    assert key_matches(b'ANTHROPIC = "' + API_KEY + b'"\n') == ["Anthropic API key (sk-ant-)"]


def test_every_kind_is_named_once(keys):
    data = keys["RSA PRIVATE KEY"] * 2 + keys["OPENSSH PRIVATE KEY"] + API_KEY
    assert key_matches(data) == ["Anthropic API key (sk-ant-)",
                                 "RSA PRIVATE KEY: BEGIN line followed by base64 key material",
                                 "OPENSSH PRIVATE KEY: BEGIN line followed by base64 key material"]


@pytest.mark.parametrize("source", [
    # cryptography's serialization/ssh.py
    b'_SK_START = b"' + HEADER + b'"\n_SK_END = b"' + FOOTER + b'"\n_SK_MAGIC = b"openssh-key-v1\\0"\n',
    # paramiko's pkey.py
    b'BEGIN_TAG = re.compile(r"^-{5}BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-{5}\\s*$")\n',
    b'tag = "' + HEADER + b'"\nif not lines[start].startswith(tag):\n    raise SSHException("not a key")\n',
    HEADER + b"\nkey_data_for_the_openssh_private_key_format_parser = decode(lines)\n",
    HEADER + b"\n    QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w\n",  # indented: code, not PEM
    HEADER + b"\n" + FOOTER + b"\n",
    HEADER + b"\nQUJD\n" + FOOTER + b"\n",
    HEADER + b'\\n" + body + "\\n' + FOOTER,
    b"sk-ant-short",
])
def test_a_header_in_code_is_not_a_key(source):
    assert key_matches(source) == []


@pytest.mark.parametrize("module, relative", [
    ("cryptography", "hazmat/primitives/serialization/ssh.py"),
    ("paramiko", "pkey.py"),
    ("paramiko", "agent.py"),
])
def test_the_installed_dependencies_hold_no_key(module, relative):
    pytest.importorskip(module)
    spec = importlib.util.find_spec(module)
    if spec is None or not spec.origin:
        pytest.skip(f"{module} is not installed")
    path = Path(spec.origin).parent / relative
    if not path.is_file():
        pytest.skip(f"{path} is not there")
    assert key_matches(path.read_bytes()) == []


def test_no_tracked_file_holds_key_shaped_content():
    tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    found = {}
    for name in filter(None, tracked.decode("utf-8").split("\0")):
        path = ROOT / name
        if path.is_file():
            kinds = key_matches(path.read_bytes())
            if kinds:
                found[name] = kinds
    assert found == {}


def test_the_image_script_reports_the_file_and_kind(keys, tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "ssh.py").write_bytes(b'_SK_START = b"' + HEADER + b'"\n')
    (tmp_path / "pkg" / "id_test").write_bytes(keys["OPENSSH PRIVATE KEY"])
    (tmp_path / "config.py").write_bytes(b'KEY = "' + API_KEY + b'"\n')
    code = check_image.inside_code().replace(repr(check_image.SCANNED), repr((str(tmp_path),)))
    namespace: dict = {}
    head, _, _ = code.partition("def caps(path):")
    exec(compile(head.replace("if os.geteuid() == 0:", "if False:"), "inside", "exec"), namespace)
    problems = [p for p in namespace["problems"] if "environment" not in p]
    assert sorted(problems) == sorted([
        f"key-shaped content in {tmp_path / 'pkg' / 'id_test'}: "
        "OPENSSH PRIVATE KEY: BEGIN line followed by base64 key material",
        f"key-shaped content in {tmp_path / 'config.py'}: Anthropic API key (sk-ant-)",
    ])


# --- op06d launcher ------------------------------------------------------------------

@pytest.mark.parametrize("source, version, problem", [
    (b'print("op06d launcher 1.2.3")\n', "op06d 1.2.3\nnmap 7.93", None),
    (b'print("op06d launcher 1.2.2")\n', "op06d 1.2.3", "expected 'op06d launcher 1.2.3'"),
    (b'print("op06d launcher unstamped")\n', "op06d 1.2.3", "expected"),
    (b"import no_such_module\n", "op06d 1.2.3", "exit 1"),
    ("print('\u2014')\n".encode(), "op06d 1.2.3", "not ASCII"),
    (b"print(1)\r\n", "op06d 1.2.3", "not ASCII"),
    (b"", "", "no version"),
])
def test_the_launcher_must_run_and_carry_the_images_version(source, version, problem):
    found = check_image.launcher_problems(source, version)
    assert found == [] if problem is None else problem in found[0]
