# SPDX-License-Identifier: AGPL-3.0-or-later
"""Static checks of the container image definition: pinned inputs, a minimal
build context, no secrets baked in, and the lab stage running the mounted code.
The image itself is checked by scripts/check_image.py (CI and local)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
LOCKED = {p["name"].lower(): p["version"]
          for p in tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]}
SECRET_WORDS = re.compile(r"(?i)(api[_-]?key|token|secret|passw|credential|private[_-]?key)")


def _pins(text: str) -> dict[str, str]:
    return dict(re.findall(r"^([A-Za-z0-9_.\-]+)==([^\s;\\]+)", text, re.M))


@pytest.mark.parametrize("name", ["requirements.txt", "requirements-lab.txt"])
def test_image_requirements_are_hash_pinned_from_uv_lock(name):
    text = (ROOT / "docker" / name).read_text(encoding="utf-8")
    pins = _pins(text)
    assert {"pydantic", "pyyaml", "anthropic", "weasyprint"} <= {n.lower() for n in pins}
    for pkg, version in pins.items():
        assert LOCKED.get(pkg.lower().replace("_", "-")) == version, pkg
    assert text.count("--hash=sha256:") >= len(pins)
    assert "op06d" not in {n.lower() for n in pins}  # the project itself is built from the checkout


def test_lab_requirements_add_only_test_tools():
    image = _pins((ROOT / "docker" / "requirements.txt").read_text(encoding="utf-8"))
    lab = _pins((ROOT / "docker" / "requirements-lab.txt").read_text(encoding="utf-8"))
    assert {k: v for k, v in lab.items() if k in image} == image
    assert "pytest" in lab


def test_build_requirements_are_hash_pinned():
    text = (ROOT / "docker" / "build-requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^setuptools==[0-9.]+ \\$", text, re.M) and "--hash=sha256:" in text


def test_every_stage_starts_from_the_recorded_base_image():
    # Dependabot bumps the digest on the FROM lines only; the recorded ARG must follow.
    base = re.search(r"^ARG BASE_IMAGE=(\S+)$", DOCKERFILE, re.M).group(1)
    froms = re.findall(r"^FROM\s+(\S+)", DOCKERFILE, re.M)
    stages = set(re.findall(r"^FROM\s+\S+\s+AS\s+(\S+)", DOCKERFILE, re.M))
    images = [ref for ref in froms if ref not in stages]
    assert len(images) == 3 and set(images) == {base}, (base, images)


def test_every_downloaded_input_is_pinned_and_verified():
    assert re.search(r"^ARG BASE_IMAGE=debian:bookworm-slim@sha256:[0-9a-f]{64}$", DOCKERFILE, re.M)
    for arg in ("HTTPX_ZIP_SHA256_AMD64", "HTTPX_ZIP_SHA256_ARM64", "FFUF_TGZ_SHA256_AMD64",
                "FFUF_TGZ_SHA256_ARM64", "NUCLEI_ZIP_SHA256_AMD64", "NUCLEI_ZIP_SHA256_ARM64",
                "TEMPLATES_TARBALL_SHA256"):
        assert re.search(rf"^ARG {arg}=[0-9a-f]{{64}}$", DOCKERFILE, re.M), arg
    assert DOCKERFILE.count("sha256sum -c -") == 4
    for arg in ("HTTPX_VERSION", "FFUF_VERSION", "NUCLEI_VERSION"):
        assert re.search(rf"^ARG {arg}=\d+\.\d+\.\d+$", DOCKERFILE, re.M), arg
    assert "nmap=${NMAP_PACKAGE}" in DOCKERFILE and "ARG NMAP_PACKAGE=7.93+dfsg1-1" in DOCKERFILE
    assert "--require-hashes" in DOCKERFILE and ":latest" not in DOCKERFILE


def test_the_build_context_holds_only_what_the_image_needs():
    ignore = _dockerignore()
    assert ignore[0] == "*"
    assert {ln[1:] for ln in ignore if ln.startswith("!")} == {"pyproject.toml", "LICENSE", "NOTICE", "src/", "docker/"}
    sources = re.findall(r"^COPY (?!--from)(.+) \S+$", DOCKERFILE, re.M)
    copied = {s for line in sources for s in line.split()}
    assert copied <= {"pyproject.toml", "LICENSE", "NOTICE", "src", "docker/requirements.txt",
                      "docker/build-requirements.txt", "docker/requirements-lab.txt"}


def _dockerignore() -> list[str]:
    return [ln.strip() for ln in (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def test_lab_cannot_enter_the_product_image():
    # lab/ holds scripts that call a tool outside the gate on purpose (marked
    # Lab-only); none of it may reach the image. The context is an allowlist
    # that re-includes nothing under lab/ ...
    ignore = _dockerignore()
    assert ignore[0] == "*"
    reincluded = [ln[1:].lstrip("/") for ln in ignore if ln.startswith("!")]
    assert not [r for r in reincluded if r.split("/")[0] in ("lab", "*", "**", ".", "")], reincluded
    # ... no stage copies, adds or mounts lab/ or the whole context ...
    for m in re.finditer(r"^\s*(COPY|ADD)\s+(.+)$", DOCKERFILE, re.M):
        args = [a for a in m.group(2).split() if not a.startswith("--")]
        sources = [a.lstrip("./") or "." for a in args[:-1]]
        assert not [a for a in sources if a.split("/")[0] in ("lab", ".", "*")], m.group(0)
    assert not re.search(r"--mount=[^\s]*\blab\b", DOCKERFILE)
    # ... and the lab stage gets the working tree by a read-only bind mount.
    lab_stage = DOCKERFILE.split("AS lab", 1)[1]
    assert "COPY lab" not in lab_stage and 'ENV PYTHONPATH="/op06d/src"' in lab_stage
    compose = (ROOT / "lab" / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r"^\s*-\s*\$\{OP06D_LAB_CODE:-\.\.\}:/op06d:ro\b", compose, re.M)


def test_no_secret_is_baked_into_the_image_definition():
    for line in DOCKERFILE.splitlines():
        if re.match(r"^\s*(ARG|ENV|LABEL)\b", line) or re.match(r"^\s+[A-Z_]+=", line):
            assert not SECRET_WORDS.search(line), line
    assert "--secret" not in DOCKERFILE and "ANTHROPIC" not in DOCKERFILE


def test_the_image_runs_non_root_with_op06d_under_tini():
    product = DOCKERFILE.split("AS product", 1)[1].split("AS lab", 1)[0]
    assert "USER 10001:10001" in product
    # tini is PID 1 and forwards signals to op06d; it comes pinned from the distro.
    assert 'ENTRYPOINT ["/usr/bin/tini", "--", "op06d"]' in product
    assert "tini=${TINI_PACKAGE}" in product and re.search(r"^ARG TINI_PACKAGE=\S+$", product, re.M)
    assert "setcap cap_net_raw,cap_net_admin+eip /usr/lib/op06d/nmap-raw" in product
    assert "OP06D_NMAP_RAW=/usr/lib/op06d/nmap-raw" in product and "NMAP_PRIVILEGED" not in product.split("ENV", 1)[1]


def test_httpx_is_projectdiscoverys_checked_at_build_and_named_by_path():
    fetch = DOCKERFILE.split("AS fetch", 1)[1].split("AS build", 1)[0]
    assert "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/" in fetch
    product = DOCKERFILE.split("AS product", 1)[1].split("AS lab", 1)[0]
    assert "COPY --from=fetch /out/bin/httpx /usr/local/bin/httpx" in product
    # The same identity rule as the plugin and the lab, with the pinned version.
    assert ("/usr/local/bin/httpx -version -disable-update-check -no-color 2>&1" in product
            and "from op06d.plugins.httpx_identity import projectdiscovery_httpx_version" in product
            and '"${HTTPX_VERSION}"' in product)
    assert "grep -q \"projectdiscovery" not in product
    # The image's venv puts its own bin first on PATH; the wrapper uses this path, not PATH.
    assert "OP06D_HTTPX=/usr/local/bin/httpx" in product
    assert '"httpx": "%s"' in product


def test_ffuf_is_pinned_checked_at_build_and_named_by_path():
    fetch = DOCKERFILE.split("AS fetch", 1)[1].split("AS build", 1)[0]
    assert "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/" in fetch
    assert re.search(r"^ARG FFUF_VERSION=2\.3\.0$", fetch, re.M)
    assert "ARG FFUF_TGZ_SHA256_AMD64=b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb" in fetch
    assert "ARG FFUF_TGZ_SHA256_ARM64=e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8" in fetch
    product = DOCKERFILE.split("AS product", 1)[1].split("AS lab", 1)[0]
    assert "COPY --from=fetch /out/bin/ffuf /usr/local/bin/ffuf" in product
    # The same exact-version rule as the plugin, with the pinned version; the bundled
    # wordlist's hashes are checked at build too.
    assert ("/usr/local/bin/ffuf -V 2>&1" in product
            and "from op06d.plugins.ffuf_identity import ffuf_version" in product
            and '"${FFUF_VERSION}"' in product)
    assert "from op06d.plugins.ffuf import read_wordlist; read_wordlist()" in product
    assert "OP06D_FFUF=/usr/local/bin/ffuf" in product
    assert '"ffuf": "%s"' in product
    assert "seclists-LICENSE" in product


def test_the_lab_stage_runs_the_mounted_code_first():
    lab = DOCKERFILE.split("AS lab", 1)[1]
    assert 'ENV PYTHONPATH="/op06d/src"' in lab
    assert lab.rstrip().endswith("FROM product")  # the default target is the product image
