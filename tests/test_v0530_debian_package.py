"""v0.53.0 (B-091) — the Debian source builds a package, and CI proves it.

Measured on Debian 13 on 13 December 2026 (``dpkg-buildpackage`` in a
``debian:trixie`` container, the tree of 0.52.0): no ``.deb`` came out.

- pybuild installed into ``debian/python3-bodyguard-of-bits``: with
  ``PYBUILD_NAME`` set, any destination ending in ``debian/tmp`` is renamed so
  (read in ``/usr/bin/pybuild``, dh-python 6.20250414) — a package the source
  did not build, so every file of ``bob-core`` and ``bob-tui`` went missing;
- ``debian/bob-core.install`` still named ``bob/cron.py``, a package since 0.6.0;
- the test phase ran in pybuild's copy of the package, without ``scripts/``,
  and five test files failed to load;
- ``bob-core`` alone could not have run an audit anyway: ``bob/explain.py``
  imports ``bob.tui._keys`` (measured: "No module named 'bob.tui'").

Nothing noticed for 46 releases because nothing built it. These tests read
the files as text (the CI environment has no Debian tools); the build itself
is the ``debian-package`` job of ``integration.yml``.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEBIAN = ROOT / "debian"


def _paragraphs(text: str) -> "list[str]":
    return [p for p in re.split(r"\n\s*\n", text) if p.strip()]


def _job(name: str) -> str:
    text = (ROOT / ".github" / "workflows" / "integration.yml").read_text(encoding="utf-8")
    body = text[text.index("\njobs:\n") + len("\njobs:\n"):]
    parts = re.split(r"(?m)^  (?=[\w-]+:\s*$)", body)
    jobs = {p.split(":", 1)[0]: p for p in parts if re.match(r"[\w-]+:\s*\n", p)}
    assert name in jobs, f"integration.yml has no {name} job"
    return jobs[name]


def test_the_source_builds_one_package_named_bob():
    """bob-core could not stand alone: an audit imports bob.tui."""
    control = (DEBIAN / "control").read_text(encoding="utf-8")
    names = re.findall(r"(?m)^Package: (\S+)$", control)
    assert names == ["bob"], f"debian/control builds {names}, not the one package bob"


def test_no_file_list_names_a_package_the_source_does_not_build():
    control = (DEBIAN / "control").read_text(encoding="utf-8")
    names = set(re.findall(r"(?m)^Package: (\S+)$", control))
    suffixes = (".install", ".docs", ".manpages", ".links", ".dirs", ".postinst", ".prerm")
    for f in DEBIAN.iterdir():
        if f.suffix in suffixes:
            assert f.stem in names, f"debian/{f.name} is for a package debian/control does not build"


def test_pybuild_is_not_told_a_name_that_moves_the_install():
    rules = (DEBIAN / "rules").read_text(encoding="utf-8")
    code = "\n".join(l for l in rules.splitlines() if not l.lstrip().startswith("#"))
    assert "PYBUILD_NAME" not in code, (
        "PYBUILD_NAME makes pybuild install into debian/python3-<name>, a package "
        "this source does not build: dh_install then finds nothing")


def test_the_suite_runs_in_the_source_tree_unless_nocheck():
    rules = (DEBIAN / "rules").read_text(encoding="utf-8")
    assert "override_dh_auto_test:" in rules
    block = rules[rules.index("override_dh_auto_test:"):]
    block = block[:block.index("endif")]
    assert "filter nocheck" in block, "the test phase ignores DEB_BUILD_OPTIONS=nocheck"
    assert "python3 -m pytest" in block and " tests" in block


def test_the_suite_s_third_party_imports_are_build_dependencies():
    """test_html_output imports bs4: without python3-bs4 the build stopped."""
    control = (DEBIAN / "control").read_text(encoding="utf-8")
    source = _paragraphs(control)[0]
    for dep in ("python3-pytest", "python3-bs4"):
        assert re.search(rf"(?m)^ {re.escape(dep)} <!nocheck>,$", source), f"{dep} is not a build dependency"


def test_ci_builds_the_package_with_its_tests_lints_it_and_audits_from_it():
    job = _job("debian-package")
    assert re.search(r"(?m)^\s+image: debian:13$", job)
    assert "&& dpkg-buildpackage -us -uc -b'" in job, "the package is not built"
    assert "runuser -u builder -- sh -c" in job, (
        "the package is built as root: 26 tests that make a file unreadable read it anyway")
    assert "nocheck" not in job, "CI would build the package without its test phase"
    assert "lintian --fail-on error /home/builder/" in job, "a lintian error would pass"
    assert "apt-get install -y /home/builder/bob_*_all.deb" in job, "the built package is not installed"
    assert re.search(r'if \[ "\$rc" -gt 3 \]; then', job), "an audit that fails would pass"
    assert 'grep -q "No module named"' in job, "a module missing from the package would pass"
