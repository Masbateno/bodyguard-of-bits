"""v0.59.0 (B-125, lot 1) — drift of a managed file against its package.

``config_files.package_origin(f)`` says, offline, whether *f* still matches
what its owning package shipped: ``drifted`` / ``pristine`` / ``unowned`` /
``unverifiable``. Ownership comes from ``package_owning`` (seamed here); the
content comparison from ``dpkg --verify`` / ``rpm -Vf`` (seamed through
``config_files._run``). No test reads the host: both probes are fakes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import config_files as C
from bob.checks import _run as cr
from bob.checks._run import FileOwner

_PATH = "/etc/ssh/sshd_config"


def _env(monkeypatch, *, owner, present, verify=""):
    """Seam the three probes: *owner* is the ``FileOwner``; *present* the set
    of verifier commands ``shutil.which`` finds; *verify* the verifier output."""
    monkeypatch.setattr(cr, "package_owning", lambda path: owner)
    monkeypatch.setattr(C.shutil, "which", lambda name: ("/usr/bin/" + name) if name in present else None)
    monkeypatch.setattr(C, "_run", lambda argv, **kw: (0, verify))


def _file():
    return C.File("ssh", Path(_PATH), "system", "ssh")


def test_dpkg_reports_a_drifted_conffile(monkeypatch):
    _env(monkeypatch, owner=FileOwner("openssh-server", True), present={"dpkg"},
         verify=f"??5?????? c {_PATH}\n")
    o = C.package_origin(_file())
    assert (o.manager, o.package, o.state) == ("dpkg", "openssh-server", "drifted")


def test_dpkg_silent_means_pristine(monkeypatch):
    _env(monkeypatch, owner=FileOwner("openssh-server", True), present={"dpkg"}, verify="")
    assert C.package_origin(_file()).state == "pristine"


def test_rpm_reports_a_drifted_conffile(monkeypatch):
    _env(monkeypatch, owner=FileOwner("openssh-server-9.6p1-1.fc40", True), present={"rpm"},
         verify=f"S.5....T.  c {_PATH}\n")
    o = C.package_origin(_file())
    assert (o.manager, o.state) == ("rpm", "drifted")


def test_rpm_silent_means_pristine(monkeypatch):
    _env(monkeypatch, owner=FileOwner("openssh-server-9.6p1-1.fc40", True), present={"rpm"}, verify="")
    assert C.package_origin(_file()).state == "pristine"


def test_a_file_no_package_owns_is_unowned(monkeypatch):
    _env(monkeypatch, owner=FileOwner(None, True), present={"dpkg"})
    o = C.package_origin(_file())
    assert (o.manager, o.package, o.state) == ("", "", "unowned")


def test_a_probe_that_did_not_answer_is_unverifiable(monkeypatch):
    _env(monkeypatch, owner=FileOwner(None, False), present={"dpkg"})
    assert C.package_origin(_file()).state == "unverifiable"


def test_owned_but_no_verifier_keeps_the_package(monkeypatch):
    # a pacman/apk host: package_owning named the owner, but BOB has no offline
    # file verifier for it in v1 — the package stays named, the state is honest.
    _env(monkeypatch, owner=FileOwner("openssh", True), present=set())
    o = C.package_origin(_file())
    assert (o.manager, o.package, o.state) == ("", "openssh", "unverifiable")


def test_drift_reads_only_the_checksum_column():
    # column 3 is the md5 flag; a mismatch elsewhere (size, mtime) is not drift.
    assert C._drift_state(f"S.?....T.  c {_PATH}\n", _PATH) == "pristine"
    assert C._drift_state(f"..5......  c {_PATH}\n", _PATH) == "drifted"


def test_drift_ignores_other_files_in_the_package():
    # rpm -Vf lists every changed file of the owning package; only ours counts.
    out = f"S.5....T.  c /etc/ssh/ssh_config\n..5......  c {_PATH}\n"
    assert C._drift_state(out, _PATH) == "drifted"
    out = "S.5....T.  c /etc/ssh/ssh_config\n"       # a sibling drifted, not ours
    assert C._drift_state(out, _PATH) == "pristine"
