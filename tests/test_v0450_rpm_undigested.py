"""v0.45.0 — B-046, the rpm half: files ``rpm -V`` does not compare, said.

0.43.0 counted, on Debian, the packaged files with no recorded digest —
neither debsums nor ``dpkg --verify`` compares them. The rpm equivalent,
measured in containers on 28 November 2026: Fedora 44 (rpm 6.0.2) records a
digest for every regular file, but three files are excluded from the content
check by their package (``%verify(not md5)``: glibc's gconv-modules.cache,
authselect-libs' checksum, libdnf5's system-repo.lock); one of them changed in
content and size, mtime kept — ``rpm -V`` silent, while a covered witness
(/usr/bin/ls) showed ``S.5......``. Leap 16.0 (rpm 4.20.1): none.
"""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest

from bob import i18n
from bob.checks import package_integrity as P

_REG = stat.S_IFREG | 0o644
_DIR = stat.S_IFDIR | 0o755
_ALL = 0xFFFFFFFF            # every verify flag, the digest's included
_NOT_MD5 = 0xFFFFFFDC        # measured on glibc's gconv-modules.cache


def _line(name, path, mode=_REG, flags=0, vflags=_ALL, digest="ab" * 32):
    return "\t".join((name, str(mode), str(flags), str(vflags), digest, path))


def _regular(path):
    return SimpleNamespace(st_mode=_REG)


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


# --- what is counted ------------------------------------------------------------------

def test_a_file_its_package_excludes_from_the_digest_check_is_counted():
    out = _line("glibc", "/usr/lib64/gconv/gconv-modules.cache", vflags=_NOT_MD5)
    assert P._parse_rpm_undigested(out, lstat=_regular) == {"glibc": 1}


def test_a_file_with_no_recorded_digest_is_counted():
    out = _line("local-tool", "/usr/bin/local-tool", digest="")
    assert P._parse_rpm_undigested(out, lstat=_regular) == {"local-tool": 1}


def test_a_compared_file_is_not():
    out = _line("coreutils", "/usr/bin/ls")
    assert P._parse_rpm_undigested(out, lstat=_regular) == {}


@pytest.mark.parametrize("line", [
    _line("p", "/usr/share/p.conf", flags=P._RPMFILE_CONFIG, digest=""),      # config
    _line("p", "/var/lib/p/state", flags=P._RPMFILE_GHOST, digest=""),        # ghost
    _line("p", "/etc/p/rules", digest=""),                                     # /etc
    _line("p", "/usr/share/p", mode=_DIR, digest=""),                          # a directory
])
def test_what_the_comparison_leaves_out_is_left_out_here(line):
    assert P._parse_rpm_undigested(line, lstat=_regular) == {}


def test_a_package_that_placed_no_file_is_skipped():
    assert P._parse_rpm_undigested("gpg-pubkey\t(none)\t(none)\t(none)\t(none)\t(none)", lstat=_regular) == {}


def test_a_file_gone_from_disk_is_not_counted():
    def gone(path):
        raise FileNotFoundError(path)
    assert P._parse_rpm_undigested(_line("p", "/usr/bin/p", digest=""), lstat=gone) == {}


def test_what_is_no_longer_a_regular_file_on_disk_is_not_counted():
    out = _line("p", "/usr/bin/p", digest="")
    assert P._parse_rpm_undigested(out, lstat=lambda p: SimpleNamespace(st_mode=_DIR)) == {}


def test_counts_add_up_per_package():
    out = "\n".join((_line("a", "/usr/a1", digest=""), _line("a", "/usr/a2", vflags=_NOT_MD5),
                     _line("b", "/usr/b1", vflags=_NOT_MD5), _line("b", "/usr/b2")))
    assert P._parse_rpm_undigested(out, lstat=_regular) == {"a": 2, "b": 1}


def test_only_lstat_touches_the_listed_paths(tmp_path):
    """Nothing is opened: a FIFO listed by a package is looked at, not read."""
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    assert P._parse_rpm_undigested(_line("p", str(fifo), digest="")) == {}


# --- rpm's database, read or not ------------------------------------------------------

def test_rpm_is_asked_for_every_files_flags_and_digest(monkeypatch):
    seen = []
    monkeypatch.setattr(P, "_run_capped", lambda args: seen.append(args) or ("", True, False, True))
    assert P._rpm_undigested() == {}
    (args,) = seen
    assert args[:3] == ("rpm", "-qa", "--qf") and "%{FILEVERIFYFLAGS}" in args[3] and "%{=NAME}" in args[3]


@pytest.mark.parametrize("ran", [("", False, False, True), ("", False, True, True)])
def test_a_database_not_read_is_not_counted_never_none(monkeypatch, ran):
    monkeypatch.setattr(P, "_run_capped", lambda args: ran)
    assert P._rpm_undigested() is None


@pytest.mark.parametrize("manager", ["dnf", "zypper"])
def test_an_rpm_host_counts_them(monkeypatch, manager):
    monkeypatch.setattr(P, "detect_install_manager", lambda: manager)
    monkeypatch.setattr(P, "_command_exists", lambda tool: True)
    monkeypatch.setattr(P, "_run_capped", lambda args: ("", True, False, True))
    monkeypatch.setattr(P, "_rpm_undigested", lambda: {"glibc": 1})
    snap = P.PackageIntegritySnapshot.from_system()
    assert snap.tool == "rpm" and snap.undigested_checked and snap.undigested == {"glibc": 1}


# --- what is said ---------------------------------------------------------------------

def _snap(undigested):
    return P.PackageIntegritySnapshot(manager="dnf", tool="rpm", tool_available=True, ran=True,
                                      undigested_checked=True, undigested=undigested)


def _finding(result, key):
    return next(f for f in result.findings if f.key == key)


def test_rpms_own_words():
    f = _finding(P.check_package_integrity(_snap({"glibc": 1, "libdnf5": 1}), i18n.t),
                 "package_integrity.no_digest")
    assert f.message.startswith("2 packaged file(s) in 2 package(s) are not checked against a content digest by rpm -V")
    assert "glibc (1), libdnf5 (1)" in f.message
    assert "%verify(not md5)" in f.detail and "debsums" not in f.detail + f.message
    assert f.level.name == "INFO"


def test_rpms_database_not_read_is_said_in_rpms_words():
    f = _finding(P.check_package_integrity(_snap(None), i18n.t), "package_integrity.no_digest_not_counted")
    assert "rpm's database" in f.message and "dpkg" not in f.message


def test_none_says_nothing_more():
    keys = {f.key for f in P.check_package_integrity(_snap({}), i18n.t).findings}
    assert not keys & {"package_integrity.no_digest", "package_integrity.no_digest_not_counted"}


def test_debian_keeps_its_words():
    snap = P.PackageIntegritySnapshot(manager="apt", tool="debsums", tool_available=True, ran=True,
                                      undigested_checked=True, undigested={"aspell-en": 23})
    f = _finding(P.check_package_integrity(snap, i18n.t), "package_integrity.no_digest")
    assert "have no recorded digest" in f.message and "debsums" in f.detail


def test_french():
    i18n.init("fr")
    f = _finding(P.check_package_integrity(_snap({"glibc": 1}), i18n.t), "package_integrity.no_digest")
    assert "ne sont pas vérifiés par rpm -V sur une empreinte" in f.message and "%verify(not md5)" in f.detail
