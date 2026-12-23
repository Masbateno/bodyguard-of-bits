"""v0.59.0 (B-125, lot 2) — the offline pristine copy of a managed file.

``config_files.pristine_copy(f, origin)`` finds, without the network, the bytes
the owning package shipped: a vendor copy on disk (systemd factory tree, then
``/usr/etc``), else the .deb apt still has cached, else an honest "no offline
source". No test reads the host — the disk reads, the cache listing and the
``dpkg-deb`` pipe are all seamed; the tar parsing itself is real.
"""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from bob import config_files as C

_PATH = "/etc/ssh/sshd_config"
_SHIPPED = b"# shipped by the package\nPermitRootLogin prohibit-password\n"


def _origin(manager="dpkg", package="openssh-server"):
    return C.PackageOrigin(manager, package, "drifted")


def _file():
    return C.File("ssh", Path(_PATH), "system", "ssh")


def _deb(member, content):
    """A .deb data tarball (what ``dpkg-deb --fsys-tarfile`` writes) carrying
    one file, built for real so ``pristine_copy`` parses a genuine tar."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        info = tarfile.TarInfo(member)
        info.size = len(content)
        tar.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _no_disk(monkeypatch):
    """No vendor copy on disk: every candidate read fails."""
    def read(path):
        raise OSError(2, "no such file")
    monkeypatch.setattr(C, "_read", read)


def test_the_factory_tree_is_preferred(monkeypatch):
    def read(path):
        if str(path) == "/usr/share/factory/etc/ssh/sshd_config":
            return _SHIPPED
        raise OSError(2, "no such file")
    monkeypatch.setattr(C, "_read", read)
    copy = C.pristine_copy(_file(), _origin())
    assert (copy.data, copy.source) == (_SHIPPED, "factory")


def test_usr_etc_is_used_when_there_is_no_factory_copy(monkeypatch):
    def read(path):
        if str(path) == "/usr/etc/ssh/sshd_config":
            return _SHIPPED
        raise OSError(2, "no such file")
    monkeypatch.setattr(C, "_read", read)
    copy = C.pristine_copy(_file(), _origin())
    assert (copy.data, copy.source) == (_SHIPPED, "usr-etc")


def test_the_cached_deb_is_the_next_source(monkeypatch):
    _no_disk(monkeypatch)
    monkeypatch.setattr(C, "_cached_debs", lambda pkg: ["/var/cache/apt/archives/openssh-server_1_amd64.deb"])
    monkeypatch.setattr(C, "_run_bytes", lambda argv, **kw: (0, _deb("./etc/ssh/sshd_config", _SHIPPED)))
    copy = C.pristine_copy(_file(), _origin())
    assert copy.data == _SHIPPED
    assert copy.source == "deb-cache"
    assert copy.detail.endswith("openssh-server_1_amd64.deb")


def test_the_newest_cached_version_is_tried_first(monkeypatch):
    _no_disk(monkeypatch)
    debs = ["/var/cache/apt/archives/openssh-server_1_amd64.deb",
            "/var/cache/apt/archives/openssh-server_2_amd64.deb"]
    monkeypatch.setattr(C, "_cached_debs", lambda pkg: debs)
    bodies = {debs[0]: _deb("./etc/ssh/sshd_config", b"old\n"),
              debs[1]: _deb("./etc/ssh/sshd_config", b"new\n")}
    monkeypatch.setattr(C, "_run_bytes", lambda argv, **kw: (0, bodies[argv[-1]]))
    assert C.pristine_copy(_file(), _origin()).data == b"new\n"


def test_a_deb_that_does_not_carry_the_file_is_skipped(monkeypatch):
    _no_disk(monkeypatch)
    monkeypatch.setattr(C, "_cached_debs", lambda pkg: ["/var/cache/apt/archives/openssh-server_1_amd64.deb"])
    monkeypatch.setattr(C, "_run_bytes", lambda argv, **kw: (0, _deb("./etc/ssh/ssh_config", b"sibling\n")))
    copy = C.pristine_copy(_file(), _origin())
    assert copy.data is None and copy.detail == "no offline source"


def test_nothing_offline_is_honest(monkeypatch):
    _no_disk(monkeypatch)
    monkeypatch.setattr(C, "_cached_debs", lambda pkg: [])
    copy = C.pristine_copy(_file(), _origin())
    assert (copy.data, copy.source, copy.detail) == (None, "", "no offline source")


def test_an_rpm_host_does_not_reach_the_deb_cache(monkeypatch):
    _no_disk(monkeypatch)
    # if it wrongly tried the cache this would raise (no _cached_debs seam set
    # to anything meaningful); the point is it must not get there.
    monkeypatch.setattr(C, "_cached_debs", lambda pkg: (_ for _ in ()).throw(AssertionError("reached deb cache")))
    copy = C.pristine_copy(_file(), _origin(manager="rpm", package="openssh-server"))
    assert copy.data is None and copy.detail == "no offline source"


def test_a_non_etc_file_has_no_vendor_candidate():
    assert C._factory_candidates("/usr/etc/ssh/sshd_config") == []
    cands = C._factory_candidates("/etc/ssh/sshd_config")
    assert [s for _, s in cands] == ["factory", "usr-etc"]


def test_tar_member_matches_whatever_prefix_the_archive_uses():
    for member in ("./etc/ssh/sshd_config", "etc/ssh/sshd_config", "/etc/ssh/sshd_config"):
        with tarfile.open(fileobj=io.BytesIO(_deb(member, _SHIPPED))) as tar:
            assert C._tar_member(tar, _PATH) is not None
