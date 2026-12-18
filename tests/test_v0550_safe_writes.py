"""v0.55.0 — B-108: low-level writes finish, keep security attributes, and do not overwrite a concurrent change.

From an external review of 0.54.0 (G-01, G-06): several paths wrote with a
single ``os.write`` and ignored its return — a short write would drop the tail
in silence — and installing a system file swallowed a failure to put back its
SELinux context or ACL. And (G-02): the compare and the replacement are two
steps; a file replaced in between was overwritten.

``write_all`` loops until every byte is written; ``_install`` fails before the
rename when a present xattr cannot be restored, and when the file was replaced
(a new inode) since the edit began.
"""

from __future__ import annotations

import errno
import os

import pytest

from bob import _atomic
from bob import config_files as CF


# --- write_all --------------------------------------------------------------------------------------

def test_write_all_loops_until_every_byte_is_written(monkeypatch):
    seen = bytearray()
    counts = []

    def short_write(fd, data):
        data = bytes(data)
        n = min(3, len(data))        # the kernel wrote only part
        seen.extend(data[:n])
        counts.append(n)
        return n
    monkeypatch.setattr(_atomic.os, "write", short_write)
    _atomic.write_all(7, b"abcdefgh")
    assert bytes(seen) == b"abcdefgh"
    assert len(counts) > 1           # it took more than one write


def test_write_all_raises_when_no_byte_is_written(monkeypatch):
    monkeypatch.setattr(_atomic.os, "write", lambda fd, data: 0)
    with pytest.raises(OSError):
        _atomic.write_all(7, b"x")


def test_a_real_short_write_still_installs_the_whole_file(tmp_path, monkeypatch):
    """Through the real _install, a kernel that writes 4 bytes at a time."""
    target = tmp_path / "f"
    target.write_bytes(b"old\n")
    before = os.stat(target)
    real_write = os.write

    def chunked(fd, data):
        return real_write(fd, bytes(data)[:4])
    monkeypatch.setattr(_atomic.os, "write", chunked)   # write_all lives in bob._atomic
    CF._install(target, b"a brand new and longer content\n", before)
    assert target.read_bytes() == b"a brand new and longer content\n"


# --- xattr fail-closed ------------------------------------------------------------------------------

def _present_selinux(monkeypatch):
    """security.selinux present, the ACL absent."""
    def getx(path, name, follow_symlinks=True):
        if name == "security.selinux":
            return b"unconfined_u:object_r:etc_t:s0"
        raise OSError(errno.ENODATA, "no data")
    monkeypatch.setattr(CF.os, "getxattr", getx)


def test_a_present_xattr_that_cannot_be_restored_stops_the_install(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.write_bytes(b"orig\n")
    before = os.stat(target)
    _present_selinux(monkeypatch)
    monkeypatch.setattr(CF.os, "setxattr", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EPERM, "nope")))
    with pytest.raises(OSError):
        CF._install(target, b"new\n", before)
    assert target.read_bytes() == b"orig\n"                 # nothing installed
    assert [n for n in os.listdir(tmp_path) if n.startswith(".f.bob-")] == []   # no tmp left


def test_an_absent_xattr_is_not_an_error(tmp_path, monkeypatch):
    target = tmp_path / "f"
    target.write_bytes(b"orig\n")
    before = os.stat(target)
    monkeypatch.setattr(CF.os, "getxattr",
                        lambda *a, **k: (_ for _ in ()).throw(OSError(errno.ENODATA, "none")))
    called = []
    monkeypatch.setattr(CF.os, "setxattr", lambda *a, **k: called.append(a))
    CF._install(target, b"new\n", before)
    assert target.read_bytes() == b"new\n" and called == []  # written, nothing to restore


# --- the concurrent-replacement window --------------------------------------------------------------

def test_a_file_replaced_during_the_edit_is_not_overwritten(tmp_path):
    target = tmp_path / "f"
    target.write_bytes(b"orig\n")
    before = os.stat(target)
    # another root process replaces it (tmp + rename → a new inode):
    other = tmp_path / "f.theirs"
    other.write_bytes(b"theirs\n")
    os.replace(other, target)
    assert os.stat(target).st_ino != before.st_ino
    with pytest.raises(OSError):
        CF._install(target, b"mine\n", before)
    assert target.read_bytes() == b"theirs\n"                # their change kept


def test_an_unchanged_file_is_installed(tmp_path):
    target = tmp_path / "f"
    target.write_bytes(b"orig\n")
    before = os.stat(target)
    CF._install(target, b"mine\n", before)
    assert target.read_bytes() == b"mine\n"
