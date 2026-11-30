"""v0.45.1 (B-067) — a journal whose group changes can still be written.

Measured on a real Alpine 3.24 (ext4), with 0.45.0: the journals are
append-only, and the kernel refuses to change the group of such a file. Once a
team and its group were made on a host that had journals, nothing could be
written to them any more, the journal ``--fix --apply`` requires included; and
the journal left open kept its lock, so the next write of the same process
waited for it without end. The attribute and the kernel's refusal are seams
here: an ordinary account can set neither.
"""

from __future__ import annotations

import fcntl
import os
from types import SimpleNamespace

import pytest

from bob import fix_journal as FJ, journals as J


@pytest.fixture
def kernel(monkeypatch):
    """The kernel as measured: no change of group while append-only."""
    state = {"append_only": True, "done": [], "fails_anyway": False}

    def fchown(fd, uid, gid):
        if state["append_only"] or state["fails_anyway"]:
            state["done"].append("refused")
            raise PermissionError(1, "Operation not permitted")
        state["done"].append(("group", gid))
    monkeypatch.setattr(FJ, "_group_id", lambda: 900)
    monkeypatch.setattr(FJ, "_append_only", lambda fd: state["append_only"])
    monkeypatch.setattr(FJ, "_clear_append_only", lambda fd: (state["done"].append("off"), state.update(append_only=False)))
    monkeypatch.setattr(FJ, "_set_append_only", lambda fd: (state["done"].append("on"), state.update(append_only=True)))
    monkeypatch.setattr(FJ.os, "fchown", fchown)
    return state


def _regroup():
    FJ._regroup(7, SimpleNamespace(st_uid=FJ._JOURNAL_UID, st_gid=4))


def test_the_attribute_is_lifted_for_the_change_and_put_back(kernel):
    _regroup()
    assert kernel["done"] == ["refused", "off", ("group", 900), "on"] and kernel["append_only"]


def test_it_is_put_back_when_the_change_fails_again(kernel):
    kernel["fails_anyway"] = True
    with pytest.raises(PermissionError):
        _regroup()
    assert kernel["done"][-1] == "on" and kernel["append_only"]


def test_another_refusal_lifts_nothing(kernel, monkeypatch):
    monkeypatch.setattr(FJ, "_append_only", lambda fd: False)
    with pytest.raises(PermissionError):
        _regroup()
    assert kernel["done"] == ["refused"]


def test_a_file_system_without_the_attribute_reads_as_not_append_only(monkeypatch):
    def refused(fd):
        raise OSError(25, "Inappropriate ioctl for device")
    monkeypatch.setattr(FJ, "_flags", refused)
    assert FJ._append_only(0) is False


def test_an_attribute_that_cannot_be_put_back_is_written_in_the_journal(monkeypatch):
    """After the external review: the write goes on, and its own line says the
    journal was not append-only (the next line says when it is again)."""
    J.append("admin", "config", op="ignore", value="ssh.x")
    with monkeypatch.context() as m:
        m.setattr(FJ, "_set_append_only", lambda fd: False)
        J.append("admin", "config", op="ignore", value="ssh.y")
    monkeypatch.setattr(FJ, "_set_append_only", lambda fd: True)
    J.append("admin", "config", op="ignore", value="ssh.z")
    journal = J.load("admin")
    assert journal.intact and [e.data["append_only"] for e in journal.events][1:] == [False, True]


def test_every_write_puts_the_attribute_on_whatever_its_state(monkeypatch):
    """An interruption between taking it off and putting it back (power, kill)
    is made good by the next write (measured on a real Alpine too)."""
    asked = []
    monkeypatch.setattr(FJ, "_set_append_only", lambda fd: asked.append(os.readlink(f"/proc/self/fd/{fd}")) or True)
    J.append("admin", "config", op="ignore", value="ssh.x")
    J.append("admin", "config", op="ignore", value="ssh.y")
    assert len(asked) >= 2 and all(a.endswith("admin.journal") for a in asked)


def _open_files():
    return sorted(os.readlink(f"/proc/self/fd/{n}") for n in os.listdir("/proc/self/fd")
                  if os.path.islink(f"/proc/self/fd/{n}") and str(FJ.DIR) in os.readlink(f"/proc/self/fd/{n}"))


@pytest.mark.parametrize("case", ["the journal's group", "the folder's group", "not a regular journal", "another owner's"])
def test_a_refused_write_gives_back_the_lock_and_every_file(monkeypatch, case):
    """Through the real opening. Left open, the journal kept its lock: the next
    write waited for it without end (tried here without waiting)."""
    import stat
    J.append("admin", "config", op="ignore", value="ssh.x")
    path = J.path("admin")
    real_regroup = FJ._regroup

    def regroup(fd, st):
        if stat.S_ISDIR(st.st_mode) == (case == "the folder's group"):
            raise PermissionError(1, "Operation not permitted")
    with monkeypatch.context() as m:
        if case.endswith("group"):
            m.setattr(FJ, "_regroup", regroup)
        elif case == "another owner's":
            real = os.fstat
            m.setattr(FJ.os, "fstat", lambda fd: (lambda s: s if stat.S_ISDIR(s.st_mode) else SimpleNamespace(
                st_uid=s.st_uid + 1, st_gid=s.st_gid, st_mode=s.st_mode, st_size=s.st_size, st_nlink=s.st_nlink,
                st_ino=s.st_ino, st_dev=s.st_dev))(real(fd)))
        else:
            os.link(path, path.with_name("second-name"))
        with pytest.raises((PermissionError, FJ.FixJournalError)):
            J.append("admin", "config", op="ignore", value="ssh.y")
    assert _open_files() == []
    with open(path) as fh:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)        # raises if the lock was kept
    assert FJ._regroup is real_regroup
    if case == "not a regular journal":
        os.unlink(path.with_name("second-name"))
    J.append("admin", "config", op="ignore", value="ssh.z")
    journal = J.load("admin")
    assert journal.intact and [e.data["value"] for e in journal.events] == ["ssh.x", "ssh.z"]
