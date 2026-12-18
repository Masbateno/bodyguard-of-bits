"""v0.55.0 — B-105: a process giving up root is never traceable by the account it becomes.

Found by an external review of 0.54.0 (18 December 2026), confirmed in the
code: the split's child gave up root (``setresuid`` to the calling account),
then cleared its dumpable flag — between the two, under
``fs.suid_dumpable=1``, that account could attach to it (measured in 0.54.0,
B-103: the account attached from the shell that ran sudo, ptrace_scope=1).
Clearing the flag first does not hold: the kernel sets it back to
``fs.suid_dumpable`` when the effective uid changes.

The drop now keeps the saved uid 0 while the flag is cleared — the kernel lets
an account trace a process only when its real, effective AND saved uids are
the account's — then gives the saved uid up, the effective one unchanged (the
flag is kept), and reads the flag again. Same for the notepads' fork of root.

The ids are not changed here (the suite is not root): the calls are recorded.
Measured on the Mint, as root, under fs.suid_dumpable=1:
``~/.cache/bob-fieldtest/b105/``.
"""

from __future__ import annotations

import pytest

from bob import _collector as C


class _Exited(BaseException):
    """os._exit, caught: BaseException, as the code catches OSError and Exception."""


@pytest.fixture
def recorded(monkeypatch):
    """os's id calls and the two flag calls, in the order made."""
    calls: list = []
    state = {"uid": (0, 0, 0), "gid": (0, 0, 0), "dumpable": 1}

    def setresuid(*ids):
        calls.append(("uid", ids))
        if ids[1] != state["uid"][1]:
            # The kernel: a changed effective uid sets the flag back to
            # fs.suid_dumpable — 1 on the host measured.
            state["dumpable"] = 1
        state["uid"] = ids

    def setresgid(*ids):
        calls.append(("gid", ids))
        state["gid"] = ids

    def undumpable():
        calls.append(("flag", 0))
        state["dumpable"] = 0

    def dumpable():
        calls.append(("read", state["dumpable"]))
        return state["dumpable"]

    monkeypatch.setattr(C.os, "setgroups", lambda g: calls.append(("groups", tuple(g))))
    monkeypatch.setattr(C.os, "setresgid", setresgid)
    monkeypatch.setattr(C.os, "setresuid", setresuid)
    monkeypatch.setattr(C.os, "getresuid", lambda: state["uid"])
    monkeypatch.setattr(C.os, "getresgid", lambda: state["gid"])
    monkeypatch.setattr(C, "_undumpable", undumpable)
    monkeypatch.setattr(C, "_dumpable", dumpable)
    _no_account(monkeypatch)
    return calls, state


def _no_account(monkeypatch):
    """The drop then sets HOME/USER from the account database: not the host's."""
    def unknown(_uid):
        raise KeyError(_uid)
    monkeypatch.setattr("pwd.getpwuid", unknown)


def test_the_saved_uid_stays_root_while_the_flag_is_cleared(recorded):
    calls, _state = recorded
    C.become(1003, 1003, [1003, 10])
    assert calls == [("groups", (1003, 10)), ("gid", (1003, 1003, 1003)),
                     ("uid", (1003, 1003, 0)),        # not yet traceable: the saved uid is root's
                     ("flag", 0),                       # cleared while so
                     ("uid", (1003, 1003, 1003)),     # effective uid unchanged: the flag kept
                     ("read", 0)]                       # and read again


def test_the_flag_is_never_cleared_after_the_account_owns_every_uid(recorded):
    calls, _state = recorded
    C.become(1003, 1003, [1003])
    flag = calls.index(("flag", 0))
    every = calls.index(("uid", (1003, 1003, 1003)))
    assert flag < every


def test_a_flag_set_again_stops_the_drop(recorded, monkeypatch):
    calls, state = recorded
    monkeypatch.setattr(C, "_dumpable", lambda: 1)          # the kernel set it back
    with pytest.raises(OSError, match="traceable"):
        C.become(1003, 1003, [1003])


def test_a_refused_flag_stops_the_drop_before_the_saved_uid_is_given_up(recorded, monkeypatch):
    calls, _state = recorded

    def refused():
        raise OSError(1, "prctl(PR_SET_DUMPABLE, 0): refused")
    monkeypatch.setattr(C, "_undumpable", refused)
    with pytest.raises(OSError):
        C.become(1003, 1003, [1003])
    assert ("uid", (1003, 1003, 1003)) not in calls


def test_the_split_s_child_drops_through_become(recorded):
    calls, _state = recorded
    C._drop((1003, 1003, [1003]))
    assert ("uid", (1003, 1003, 0)) in calls and calls[-1] == ("read", 0)


def test_the_flag_is_read_from_the_kernel():
    """PR_GET_DUMPABLE: 1 or 0 here (a test run may already be non-dumpable), never an error."""
    assert C._dumpable() in (0, 1)


# --- the notepads' fork of root ---------------------------------------------------------------

def test_the_notepads_fork_drops_through_become(monkeypatch):
    from bob import notepads
    seen = []
    monkeypatch.setattr(C, "become", lambda uid, gid, groups: seen.append((uid, gid, list(groups))))
    _no_account(monkeypatch)
    notepads._drop((1003, 1003, [1003, 10]))
    assert seen == [(1003, 1003, [1003, 10])]


def test_the_notepads_fork_exits_when_the_drop_fails(monkeypatch):
    from bob import notepads

    def refused(*_a):
        raise OSError(0, "the process became traceable again")

    def exited(code):
        raise _Exited(code)
    monkeypatch.setattr(C, "become", refused)
    monkeypatch.setattr(notepads.os, "_exit", exited)
    with pytest.raises(_Exited) as gone:
        notepads._drop((1003, 1003, [1003]))
    assert gone.value.args == (97,)
