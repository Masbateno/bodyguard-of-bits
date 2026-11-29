"""v0.45.0 — B-055 step 3: ``--fix --apply`` as the calling account.

Decided with the user (28 November 2026): each command goes through the
person's own sudo (its rules decide, sudo logs); the journal of fixes, root's,
is written by the root collector on the child's request, each field checked,
who acts read by root itself; a sysctl fix, made by BOB, only for an account
whose sudo rules give it everything.

Measured on the real Fedora 44 (sudo 1.9.17p2, 28 November 2026): after
``sudo -v`` in the foreground, ``sudo -n`` works in the same session, in a
process group of its own — not in a new session (``a password is required``);
SIGTERM to that group is relayed by sudo to the command: nothing left.
"""

from __future__ import annotations

import pytest

from bob import _collector as C
from bob import fixes, i18n


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


@pytest.fixture
def child(monkeypatch):
    monkeypatch.setattr(C, "_IN_CHILD", True)


# --- the commands ---------------------------------------------------------------------------

def test_a_sudo_command_runs_non_interactively(monkeypatch):
    assert fixes._through_privilege(["sudo", "apt-get", "upgrade"]) == ["sudo", "-n", "apt-get", "upgrade"]
    assert fixes._through_privilege(["sudo", "-n", "ufw", "enable"]) == ["sudo", "-n", "ufw", "enable"]


def test_a_command_without_the_prefix_gets_the_hosts(monkeypatch):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    assert fixes._through_privilege(["ufw", "enable"]) == ["sudo", "-n", "--", "ufw", "enable"]


def test_doas_gets_no_dash_n(monkeypatch):
    """Measured on the real Alpine (doas 6.8.2): doas -n refused after a
    successful doas, everywhere — doas asks for each command."""
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    assert fixes._through_privilege(["ufw", "enable"]) == ["doas", "--", "ufw", "enable"]
    assert fixes._through_privilege(["doas", "apk", "upgrade"]) == ["doas", "apk", "upgrade"]


def test_in_the_child_doas_runs_in_bobs_foreground_group(child, monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        pid = 1

        def __init__(self, argv, **kw):
            seen.update(kw)

        def communicate(self, timeout=None):
            return b"", b""
    monkeypatch.setattr(fixes.subprocess, "Popen", _Proc)
    fixes._run_fix_command(["doas", "apk", "upgrade"], 5)
    assert "process_group" not in seen and "start_new_session" not in seen


def test_with_doas_the_limit_is_said_and_nothing_asked_up_front(monkeypatch, capsys):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    monkeypatch.setattr(fixes.subprocess, "run", lambda *a, **k: pytest.fail("asked up front"))
    fixes._authenticate(i18n.t)
    assert "cannot be stopped by BOB" in capsys.readouterr().out


def test_in_the_child_a_command_keeps_the_session_in_a_group_of_its_own(child, monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        pid = 1

        def __init__(self, argv, **kw):
            seen.update(kw)

        def communicate(self, timeout=None):
            return b"", b""
    monkeypatch.setattr(fixes.subprocess, "Popen", _Proc)
    fixes._run_fix_command(["sudo", "-n", "true"], 5)
    assert seen.get("process_group") == 0 and "start_new_session" not in seen


def test_as_root_a_command_still_gets_a_session_of_its_own(monkeypatch):
    seen = {}

    class _Proc:
        returncode = 0
        pid = 1

        def __init__(self, argv, **kw):
            seen.update(kw)

        def communicate(self, timeout=None):
            return b"", b""
    monkeypatch.setattr(fixes.subprocess, "Popen", _Proc)
    fixes._run_fix_command(["true"], 5)
    assert seen.get("start_new_session") is True


def test_the_password_is_asked_once_in_the_foreground(monkeypatch):
    runs = []
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    monkeypatch.setattr(fixes.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(fixes.subprocess, "run", lambda argv, **kw: runs.append((argv, kw)))
    fixes._authenticate(i18n.t)
    assert runs == [(["sudo", "-v"], {})]


def test_without_a_terminal_nothing_is_asked(monkeypatch):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    monkeypatch.setattr(fixes.sys.stdin, "isatty", lambda: False)
    monkeypatch.setattr(fixes.subprocess, "run", lambda *a, **k: pytest.fail("asked"))
    fixes._authenticate(i18n.t)


# --- the sysctl fixes ----------------------------------------------------------------------

def test_a_sysctl_fix_runs_only_for_a_full_sudo(monkeypatch):
    from bob import sysinfo, team
    monkeypatch.setattr(sysinfo, "invoking_user_name", lambda: "alice")
    monkeypatch.setattr(fixes, "_apply_native", lambda action: ("ok", 0, b""))
    monkeypatch.setattr(team, "full_sudo", lambda account: True)
    assert fixes.apply_native_for_caller({"kind": "sysctl", "param": "kernel.kptr_restrict=2"}) == ("ok", 0, b"")


@pytest.mark.parametrize("full", [False, None])
def test_only_bob_or_rules_unread_is_refused(monkeypatch, full):
    from bob import sysinfo, team
    monkeypatch.setattr(sysinfo, "invoking_user_name", lambda: "alice")
    monkeypatch.setattr(fixes, "_apply_native", lambda action: pytest.fail("the kernel was changed"))
    monkeypatch.setattr(team, "full_sudo", lambda account: full)
    status, rc, err = fixes.apply_native_for_caller({"kind": "sysctl", "param": "kernel.kptr_restrict=2"})
    assert status == "failed" and b"may not run anything as root" in err


# --- the closed writes ---------------------------------------------------------------------

@pytest.mark.parametrize("op, kwargs", [
    ("fix_journal.start", {"finding": "x", "message": "m", "command": "c", "how": "rm -rf /"}),
    ("fix_journal.start", {"finding": "x", "message": "m", "command": "c" * 5000, "how": "shell"}),
    ("fix_journal.start", {"finding": "x", "message": "m", "command": "c", "how": "shell", "by": "root"}),
    ("fix_journal.finish", {"entry_id": "a", "status": "applied", "rc": 0, "error": "", "seconds": 1}),
    ("team_journal.append", {"kind": "team", "op": "init"}),
    ("team_journal.append", {"kind": "attempt", "outcome": "allowed"}),
    ("fixes.apply_native", {"action": {"kind": "shell", "cmd": "id"}}),
    ("fixes.apply_native", {"action": {"kind": "sysctl", "param": "kernel.x=1", "conf": "/etc/shadow"}}),
    ("fixes.apply_native", {"action": {"kind": "sysctl", "param": "x; id"}}),
])
def test_a_write_the_child_may_not_ask_for_is_refused(op, kwargs):
    assert C.answer(op, kwargs)[:2] == ("err", "Refused")


def test_who_acts_is_never_sent():
    for op in ("fix_journal.start", "fix_journal.finish", "team_journal.append"):
        assert not {"by", "who", "login", "uid"} & set(C.registry()[op].kwargs)


class _Recorder:
    def __init__(self):
        self.calls = []

    def call(self, op, kwargs):
        self.calls.append((op, kwargs))
        return "abc123"


def test_the_team_journals_data_travel_under_their_own_names(monkeypatch):
    from bob import team_journal as TJ
    monkeypatch.setattr(TJ, "append", TJ.append)
    rec = _Recorder()
    proxy = C._proxy(rec, "team_journal.append", C.registry()["team_journal.append"])
    proxy("attempt", action="audit", outcome="refused")
    assert rec.calls == [("team_journal.append", {"kind": "attempt", "action": "audit", "outcome": "refused"})]


def test_a_commands_stderr_travels_as_text():
    rec = _Recorder()
    proxy = C._proxy(rec, "fix_journal.finish", C.registry()["fix_journal.finish"])
    proxy("abc", status="failed", rc=1, error=b"sudo: a password is required", seconds=0.1)
    assert rec.calls[0][1]["error"] == "sudo: a password is required"


def test_a_boot_file_under_etc_that_wins_is_a_target(monkeypatch, tmp_path):
    """durable_sysctl_conf may persist to the real path of an /etc boot file
    (measured on Mint: 99-sysctl.conf is a link to /etc/sysctl.conf)."""
    from bob.checks import _run
    monkeypatch.setattr(_run, "read_sysctl_boot_files",
                        lambda: [("99-sysctl.conf", "/etc/sysctl.d/99-sysctl.conf", {})])
    monkeypatch.setattr(C.os.path, "realpath", lambda p: "/etc/sysctl.conf" if p.endswith("99-sysctl.conf") else p)
    assert C._sysctl_target("/etc/sysctl.conf")
    assert C._sysctl_target("/etc/sysctl.d/99-hardening.conf")
    assert not C._sysctl_target("/etc/passwd")
    assert not C._sysctl_target("/etc/sysctl.d/../shadow.conf")


@pytest.mark.parametrize("empty", [None, {}, ""])
def test_a_command_written_as_a_command_has_no_action_and_is_accepted(empty, monkeypatch):
    """Found on the real Fedora: ``dnf upgrade`` carried an empty action, was
    refused, and BOB stopped."""
    from bob import fix_journal
    monkeypatch.setattr(fix_journal, "start", lambda **kw: "id1")
    assert C.answer("fix_journal.start", {"finding": "x", "message": "m", "command": "sudo dnf upgrade",
                                          "how": "shell", "action": empty}) == ("ok", "id1")


def test_a_refusal_is_an_oserror_the_journal_handlers_catch():
    """Found on the real Fedora: raised as a plain Exception, a refusal stopped
    --fix --apply with "Fatal error" instead of being said."""
    err = C.CollectionFailed("Refused", "fix_journal.start: argument 'x' refused")
    assert isinstance(err, OSError) and "argument 'x' refused" in err.strerror


def test_the_refusal_names_the_hosts_tool(monkeypatch):
    """Measured on the real Alpine: the refusal said "its sudo rules" on a doas host."""
    from bob import sysinfo, team
    monkeypatch.setattr(sysinfo, "invoking_user_name", lambda: "bfb")
    monkeypatch.setattr(team, "full_sudo", lambda account: False)
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    _status, _rc, err = fixes.apply_native_for_caller({"kind": "sysctl", "param": "fs.protected_fifos=2"})
    assert b"its doas rules" in err
