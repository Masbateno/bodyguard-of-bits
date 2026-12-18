"""v0.46.0 (B-055 step 4, bloc D) — --manage-config splits as the audit does.

Designed with the user (3 December 2026): under ``sudo bob``, the screen runs
as the account behind sudo or doas. Root reads the files of its own list —
never the caller's own, theirs to read and write — and writes only from an
intention: an edit root began itself (the edited text that comes back is the
one exception decided: root takes it once, for that edit, and checks it as in
0.45.1), a copy root finds by its name, a reload after a write of this session
(root's own command), a trace of what the child did to the caller's own file
(checked). The perimeter is asked by root.

The child is simulated here: the module's served functions replaced by the
real proxies, root answering through the real ``answer`` (JSON up, pickle
down) with the real functions put back while it answers.
"""

from __future__ import annotations

import base64
import json
import os
import pickle
import stat

import pytest

from bob import _collector as C
from bob import config_files as CF
from bob import i18n
from bob import journals as J
from tests.test_v0450_config_files import (  # noqa: F401 — fixtures
    _english, editor_writing, events, ran, root, ssh_main, t,
)


class _Root(C._Client):
    """Root, in this process: the real functions put back while it answers."""

    def __init__(self, real) -> None:
        self.real, self.ops = real, []

    def _exchange(self, op, kwargs):
        up = json.loads(json.dumps({"op": op, "kwargs": kwargs}))
        self.ops.append((op, up["kwargs"]))
        saved = {name: getattr(CF, name) for name in self.real}
        for name, fn in self.real.items():
            setattr(CF, name, fn)
        C._IN_CHILD = False
        try:
            return pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))
        finally:
            for name, fn in saved.items():
                setattr(CF, name, fn)
            C._IN_CHILD = True

    def names(self):
        return [op for op, _kw in self.ops]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(CF, "_PENDING", {})
    monkeypatch.setattr(CF, "_WRITTEN", set())
    # v0.55.0 (B-107) — the split always has an invoker; here a full-sudo one,
    # so the served writes (edit_begin, restore_asked) are not refused. The
    # B-107 test (test_v0550_screen_write_full_sudo.py) overrides this.
    monkeypatch.setattr("bob.sysinfo.invoking_user_name", lambda: "alice")
    monkeypatch.setattr("bob.team.full_sudo", lambda account, **k: True)


@pytest.fixture
def bash_here(root, monkeypatch, tmp_path):
    """The system's shell files in the test's /etc, the caller's home its own."""
    etc = root
    monkeypatch.setattr(CF, "_BASHRC_SYSTEM", (etc / "bash.bashrc",))
    monkeypatch.setattr(CF, "_PROFILE", etc / "profile")
    monkeypatch.setattr(CF, "_PROFILE_D", etc / "profile.d")
    monkeypatch.setattr(CF, "_BASH_LOGOUT", (etc / "bash.bash_logout",))
    home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(home))
    return home


@pytest.fixture
def child(monkeypatch, root):
    ops = {op: spec for op, spec in C.registry().items() if spec.module == "bob.config_files"}
    real = {spec.target: getattr(CF, spec.target) for spec in ops.values()}
    wire = _Root(real)
    for op, spec in ops.items():
        monkeypatch.setattr(CF, spec.target, C._proxy(wire, op, spec))
    monkeypatch.setattr(C, "_IN_CHILD", True)
    return wire


def serve(name, /, **kwargs):
    """Root's answer to a request as the child would send it (a dialog's
    controls added when the operation is one)."""
    if C.registry()[name].dialog:
        kwargs = {**kwargs, "answers": [], "lang": "en", "terminal": True}
    up = json.loads(json.dumps({"op": name, "kwargs": kwargs}))
    reply = pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))
    if reply[0] == "ok" and C.registry()[name].dialog:
        return ("ok", reply[1]["value"])
    return reply


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def system_file(text="Port 22\n"):
    main = ssh_main(CF._SSH_DIR.parent, text)
    return main, next(f for f in CF.files("ssh") if f.path == main)


# --- reading ----------------------------------------------------------------------------------------

def test_root_lists_the_files_and_reads_a_root_file(child):
    main, f = system_file()
    assert CF.read_text(f) == "Port 22\n"
    assert child.names() == ["config_files.files", "config_files.root_text"]


def test_the_callers_own_file_is_read_by_the_child(child, bash_here):
    (bash_here / ".bashrc").write_text("alias ll='ls -l'\n")
    f = CF.File("bashrc", bash_here / ".bashrc", "own", "bash", "readable", own=True)
    assert CF.read_text(f) == "alias ll='ls -l'\n" and child.ops == []


def test_root_serves_no_file_off_its_list(root, bash_here, tmp_path):
    ssh_main(root)
    other = tmp_path / "secret"
    other.write_text("x")
    (bash_here / ".bashrc").write_text("x")
    for op, kw in (("config_files.root_text", {"tool": "ssh", "path": str(other)}),
                   ("config_files.root_text", {"tool": "bashrc", "path": str(bash_here / ".bashrc")}),
                   ("config_files.edit_begin", {"tool": "ssh", "path": str(other)})):
        reply = serve(op, **kw)
        assert reply[:3] == ("raise", "bob.config_files.ConfigError", "not_listed"), (op, kw, reply)
    assert CF._PENDING == {}


# --- an edit root began -----------------------------------------------------------------------------

def test_an_edit_root_began_is_checked_and_written_by_root(child, ran, monkeypatch):
    main, f = system_file()
    os.chmod(main, 0o640)
    child.ops.clear()
    out = CF.edit(f, t, run_editor=editor_writing(b"Port 2222\n"))
    assert out.kind == "written" and main.read_text() == "Port 2222\n"
    assert stat.S_IMODE(main.stat().st_mode) == 0o640
    assert child.names() == ["config_files.edit_begin", "config_files.edit_done"]
    assert child.ops[1][1]["text"] == b64(b"Port 2222\n")
    assert CF._PENDING == {} and CF._WRITTEN == {"ssh"}
    [ev] = events()
    assert (ev["op"], ev["path"]) == ("edit", str(main))
    # the reload that follows: root's own command
    monkeypatch.setattr(CF, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    assert CF.run_reload("ssh", ["systemctl", "reload", "ssh.service"]) == (0, "")
    assert child.names()[-1] == "config_files.reload_written" and CF._WRITTEN == set()


def test_root_takes_a_text_only_for_an_edit_it_began(root, ran):
    main = ssh_main(root, "Port 22\n")
    reply = serve("config_files.edit_done", token="0" * 32, text=b64(b"PermitRootLogin yes\n"))
    assert reply[0] == "err" and "no edit begun" in reply[2]
    assert main.read_text() == "Port 22\n" and events() == []


def test_an_edit_is_taken_once(root, ran):
    main = ssh_main(root, "Port 22\n")
    begun = serve("config_files.edit_begin", tool="ssh", path=str(main))[1]
    assert base64.b64decode(begun["text"]) == b"Port 22\n"
    assert serve("config_files.edit_done", token=begun["token"], text=b64(b"Port 2\n"))[1].kind == "written"
    assert serve("config_files.edit_done", token=begun["token"], text=b64(b"Port 3\n"))[0] == "err"
    assert main.read_text() == "Port 2\n"


def test_the_perimeter_is_asked_by_root_before_the_editor(child, ran, monkeypatch):
    from bob import team
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    # v0.55.0 (B-107) — the privilege gate (full sudo) passes first; the
    # perimeter then asks a full-sudo member who is outside it (its soft guard).
    monkeypatch.setattr(team, "full_sudo", lambda account, **k: True)
    team.write(team.Declaration(master="alice", members={"dave": ["audit"]}))
    main, f = system_file()
    asked = []
    out = CF.edit(f, t, run_editor=lambda cmd: pytest.fail("the editor ran outside the perimeter"),
                  ask=lambda q: asked.append(q) or False)
    assert out.kind == "refused_team" and len(asked) == 1 and main.read_text() == "Port 22\n"
    assert CF._PENDING == {} and "config_files.edit_done" not in child.names()


def test_root_checks_the_path_before_the_editor(root, monkeypatch):
    main = ssh_main(root)
    monkeypatch.setattr(CF, "safe_path", lambda p: False)
    assert serve("config_files.edit_begin", tool="ssh", path=str(main))[2] == "unsafe_path"
    assert CF._PENDING == {}


def test_a_text_too_big_is_refused_by_root(root, ran):
    main = ssh_main(root, "Port 22\n")
    begun = serve("config_files.edit_begin", tool="ssh", path=str(main))[1]
    out = serve("config_files.edit_done", token=begun["token"], text=b64(b"#" * (CF._MAX + 1)))[1]
    assert (out.kind, out.lines) == ("editor", ["too_big"]) and main.read_text() == "Port 22\n"


def test_an_editor_that_fails_drops_the_edit(child, ran):
    main, f = system_file()
    out = CF.edit(f, t, run_editor=lambda cmd: 1)
    assert out.kind == "editor" and CF._PENDING == {} and main.read_text() == "Port 22\n"


def test_a_text_the_tool_refuses_comes_back_unwritten(child, ran):
    main, f = system_file()
    ran.answer(255, "line 1: Bad configuration option: Bogus")
    out = CF.edit(f, t, run_editor=editor_writing(b"Bogus yes\n"))
    assert out.kind == "refused" and out.text == b"Bogus yes\n" and main.read_text() == "Port 22\n"
    assert CF._WRITTEN == set()


# --- copies and restores ----------------------------------------------------------------------------

def test_a_copy_is_read_compared_and_restored_by_its_name(child, ran):
    main, f = system_file("Port 1\n")
    CF.edit(f, t, run_editor=editor_writing(b"Port 2\n"))
    [kept] = CF.copies(f)
    assert CF.copy_text(f, kept) == "Port 1\n"
    assert CF.compare(f, kept)[-2:] == ["-Port 1", "+Port 2"]
    out = CF.restore(f, kept, t)
    assert out.kind == "written" and main.read_text() == "Port 1\n"
    assert {"config_files.root_copies", "config_files.root_copy_text", "config_files.root_compare",
            "config_files.restore_asked"} <= set(child.names())
    assert child.ops[-1][1]["name"] == kept.name and CF._WRITTEN == {"ssh"}


def test_a_copy_root_does_not_keep_is_neither_read_nor_restored(root, ran):
    main = ssh_main(root, "Port 21\n")
    begun = serve("config_files.edit_begin", tool="ssh", path=str(main))[1]
    serve("config_files.edit_done", token=begun["token"], text=b64(b"Port 22\n"))   # a copy kept: Port 21
    name = "20261204T000000000000-edit-etc__ssh__sshd_config"
    for op in ("config_files.root_copy_text", "config_files.restore_asked"):
        assert serve(op, tool="ssh", path=str(main), name=name)[:3] == (
            "raise", "bob.config_files.ConfigError", "no_copy")
    assert main.read_text() == "Port 22\n"


# --- the reload -------------------------------------------------------------------------------------

def test_a_reload_follows_a_write_and_is_roots_own_command(root, ran, monkeypatch):
    command = ["systemctl", "reload", "ssh.service"]
    monkeypatch.setattr(CF, "reload_command", lambda tool: (command, ""))
    assert serve("config_files.reload_written", tool="ssh", command=command)[0] == "err"   # nothing written
    CF._WRITTEN.add("ssh")
    assert serve("config_files.reload_written", tool="ssh", command=["sh", "-c", "id"])[:3] == (
        "raise", "bob.config_files.ConfigError", "reload_changed")
    assert ran == []
    assert serve("config_files.reload_written", tool="ssh", command=command) == ("ok", (0, ""))
    assert [argv for argv, _texts in ran] == [command]
    assert serve("config_files.reload_written", tool="ssh", command=command)[0] == "err"   # once


# --- the caller's own files -------------------------------------------------------------------------

def test_the_callers_own_file_is_written_by_the_child_its_trace_by_root(child, ran, bash_here):
    rc = bash_here / ".bashrc"
    rc.write_text("alias ll='ls -l'\n")
    f = CF.File("bashrc", rc, "own", "bash", "readable", own=True)
    out = CF.edit(f, t, run_editor=editor_writing(b"alias la='ls -a'\n"))
    assert out.kind == "written" and rc.read_text() == "alias la='ls -a'\n"
    assert child.names() == ["config_files.trace_own"]
    assert (events()[-1]["op"], events()[-1]["path"]) == ("edit", str(rc))


@pytest.mark.parametrize("over", [
    {"path": "/etc/passwd"},
    {"before": "not a digest"},
    {"copy": "../../etc/shadow"},
    {"removed": ["20261204T000000000000-edit-x", "x/y"]},
])
def test_an_own_files_trace_is_checked_by_root(root, bash_here, over):
    (bash_here / ".bashrc").write_text("x")
    trace = {"op": "edit", "tool": "bashrc", "path": str(bash_here / ".bashrc"), "before": "0" * 64,
             "after": "1" * 64, "copy": "", "removed": [], "restored": ""}
    assert serve("config_files.trace_own", **{**trace, **over})[0] in ("err", "raise")
    assert events() == []
    assert serve("config_files.trace_own", **trace) == ("ok", None) and len(events()) == 1


# --- the settings -----------------------------------------------------------------------------------

def test_the_settings_are_written_by_root(child):
    assert CF.set_copies(3, t, ask=lambda q: True)
    assert CF.load_settings().copies == 3 and child.names() == ["config_files.set_copies"]
    assert serve("config_files.set_copies", value=1000)[:2] == ("err", "Refused")


# --- the entry points and the switcher ---------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--manage-config", "--bob-tui"])
def test_the_screens_split(monkeypatch, flag):
    from bob import __main__ as M
    monkeypatch.setattr(M, "_screen_split", lambda scope=None: 7)
    assert M.main([flag, "--lang=en"]) == 7


def test_a_splits_child_opens_roots_screens_from_the_switcher(monkeypatch):
    from bob.tui import switch
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    monkeypatch.setattr(C, "_IN_CHILD", False)
    assert switch.refusal("cron", {"log_dir": "/x"}, i18n.t)
    monkeypatch.setattr(C, "_IN_CHILD", True)
    assert switch.refusal("cron", {"log_dir": "/x"}, i18n.t) is None


# --- /var/log/bob is root's ---------------------------------------------------------------------------

def test_whether_a_journal_is_there_is_read_by_root(monkeypatch):
    from bob import manage_logs
    from bob.tui import switch
    monkeypatch.setattr(J, "any_present", lambda: True)
    assert switch._logs_to_show({}) is True
    monkeypatch.setattr(J, "any_present", lambda: False)
    assert switch._logs_to_show({}) is False
    import curses
    monkeypatch.setattr(manage_logs, "_run_manage_logs_plain", lambda *a: "plain")
    monkeypatch.setattr(manage_logs.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(curses, "wrapper", lambda fn: "screen")
    assert manage_logs._run_manage_logs_dispatch({}, None, i18n.t) == "plain"
    monkeypatch.setattr(J, "any_present", lambda: True)      # root sees a journal the account cannot
    assert manage_logs._run_manage_logs_dispatch({}, None, i18n.t) == "screen"


def test_a_folder_the_account_cannot_enter_is_not_a_crash(monkeypatch):
    class _Shut:
        def exists(self):
            raise PermissionError(13, "Permission denied")
    from bob import fix_journal as FJ
    monkeypatch.setattr(FJ, "path", lambda: _Shut())
    assert J.any_present() is False


def test_a_journals_size_is_said_by_root_for_a_journal_only():
    from bob import fix_journal as FJ
    reply = serve("journals.file_size_text", file=str(FJ.path()))
    assert reply[0] == "ok" and isinstance(reply[1], str)
    assert serve("journals.file_size_text", file="/etc/shadow")[:2] == ("err", "Refused")
