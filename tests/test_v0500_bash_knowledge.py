"""v0.50.0 (B-077) — what bash applies for an account, measured by bash itself
(bob/bash_knowledge.py).

The real bash runs here, as the account running the tests, with a home of
the test's own: its startup files are the test's, read after the system's,
so what the assertions look at is set last by them. The system's files are
read too (bash reads them): no assertion depends on what they say.
"""

from __future__ import annotations

import os
import shutil
import time

import pytest

from bob import bash_knowledge as K

BASH = shutil.which("bash")
needs_bash = pytest.mark.skipif(BASH is None or os.geteuid() == 0,
                                reason="bash, run by an account other than root (root ignores PS4)")


@pytest.fixture
def home(monkeypatch, tmp_path):
    """A home of the test's own; ~/.bash_profile reads ~/.bashrc (as the
    distributions' skeletons do), so both contexts read ~/.bashrc last."""
    h = tmp_path / "home"
    h.mkdir()
    (h / ".bash_profile").write_text('[ -f ~/.bashrc ] && . ~/.bashrc\n')
    monkeypatch.setattr(K, "_account", lambda: ("kbuser", str(h), BASH or "/bin/bash"))
    monkeypatch.setattr(K, "login_path", lambda: ("/usr/local/bin:/usr/bin:/bin", ""))
    return h


def s(name):
    return K.lookup(name)


# --------------------------------------------------------------------------
# What one command does to a setting
# --------------------------------------------------------------------------

@pytest.mark.parametrize("name, text, expected", [
    ("HISTSIZE", "HISTSIZE=1000", (True, "1000")),
    ("HISTSIZE", "export HISTSIZE=5", (True, "5")),
    ("HISTSIZE", "declare -x HISTSIZE=7", (True, "7")),
    ("HISTSIZE", "readonly HISTSIZE=8", (True, "8")),
    ("HISTSIZE", "HISTSIZE+=1", (True, None)),
    ("HISTSIZE", "unset HISTSIZE", (True, None)),
    ("HISTSIZE", "unset -f HISTSIZE", (False, None)),
    ("HISTSIZE", "export HISTSIZE", (False, None)),
    ("HISTSIZE", "HISTSIZEX=1", (False, None)),
    ("HISTSIZE", "echo HISTSIZE=1", (False, None)),
    ("HISTTIMEFORMAT", "HISTTIMEFORMAT='%F %T '", (True, "%F %T ")),
    ("histappend", "shopt -s histappend", (True, "on")),
    ("histappend", "shopt -u histappend", (True, "off")),
    ("histappend", "shopt -s checkwinsize histappend", (True, "on")),
    ("histappend", "shopt -q histappend", (False, None)),
    ("histappend", "shopt -p histappend", (False, None)),
    ("noclobber", "set -o noclobber", (True, "on")),
    ("noclobber", "set +o noclobber", (True, "off")),
    ("noclobber", "set -C", (True, "on")),
    ("noclobber", "set +C", (True, "off")),
    ("noclobber", "set -eC", (True, "on")),
    ("noclobber", "set -e", (False, None)),
    ("umask", "umask 027", (True, "027")),
    ("umask", "umask -S", (False, None)),
    ("umask", "umask", (False, None)),
    ("core", "ulimit -c 0", (True, "0")),
    ("core", "ulimit -S -c unlimited", (True, "unlimited")),
    ("core", "ulimit -Sc 0", (True, "0")),
    ("core", "ulimit -H -c 0", (False, None)),
    ("core", "ulimit -n 1024", (False, None)),
])
def test_a_command_sets_the_setting_or_not(name, text, expected):
    assert K.sets(s(name), text) == expected


@pytest.mark.parametrize("line, name, expected", [
    ("PATH=$PATH:/sbin type $1 &>/dev/null", "PATH", True),
    ("PATH=/x", "PATH", False),
    ("PATH=/x; type ls", "PATH", False),
    ("A=1 PATH=/x cmd", "PATH", True),
    ("export PATH=/x", "PATH", False),
    ("PATH=/x cmd; PATH=/y", "PATH", False),
])
def test_an_assignment_before_a_command_is_no_setting(line, name, expected):
    assert K.prefix_only(line, name) is expected


# --------------------------------------------------------------------------
# bash's answer and its trace, read
# --------------------------------------------------------------------------

def test_the_answer_is_read_after_its_mark_only():
    tok = "BOBtest"
    out = ("printed by a startup file \x1ehistsize\x1dset\x1d--\x1d9\x1f"
           f"\x1e{tok}\x1ehistsize\x1dset\x1d--\x1d1000\x1f\x1ehistappend\x1dshopt -s histappend\n"
           "\x1eglobstar\x1dshopt -u globstar\n\x1ecore\x1d0\n\x1dunlimited\n\x1eumask\x1d0027\n"
           "\x1etmout\x1dset\x1d-r\x1d900\x1f\x1eeditor\x1dunset\x1d\x1d\x1eEND")
    values = K._parse_values(out, tok)
    assert values["histsize"].value == "1000"
    assert values["histappend"].value == "on" and values["globstar"].value == "off"
    assert values["core"].value == "0" and values["core"].hard == "unlimited"
    assert values["umask"].value == "0027"
    assert values["tmout"].attrs == "-r" and values["editor"].state == "unset"
    assert K._parse_values(out.replace("\x1eEND", ""), tok) is None
    assert K._parse_values(out, "BOBother") is None


def test_the_trace_gives_the_files_in_order_and_drops_bash_s_own_words():
    sep = K._SEP
    err = "\n".join([
        "bash: cannot set terminal process group (1): Inappropriate ioctl for device",
        "bash: no job control in this shell",
        f"+{sep}/etc/profile{sep}3{sep} HISTSIZE=1",
        f"++{sep}/home/u/.bashrc{sep}19{sep} HISTSIZE=1000",
        f"+{sep}{sep}1{sep} printf x",
        "+ a line traced as root",
        "/home/u/.bashrc: line 4: nosuch: command not found",
    ])
    ran, files, other = K._parse_trace(err)
    assert [(r.path, r.number, r.depth) for r in ran] == [("/etc/profile", 3, 1), ("/home/u/.bashrc", 19, 2)]
    assert files == ["/etc/profile", "/home/u/.bashrc"]
    assert other == ["/home/u/.bashrc: line 4: nosuch: command not found"]


# --------------------------------------------------------------------------
# The real bash
# --------------------------------------------------------------------------

@needs_bash
def test_both_contexts_measured_and_the_last_line_gives_the_value(home):
    (home / ".bashrc").write_text("HISTSIZE=1234\nshopt -s globstar\numask 027\nHISTSIZE=4321\n")
    ms = K.measures()
    for c in K.CONTEXTS:
        m = ms[c]
        assert m.ok and m.traced, (c, m.reason, m.said)
        assert m.values["histsize"].value == "4321"
        assert m.values["globstar"].value == "on"
        assert K.same(s("umask"), m.values["umask"].value, "027")
        assert str(home / ".bashrc") in m.files
        evs = K.events(s("HISTSIZE"), m)
        mine = [(e.number, e.value) for e in evs if e.path == str(home / ".bashrc")]
        assert mine == [(1, "1234"), (4, "4321")]
        assert evs[-1].value == "4321"
    # Nothing written: bash -c keeps no history.
    assert not (home / ".bash_history").exists()


@needs_bash
def test_an_assignment_before_a_command_is_left_out_of_the_lines(home):
    (home / ".bashrc").write_text("HISTSIZE=77 true\nHISTSIZE=88\n")
    m = K.measure("terminal")
    bashrc = str(home / ".bashrc")

    def text_of(path):
        return open(path).read() if path == bashrc else None
    mine = [(e.number, e.value) for e in K.events(s("HISTSIZE"), m, text_of) if e.path == bashrc]
    assert mine == [(2, "88")]
    assert m.values["histsize"].value == "88"


@needs_bash
def test_export_traced_twice_is_one_line(home):
    (home / ".bashrc").write_text("export EDITOR=vi\n")
    m = K.measure("terminal")
    mine = [e for e in K.events(s("EDITOR"), m) if e.path == str(home / ".bashrc")]
    assert len(mine) == 1 and mine[0].value == "vi"
    assert "x" in m.values["editor"].attrs


@needs_bash
def test_a_line_that_did_not_run_is_listed_apart(home):
    (home / ".bashrc").write_text("if false; then\n  TMOUT=60\nfi\n")
    ms = K.measures()
    from bob.config_files import File
    f = File("bashrc", home / ".bashrc", "own", "bash", "readable", own=True)
    facts = K.facts(s("TMOUT"), ms, [f], lambda g: (home / ".bashrc").read_text())
    assert facts.not_run == [(str(home / ".bashrc"), 2, "  TMOUT=60")]
    assert all(not evs for evs in facts.events.values())
    assert all(m.values["tmout"].state == "unset" for m in ms.values())


@needs_bash
def test_a_startup_file_that_ends_the_shell_leaves_no_values(home):
    (home / ".bashrc").write_text("exit 3\n")
    m = K.measure("terminal")
    assert not m.ok and m.reason == "failed"


@needs_bash
def test_a_startup_file_that_waits_is_cut_with_its_whole_group(home, monkeypatch):
    monkeypatch.setattr(K, "TIMEOUT", 1)
    (home / ".bashrc").write_text("sleep 6\n")
    began = time.monotonic()
    m = K.measure("terminal")
    # The group killed: a sleep left alive would hold bash's output open
    # until it ends (subprocess's timeout kills bash alone).
    assert time.monotonic() - began < 4
    assert not m.ok and m.reason == "timeout"


# --------------------------------------------------------------------------
# A new shell after a write
# --------------------------------------------------------------------------

@needs_bash
def test_a_new_shell_starts_or_says_why_not(home, monkeypatch):
    (home / ".bashrc").write_text("echo hi >&2\n")
    ok = K.start_all()
    assert all(v.state == "ok" for v in ok.values())
    assert ok["terminal"].said == ["hi"]
    (home / ".bashrc").write_text("exit 4\n")
    bad = K.start_all()
    assert bad["terminal"].state == "failed" and bad["terminal"].code == 4
    monkeypatch.setattr(K, "TIMEOUT", 1)
    (home / ".bashrc").write_text("read x </dev/tty; sleep 6\n")
    assert K.starts("terminal").state == "timeout"


def test_only_a_context_that_started_before_counts_as_broken():
    ok, failed, slow = K.Start("ok"), K.Start("failed", 1), K.Start("timeout")
    assert K.broken({"login": ok, "terminal": ok}, {"login": ok, "terminal": failed}) == ["terminal"]
    assert K.broken({"login": ok, "terminal": ok}, {"login": slow, "terminal": ok}) == ["login"]
    # Already failing before the write: not this write's doing.
    assert K.broken({"login": failed, "terminal": ok}, {"login": failed, "terminal": ok}) == []


def test_new_words_are_those_bash_did_not_say_before():
    before = {"login": K.Start("ok", 0, ["old"]), "terminal": K.Start("ok", 0, [])}
    after = {"login": K.Start("ok", 0, ["old", "new"]), "terminal": K.Start("ok", 0, [])}
    assert K.new_words(before, after) == {"login": ["new"]}


@pytest.mark.parametrize("value, risks", [
    ("/usr/bin:/bin", []), ("/usr/bin::/bin", ["current"]), (".:/usr/bin", ["current"]),
    ("/usr/bin:", ["current"]), ("bin:/usr/bin", ["relative"]),
])
def test_path_s_dangers(value, risks):
    assert K.path_risks(value) == risks


def test_two_spellings_of_one_umask_are_one_value():
    assert K.same(s("umask"), "022", "0022")
    assert not K.same(s("umask"), "027", "0022")
    assert K.same(s("HISTSIZE"), None, None) and not K.same(s("HISTSIZE"), "1", None)


def test_the_base_and_its_records():
    names = [x.name for x in K.settings()]
    assert len(names) == len(set(names)) == 21
    assert {x.group for x in K.settings()} == set(K.GROUPS)
    assert [x.name for x in K.settings() if not x.editable] == ["PROMPT_COMMAND", "PATH"]
    assert ("Arch Linux", "5.3.15", "off") in K.recorded("histappend")
    assert ("Fedora 44", "5.3.9", None) in K.recorded("histsize", "terminal")
