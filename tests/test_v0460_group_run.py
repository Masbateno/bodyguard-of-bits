"""v0.46.0 (B-060) — the team group's commands run from the screens; r asks first.

Decided with the user (4 December 2026): every command BOB proposes can be
run from BOB, always after a confirmation. For 0.46.0: the screens only (the
command line stays text); r asks first, the command in full; the commands of
the team's group (groupadd, usermod -aG, gpasswd -d, or busybox's) run by x
from --manage-team — their exact words shown first, then y for all of them
and y again for each one that takes an account out; through the person's own
sudo or doas; stopped at the first failure; the group read again; written to
the team journal by root. Creating accounts stays said (B-064).

Groups, accounts, root and the terminal are seams here: nothing touches the
host's. The fake screens RAISE when their keys run out — never a default key.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from bob import _collector as C
from bob import i18n, journals, team
from bob import shared_reports as S
from bob import team_journal as TJ
from bob.team import Declaration, GroupCommand
from bob.tui import _keys, switch
from bob.tui import team as screen
from tests.test_v0450_masters_screen import ENTER, ESC, _Curses, _Screen, keys
from tests.test_v0450_root_relaunch import _Curses as _RCurses
from tests.test_v0450_root_relaunch import _Runner
from tests.test_v0450_root_relaunch import _Screen as _RScreen
from tests.test_v0460_team_screens_split import _Wire


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "sudo")
    monkeypatch.setattr("bob._privilege.busybox_only", frozenset)
    monkeypatch.setattr(team, "_LOGIN_DEFS", tmp_path / "login.defs")
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    monkeypatch.setattr(S, "DIR", tmp_path / "no-reports")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(_keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    yield
    i18n.init(before)


@pytest.fixture
def groups(monkeypatch):
    """The host's groups, a table the fake terminal changes as the tools would."""
    import grp
    import pwd
    table = {"adm": SimpleNamespace(gr_name="adm", gr_gid=4, gr_mem=[])}

    def build(spec):
        for name, (gid, members) in spec.items():
            table[name] = SimpleNamespace(gr_name=name, gr_gid=gid, gr_mem=list(members))
        return table

    def getgrnam(name):
        return table[name]
    monkeypatch.setattr(grp, "getgrnam", getgrnam)
    monkeypatch.setattr(pwd, "getpwnam", lambda name: (_ for _ in ()).throw(KeyError(name)))
    monkeypatch.setattr(pwd, "getpwall", list)
    return build


@pytest.fixture
def terminal(monkeypatch, groups):
    """x on, through sudo; what runs on the terminal is recorded, and applied
    to the groups when *apply* says so, answered with *answer*."""
    monkeypatch.setattr(screen, "OFFER_RUN", True)
    monkeypatch.setattr(team, "run_prefix", lambda: ["sudo"])
    state = {"ran": [], "answer": {}, "apply": True}

    def _as_root(stdscr, command, runner=None):
        state["ran"].append(list(command))
        code, last = state["answer"].get(len(state["ran"]), (0, ""))
        if code == 0 and state["apply"]:
            cmd = GroupCommand.from_argv(command[1:] if command[0] in ("sudo", "doas") else command)
            table = groups({})
            if cmd.verb == "create":
                table[cmd.group] = SimpleNamespace(gr_name=cmd.group, gr_gid=1600, gr_mem=[])
            elif cmd.verb == "add":
                table[cmd.group].gr_mem.append(cmd.account)
            else:
                table[cmd.group].gr_mem.remove(cmd.account)
        return code, last
    monkeypatch.setattr(switch, "_as_root", _as_root)
    return state


def _declare(**fields):
    decl = Declaration(master="alice", members={"carl": ["note"]}, **fields)
    TJ.append("team", op="init", account="alice", attributes=[], digest=team.write(decl))
    return decl


def _declare_unjournaled(**fields):
    """The declaration alone: the journal is made to refuse (root's)."""
    decl = Declaration(master="alice", members={"carl": ["note"]}, **fields)
    team.write(decl)
    return decl


def _runs():
    return [e.data for e in TJ.load().events if e.kind == "team" and e.data.get("op") == "group_run"]


def t(key, **kw):
    return i18n.t(key, **kw)


# --- the commands as data -------------------------------------------------------------------------------

_FORMS = [
    (GroupCommand("create", "bob"), ["groupadd", "bob"], ["addgroup", "bob"]),
    (GroupCommand("add", "bob", "carl"), ["usermod", "-aG", "bob", "carl"], ["addgroup", "carl", "bob"]),
    (GroupCommand("remove", "bob", "carl"), ["gpasswd", "-d", "carl", "bob"], ["delgroup", "carl", "bob"]),
]


@pytest.mark.parametrize("command, shadow, busybox", _FORMS)
def test_each_command_has_the_shadow_words_and_busybox_s(monkeypatch, command, shadow, busybox):
    assert command.argv() == shadow
    monkeypatch.setattr("bob._privilege.busybox_only", lambda: frozenset({"groupadd", "usermod", "gpasswd"}))
    assert command.argv() == busybox


@pytest.mark.parametrize("prefix", ["sudo", "doas"])
@pytest.mark.parametrize("busy", [frozenset(), frozenset({"groupadd", "usermod", "gpasswd"})])
@pytest.mark.parametrize("command, old", [
    (GroupCommand("create", "bob"), "sudo groupadd bob"),
    (GroupCommand("add", "bob", "carl"), "sudo usermod -aG bob carl"),
    (GroupCommand("remove", "bob", "carl"), "sudo gpasswd -d carl bob"),
])
def test_the_line_said_is_the_one_0_45_said(monkeypatch, prefix, busy, command, old):
    """The text before B-060 came from with_privilege: the same, word for word."""
    from bob import _privilege
    monkeypatch.setattr(_privilege, "privilege_prefix", lambda: prefix)
    monkeypatch.setattr(_privilege, "busybox_only", lambda: busy)
    assert command.said() == _privilege.with_privilege(old)
    assert command.said() == " ".join([prefix, *command.argv()])


@pytest.mark.parametrize("command, shadow, busybox", _FORMS)
def test_root_recognises_each_form(command, shadow, busybox):
    assert GroupCommand.from_argv(shadow) == command
    assert GroupCommand.from_argv(busybox) == command


@pytest.mark.parametrize("argv", [
    ["groupadd", "-o"], ["usermod", "-aG", "bob", "-r"], ["gpasswd", "-d", "--help", "bob"],
    ["rm", "-rf", "/"], ["gpasswd", "-d", "carl"], ["groupadd", "bob", "x"], "groupadd bob",
    ["usermod", "-G", "bob", "carl"], ["groupadd", "a b"], ["groupadd", ""], [], ["delgroup", "carl", 3],
])
def test_root_recognises_nothing_else(argv):
    assert GroupCommand.from_argv(argv) is None


def test_a_name_a_tool_could_read_as_an_option_is_not_run():
    assert not GroupCommand("remove", "bob", "-r").runnable()
    assert GroupCommand("remove", "bob", "carl").runnable()


def test_the_lines_said_are_the_commands(groups):
    groups({"bob": (1500, ["carl", "zed"])})
    decl = _declare()
    lines = team.group_lines(decl, t)
    said = [ln for ln in lines if ln.startswith("    ")]
    assert said == ["    " + c.said() for c in team.group_commands(decl)]
    assert said == ["    sudo usermod -aG bob alice", "    sudo gpasswd -d zed bob"]


def test_the_lines_said_follow_doas(groups, monkeypatch):
    monkeypatch.setattr("bob._privilege.privilege_prefix", lambda: "doas")
    groups({"bob": (1500, ["carl"])})
    decl = _declare()
    assert "    doas usermod -aG bob alice" in team.group_lines(decl, t)


def test_an_absent_group_is_created_first(groups):
    groups({})
    decl = _declare()
    assert team.group_commands(decl)[0] == GroupCommand("create", "bob")
    assert [c.verb for c in team.group_commands(decl)] == ["create", "add", "add"]


# --- through what ---------------------------------------------------------------------------------------

def test_through_the_person_s_sudo(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 1000)
    monkeypatch.setattr("shutil.which", lambda name, *a, **k: "/usr/bin/" + name)
    assert team.run_prefix() == ["sudo"]


def test_as_root_directly(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 0)
    assert team.run_prefix() == []


def test_neither_sudo_nor_doas_nothing_runs(monkeypatch):
    monkeypatch.setattr(team.os, "geteuid", lambda: 1000)
    monkeypatch.setattr("shutil.which", lambda name, *a, **k: None)
    assert team.run_prefix() is None


# --- the effect, read again -----------------------------------------------------------------------------

def test_the_effect_is_read_from_the_group(groups):
    table = groups({"bob": (1500, ["carl"])})
    assert team.group_effect(GroupCommand("create", "bob"))
    assert not team.group_effect(GroupCommand("create", "nope"))
    assert team.group_effect(GroupCommand("add", "bob", "carl"))
    assert not team.group_effect(GroupCommand("add", "bob", "alice"))
    assert not team.group_effect(GroupCommand("remove", "bob", "carl"))
    table["bob"].gr_mem.remove("carl")
    assert team.group_effect(GroupCommand("remove", "bob", "carl"))


# --- the journal: root writes, measures, and keeps the declaration's digest -----------------------------

def test_root_writes_the_command_its_code_and_its_own_measure(groups):
    groups({"bob": (1500, ["carl", "alice"])})
    _declare()
    said = []
    assert _Wire().dialog("team.group_ran", {"command": ["usermod", "-aG", "bob", "carl"], "code": 0},
                          None, said.append) is True
    (event,) = _runs()
    assert event["value"] == "usermod -aG bob carl" and event["rc"] == 0 and event["effect"] == "done"
    # the account the command concerns, as for grant or remove (alice acts: the journal writes who)
    assert event["account"] == "carl" and "digest" not in event


def test_a_code_0_without_the_effect_is_written_so(groups):
    groups({"bob": (1500, [])})
    _declare()
    _Wire().dialog("team.group_ran", {"command": ["usermod", "-aG", "bob", "alice"], "code": 0}, None, lambda s: None)
    assert _runs()[0]["effect"] == "not_done"


def test_a_run_never_hides_a_declaration_altered_outside_bob(groups):
    """The journal's last digest tells an altered declaration: a run writes none."""
    groups({"bob": (1500, ["carl"])})
    _declare()
    team.CONF.write_text(team.CONF.read_text() + "dave: audit\n")
    _Wire().dialog("team.group_ran", {"command": ["groupadd", "bob"], "code": 0}, None, lambda s: None)
    assert TJ.last_declaration_digest(TJ.load()) != team.load().digest


@pytest.mark.parametrize("kwargs", [
    {"command": ["rm", "-rf", "/"], "code": 0},
    {"command": "groupadd bob", "code": 0},
    {"command": ["groupadd", "-o"], "code": 0},
    {"command": ["groupadd", "bob"], "code": "0"},
    {"command": ["groupadd", "bob"], "code": True},
    {"command": ["groupadd", "bob"], "code": 4096},
])
def test_root_refuses_what_is_not_a_group_command(kwargs):
    reply = C.answer("team.group_ran", {**kwargs, "answers": [], "lang": "en", "terminal": False})
    assert reply[:2] == ("err", "Refused"), reply


def test_the_journal_line_says_the_command_its_code_and_the_effect():
    TJ.append("team", op="group_run", account="alice", attributes=[], value="gpasswd -d zed bob", rc=0,
              effect="done")
    lines, _code = journals.journal_lines("team", t)
    assert any("gpasswd -d zed bob — run, as the screen reports it: code 0; read by root: the group reads as asked"
               in ln for ln in lines)


@pytest.mark.parametrize("lang, reported, measured", [("en", "as the screen reports it", "read by root"),
                                                      ("fr", "selon l'écran", "relu par root")])
def test_the_journal_tells_what_the_screen_reports_from_what_root_reads(lang, reported, measured):
    """External review n° 2: root runs nothing and sees nothing run — the
    command and its code are the screen's word; only the group is root's."""
    before = i18n.current_lang()
    i18n.init(lang)
    try:
        TJ.append("team", op="group_run", account="alice", attributes=[], value="gpasswd -d zed bob", rc=0,
                  effect="done")
        lines, _code = journals.journal_lines("team", i18n.t)
    finally:
        i18n.init(before)
    line = next(ln for ln in lines if "gpasswd -d zed bob" in ln)
    assert reported in line and measured in line
    assert line.index(reported) < line.index("code 0") < line.index(measured)


# --- the screen -----------------------------------------------------------------------------------------

def _team_screen(*items):
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, t) == 0
    return scr


def test_x_shows_the_exact_commands_then_runs_them_after_y(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    scr = _team_screen("1", "x", "x", ENTER, "y", "y", ESC, ESC, "q")
    assert "x " + t("tui.keys.run") in scr.frames[1]                     # the team screen's banner
    shown = next(f for f in scr.frames if t("team_tui.run_title") in f and t("team_tui.run_how", tool="sudo")[:20] in f)
    assert terminal["ran"] == [["sudo", "usermod", "-aG", "bob", "alice"], ["sudo", "gpasswd", "-d", "zed", "bob"]]
    for n, command in enumerate(terminal["ran"], 1):
        # what ran is what was shown, word for word — numbered (v0.50.0)
        assert f"{n:>4}  " + " ".join(command) in [ln.rstrip() for ln in shown.splitlines()]
    assert t("team_tui.run_cuts", account="zed", group="bob") in shown
    result = next(f for f in scr.frames if t("team_tui.run_now") in f)
    assert "✔ " + t("team_tui.run_done", command="sudo usermod -aG bob alice") in result
    assert t("team_tui.run_next_login") in result
    assert t("team.group.ok", group="bob") in result
    assert [(e["value"], e["effect"]) for e in _runs()] == [("usermod -aG bob alice", "done"),
                                                           ("gpasswd -d zed bob", "done")]


def test_no_at_the_first_question_runs_nothing(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    scr = _team_screen("1", "x", "x", ENTER, "n", ESC, "q")
    assert terminal["ran"] == [] and _runs() == []
    assert t("team_wizard.cancelled") in scr.frames[-2]


def test_taking_an_account_out_is_asked_apart(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    scr = _team_screen("1", "x", "x", ENTER, "y", "n", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "usermod", "-aG", "bob", "alice"]]
    assert any(t("team_tui.run_confirm_cut", account="zed", group="bob") in f for f in scr.frames)
    result = next(f for f in scr.frames if t("team_tui.run_now") in f)
    assert t("team_tui.run_not_run") in result and "    sudo gpasswd -d zed bob" in result


def test_the_first_failure_stops_the_rest(terminal, groups):
    groups({"bob": (1500, [])})
    _declare()
    terminal["answer"] = {1: (1, "usermod: Permission denied.")}
    scr = _team_screen("1", "x", "x", ENTER, "y", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "usermod", "-aG", "bob", "alice"]]
    result = next(f for f in scr.frames if t("team_tui.run_now") in f)
    assert "✖ " + t("team_tui.run_failed", command="sudo usermod -aG bob alice", code=1) in result
    assert "usermod: Permission denied." in result and "    sudo usermod -aG bob carl" in result


def test_a_code_0_is_not_taken_for_the_effect(terminal, groups):
    groups({"bob": (1500, [])})
    _declare()
    terminal["apply"] = False
    scr = _team_screen("1", "x", "x", ENTER, "y", ESC, ESC, "q")
    assert len(terminal["ran"]) == 1                                  # stopped: the group did not change
    result = next(f for f in scr.frames if t("team_tui.run_now") in f)
    assert "✖ " + t("team_tui.run_not_seen", command="sudo usermod -aG bob alice", group="bob") in result
    assert _runs()[0]["effect"] == "not_done"


def test_as_root_the_words_have_no_sudo(terminal, groups, monkeypatch):
    monkeypatch.setattr(team, "run_prefix", lambda: [])
    groups({"bob": (1500, ["carl"])})
    _declare()
    scr = _team_screen("1", "x", "x", ENTER, "y", ESC, ESC, "q")
    assert terminal["ran"] == [["usermod", "-aG", "bob", "alice"]]
    assert any(t("team_tui.run_how_root") in f for f in scr.frames)


def test_without_sudo_or_doas_x_is_not_offered(terminal, groups, monkeypatch):
    monkeypatch.setattr(team, "run_prefix", lambda: None)
    groups({"bob": (1500, [])})
    _declare()
    scr = _team_screen("1", "x", ESC, "q")
    assert terminal["ran"] == []
    assert "x " + t("tui.keys.run") not in scr.frames[1]


def test_the_suite_does_not_offer_x(groups, monkeypatch):
    """tests/conftest.py turns it off: whether the host has sudo must not change a screen."""
    monkeypatch.setattr(team, "run_prefix", lambda: ["sudo"])
    groups({"bob": (1500, [])})
    _declare()
    scr = _team_screen("1", ESC, "q")
    assert "x " + t("tui.keys.run") not in scr.frames[1]


def test_nothing_to_close_nothing_offered(terminal, groups):
    groups({"bob": (1500, ["alice", "carl"])})
    _declare()
    scr = _team_screen("1", ESC, "q")
    assert "x " + t("tui.keys.run") not in scr.frames[1]


def test_the_group_s_page_creates_the_group_it_was_refused_for(terminal, groups):
    groups({})
    _declare()
    scr = _team_screen("1", "c", "newteam", ENTER, "x", "x", ENTER, "y", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "groupadd", "newteam"]]
    result = scr.frames[-3]
    assert t("team_tui.run_created", group="newteam") in result
    assert team.load().group == ""                      # the change itself is not redone unasked


def test_x_is_its_own_key():
    actions = screen._with_run(screen._TEAM_KEYS) + (_keys.ROOT,)
    assert _keys.resolve(_Curses, ord("x"), actions) == _keys.RUN
    assert _keys.conflicts(actions) == [] and _keys.conflicts(screen._RUN_KEYS) == []


def test_a_journal_root_alone_writes_is_said_once(terminal, groups, monkeypatch):
    """Measured on the real Mint: run without root, the refusal came once per command."""
    def refused(kind, **data):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(TJ, "append", refused)
    groups({"bob": (1500, [])})
    _declare_unjournaled()
    scr = _team_screen("1", "x", "x", ENTER, "y", ESC, ESC, "q")
    result = next(f for f in scr.frames if t("team_tui.run_now") in f)
    said = t("team.not_recorded", path=str(TJ.path()), reason="Permission denied")
    assert len(terminal["ran"]) == 2 and result.count(said.strip()) == 1


# --- the terminal handed over ---------------------------------------------------------------------------

class _Counting(_RScreen):
    def __init__(self):
        super().__init__([])


def test_the_terminal_says_what_runs_before_sudo_asks(monkeypatch, capsys):
    monkeypatch.setitem(sys.modules, "curses", _RCurses)
    switch._as_root(_Counting(), ["sudo", "usermod", "-aG", "bob", "alice"], runner=_Runner(code=0))
    out = capsys.readouterr().out
    assert t("switch.paused", command="sudo usermod -aG bob alice", tool="sudo") in out
    switch._as_root(_Counting(), ["usermod", "-aG", "bob", "alice"], runner=_Runner(code=0))
    assert t("switch.paused_root", command="usermod -aG bob alice") in capsys.readouterr().out


# --- r asks first ---------------------------------------------------------------------------------------

@pytest.fixture
def offer(monkeypatch):
    state = {"ran": []}
    monkeypatch.setattr(switch, "OFFER_ROOT", True)
    monkeypatch.setattr(C, "privileged", lambda: False)
    monkeypatch.setattr(switch, "relaunch",
                        lambda target, lang=None: ["sudo", "bob", f"--bob-tui={target}", "--english"])
    monkeypatch.setattr(switch, "_as_root", lambda stdscr, command, runner=None: state["ran"].append(command)
                        or (0, ""))
    return state


def test_r_in_a_wizard_asks_with_the_command_in_full(offer):
    scr = _Screen(keys("r", "n", "q"))
    assert screen.run(scr, None, t) == 0
    assert offer["ran"] == []
    question = t("switch.confirm_relaunch", command="sudo bob --bob-tui=team --english")
    assert any(question in f for f in scr.frames)
    assert t("team_wizard.cancelled") in scr.frames[-1]


def test_r_on_the_needs_root_screen_asks_too(offer):
    scr = _Screen([ord("r"), ord("n"), ESC])
    assert switch.said(scr, t, "logs", "why") is None
    assert offer["ran"] == []
    assert any(t("switch.confirm_relaunch", command="sudo bob --bob-tui=logs --english") in f for f in scr.frames)


# --- v0.50.0 (asked by the user, 11 December 2026): one, several or all ---------------------------------

def test_x_runs_the_selection_typed(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    _team_screen("1", "x", "x", *[_Curses.KEY_BACKSPACE] * 3, "2", ENTER, "y", "y", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "gpasswd", "-d", "zed", "bob"]]
    assert [e["value"] for e in _runs()] == ["gpasswd -d zed bob"]


def test_x_runs_the_marked_ones_in_the_screen_s_order(terminal, groups):
    groups({})
    _declare()
    # 1 groupadd, 2 usermod alice, 3 usermod carl: mark 3 then 1 — run 1 then 3.
    _team_screen("1", "x", _Curses.KEY_DOWN, _Curses.KEY_DOWN, " ", "g", " ", "x", "y", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "groupadd", "bob"], ["sudo", "usermod", "-aG", "bob", "carl"]]


def test_a_marks_them_all_and_u_unmarks(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    scr = _team_screen("1", "x", "a", "u", "a", "x", "y", "y", ESC, ESC, "q")
    assert "u " + t("tui.keys.unmark") in "\n".join(scr.frames)
    assert len(terminal["ran"]) == 2


def test_a_selection_out_of_range_is_refused_and_nothing_runs(terminal, groups):
    groups({"bob": (1500, ["carl", "zed"])})
    _declare()
    scr = _team_screen("1", "x", "x", *[_Curses.KEY_BACKSPACE] * 3, "7", ENTER, ESC, ESC, "q")
    assert terminal["ran"] == [] and _runs() == []
    page = next(f for f in reversed(scr.frames) if t("team_tui.run_title") in f)
    assert "✖" in page and "7" in page                  # said on the page, which stays


def test_with_nothing_to_ask_the_commands_run_on_bob_s_screen(terminal, groups, monkeypatch):
    """v0.51.0 (asked by the user, 12 December 2026: no black screen,
    "everywhere") — when sudo will ask nothing, the group commands run on
    BOB's screen (switch.run_command), the terminal never handed over."""
    recorder = switch._as_root
    monkeypatch.setattr(switch, "_quietly", lambda stdscr, command, stdin=None: recorder(stdscr, command))

    def no_terminal(*a, **kw):
        raise AssertionError("the terminal was handed over")
    monkeypatch.setattr(switch, "_as_root", no_terminal)
    groups({"bob": (1500, ["carl"])})
    _declare()
    _team_screen("1", "x", "x", ENTER, "y", ESC, ESC, "q")
    assert terminal["ran"] == [["sudo", "usermod", "-aG", "bob", "alice"]]

