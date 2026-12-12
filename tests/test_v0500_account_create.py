"""v0.50.0 (B-064) — an account created from --manage-team.

Decided with the user (6, 10 and 11 December 2026): ``+`` on the team (and
a last row of ``n``'s list, and a typed name no account has) makes an account
with the host's tool; its access is chosen — a password (``passwd`` asks on
the terminal), an SSH key (pasted), or none for now; every command is shown
whole, then run after x and y through the person's own sudo or doas; the
account is read again, written to the team journal by root, and offered to
the team. Names follow Debian's rule; a home others may read gets chmod 700.

Measured on Debian 13, Fedora 44 and Alpine 3.24 (bob/account_create.py's
docstring): a key on a ``!`` account is refused by Alpine's sshd, so a key
sets ``*``; busybox ``passwd -u`` would leave an EMPTY password, never used.

Accounts, groups, login.defs, the tools, the terminal and root are seams:
nothing reads or touches the host's. The fake screens RAISE when their keys
run out — never a default key.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from bob import _collector as C
from bob import account_create as AC
from bob import i18n, journals, team
from bob import shared_reports as S
from bob import team_journal as TJ
from bob.team import Declaration
from bob.tui import _keys, switch
from bob.tui import team as screen
from tests.test_v0450_masters_screen import ENTER, ESC, _Curses, _Screen, keys
from tests.test_v0460_team_screens_split import _Wire

DOWN = _Curses.KEY_DOWN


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
    monkeypatch.setenv("HOME", str(tmp_path))      # the key's temporary file: ~/.cache/bob
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


@pytest.fixture
def host(monkeypatch):
    """The host's accounts and groups: tables the fake terminal changes as
    useradd would."""
    import grp
    import pwd
    accounts: "dict[str, SimpleNamespace]" = {}
    groups: "dict[str, SimpleNamespace]" = {"adm": SimpleNamespace(gr_name="adm", gr_gid=4, gr_mem=[])}
    modes: "dict[str, int]" = {}

    def getpwnam(name):
        return accounts[name]

    def getgrnam(name):
        return groups[name]

    def getgrgid(gid):
        for g in groups.values():
            if g.gr_gid == gid:
                return g
        raise KeyError(gid)
    monkeypatch.setattr(pwd, "getpwnam", getpwnam)
    monkeypatch.setattr(pwd, "getpwall", lambda: list(accounts.values()))
    monkeypatch.setattr(grp, "getgrnam", getgrnam)
    monkeypatch.setattr(grp, "getgrgid", getgrgid)
    real_stat = AC.os.stat

    def stat(path, *a, **k):
        if str(path) in modes:
            return SimpleNamespace(st_mode=0o040000 | modes[str(path)])
        return real_stat(path, *a, **k)
    monkeypatch.setattr(AC.os, "stat", stat)

    def add(name, uid=1001, mode=0o700, home=None):
        home = home or f"/home/{name}"
        groups[name] = SimpleNamespace(gr_name=name, gr_gid=uid, gr_mem=[])
        accounts[name] = SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=uid, pw_dir=home,
                                         pw_shell="/bin/bash")
        modes[home] = mode
    return SimpleNamespace(accounts=accounts, groups=groups, modes=modes, add=add)


def _facts(**kw) -> AC.Facts:
    base = dict(tool="useradd", usermod=True, shell="/bin/bash", home_base="/home", usergroups=True,
                home_mode=0o700, mode_from="home_mode")
    base.update(kw)
    return AC.Facts(**base)


# --- the name ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["alice", "_svc", "a_b-", "ab-c", "x" * 32, "a1"])
def test_debian_s_rule_takes(host, name):
    assert AC.check_name(name) is None


@pytest.mark.parametrize("name", ["Bob", "1abc", "a.b", "x" * 33, "x y", "", "-a", "root\n", "é"])
def test_debian_s_rule_refuses_what_useradd_would_take(host, name):
    """useradd takes "Bob", "1abc", "a.b" and 33 characters (measured): BOB
    applies Debian's rule first, decided with the user."""
    assert AC.check_name(name) == "rule"


def test_an_existing_account_or_group_is_refused(host):
    host.add("carl")
    host.groups["staff"] = SimpleNamespace(gr_name="staff", gr_gid=50, gr_mem=[])
    assert AC.check_name("carl") == "account_exists"
    assert AC.check_name("staff") == "group_exists"


def test_the_refusal_states_the_rule():
    text = t("account_new.bad.rule", name="Bob")
    assert "lowercase letter or _" in text and "31" in text and "Debian" in text


# --- the host's facts -------------------------------------------------------------------------------

@pytest.fixture
def defs(monkeypatch, tmp_path):
    login = tmp_path / "login.defs"
    useradd = tmp_path / "useradd"
    bash = tmp_path / "bash"
    monkeypatch.setattr(AC, "LOGIN_DEFS", login)
    monkeypatch.setattr(AC, "USERADD_DEFAULTS", useradd)
    monkeypatch.setattr(AC, "BASH", bash)
    tools = {"useradd", "usermod"}
    monkeypatch.setattr(AC.shutil, "which", lambda name, *a, **k: f"/usr/sbin/{name}" if name in tools else None)
    return SimpleNamespace(login=login, useradd=useradd, bash=bash, tools=tools)


def test_home_mode_decides_the_home(defs):
    defs.login.write_text("UMASK 022\nHOME_MODE 0700\n")
    f = AC.facts()
    assert (f.home_mode, f.mode_from, f.home_open) == (0o700, "home_mode", False)


def test_without_home_mode_the_umask_does(defs):
    defs.login.write_text("UMASK 022\n# HOME_MODE 0700\n")
    f = AC.facts()
    assert (f.home_mode, f.mode_from, f.home_open) == (0o755, "umask", True)


def test_the_last_line_counts_and_an_indented_one_too(defs):
    defs.login.write_text("HOME_MODE 0755\n   HOME_MODE 0750\n")
    assert AC.facts().home_mode == 0o750


def test_neither_is_useradd_s_default(defs):
    defs.login.write_text("")
    f = AC.facts()
    assert (f.home_mode, f.mode_from, f.home_open) == (0o755, "default", True)


def test_busybox_makes_2755(defs):
    defs.tools.clear()
    defs.tools.add("adduser")
    defs.login.write_text("HOME_MODE 0700\n")
    f = AC.facts()
    assert (f.tool, f.usermod, f.home_mode, f.mode_from, f.home_open) == ("adduser", False, 0o2755, "busybox", True)


def test_no_tool_at_all(defs):
    defs.tools.clear()
    assert AC.facts().tool == ""


def test_bash_only_where_it_exists(defs):
    """busybox adduser takes -s /bin/bash where bash is absent (measured):
    the account could never log in."""
    assert AC.facts().shell == "/bin/sh"
    defs.bash.write_text("")
    assert AC.facts().shell == str(defs.bash)


def test_useradd_s_home_base(defs):
    defs.useradd.write_text("SHELL=/bin/sh\nHOME=/srv/people/\n")
    f = AC.facts()
    assert f.home_base == "/srv/people" and AC.home_of("dana", f) == "/srv/people/dana"


def test_usergroups_no(defs):
    defs.login.write_text("USERGROUPS_ENAB no\n")
    assert AC.facts().usergroups is False


# --- the commands -----------------------------------------------------------------------------------

def _argvs(steps):
    return [list(s.argv) for s in steps]


def test_a_key_with_useradd():
    steps = AC.plan("dana", "key", _facts(), "/k.pub")
    assert _argvs(steps) == [
        ["useradd", "-m", "-s", "/bin/bash", "dana"],
        ["usermod", "-p", "*", "dana"],
        ["install", "-d", "-m", "700", "-o", "dana", "-g", "dana", "/home/dana/.ssh"],
        ["install", "-m", "600", "-o", "dana", "-g", "dana", "/k.pub", "/home/dana/.ssh/authorized_keys"],
    ]
    assert not any(s.asks or s.stdin for s in steps)


def test_a_key_with_busybox_sets_star_through_chpasswd():
    f = _facts(tool="adduser", usermod=False, shell="/bin/sh", home_mode=0o2755, mode_from="busybox")
    steps = AC.plan("dana", "key", f, "/k.pub")
    assert _argvs(steps)[:3] == [["adduser", "-D", "-s", "/bin/sh", "dana"], ["chmod", "700", "/home/dana"],
                                 ["chpasswd", "-e"]]
    assert steps[2].stdin == "dana:*\n"
    assert steps[2].said(["doas"]) == "echo 'dana:*' | doas chpasswd -e"


@pytest.mark.parametrize("access", AC.ACCESS)
@pytest.mark.parametrize("f", [_facts(), _facts(usermod=False),
                               _facts(tool="adduser", usermod=False, home_mode=0o2755, mode_from="busybox")])
def test_never_passwd_u_and_never_a_password(access, f):
    """busybox passwd -u on "!" leaves an EMPTY password (measured)."""
    for step in AC.plan("dana", access, f, "/k.pub"):
        assert "-u" not in step.argv or step.argv[0] != "passwd"
        assert step.stdin in (None, "dana:*\n")
        assert "-p" not in step.argv or step.argv[step.argv.index("-p") + 1] == "*"


def test_a_password_is_asked_last_on_the_terminal():
    steps = AC.plan("dana", "password", _facts(home_mode=0o755, mode_from="umask"))
    assert _argvs(steps) == [["useradd", "-m", "-s", "/bin/bash", "dana"], ["chmod", "700", "/home/dana"],
                             ["passwd", "dana"]]
    assert [s.asks for s in steps] == [False, False, True]


def test_none_is_the_account_alone():
    assert _argvs(AC.plan("dana", "none", _facts())) == [["useradd", "-m", "-s", "/bin/bash", "dana"]]


def test_without_usergroups_no_group_is_named():
    steps = AC.plan("dana", "key", _facts(usergroups=False), "/k.pub")
    assert "-g" not in steps[2].argv and steps[2].argv[:6] == ("install", "-d", "-m", "700", "-o", "dana")


@pytest.mark.parametrize("args", [("Bob", "none", _facts()), ("dana", "sms", _facts()),
                                  ("dana", "none", _facts(tool="")), ("dana", "key", _facts())])
def test_nothing_is_planned_that_is_not_allowed(args):
    with pytest.raises(ValueError):
        AC.plan(*args)


def test_a_command_is_said_as_typed():
    step = AC.plan("dana", "key", _facts(), "/k.pub")[1]
    assert step.said(["sudo"]) == "sudo usermod -p '*' dana"


# --- read again -------------------------------------------------------------------------------------

def test_made_reads_the_account(host):
    host.add("dana", uid=1003, mode=0o750)
    assert AC.made("dana") == AC.Made(True, 1003, "dana", "/bin/bash", "/home/dana", 0o750)
    assert AC.made("ghost") == AC.Made(False)


# --- the journal: root writes, measures ---------------------------------------------------------------

def _declare():
    decl = Declaration(master="alice", members={"carl": ["note"]})
    TJ.append("team", op="init", account="alice", attributes=[], digest=team.write(decl))
    return decl


def _made_events():
    return [e.data for e in TJ.load().events if e.kind == "team" and e.data.get("op") == "account"]


def test_root_writes_the_access_the_code_and_its_own_measure(host):
    _declare()
    host.add("dana")
    assert _Wire().dialog("team.account_created", {"name": "dana", "access": "key", "code": 0},
                          None, lambda s: None) is True
    (event,) = _made_events()
    assert (event["account"], event["value"], event["rc"], event["effect"]) == ("dana", "key", 0, "done")


def test_a_code_0_without_the_account_is_written_so(host):
    _declare()
    _Wire().dialog("team.account_created", {"name": "dana", "access": "none", "code": 0}, None, lambda s: None)
    assert _made_events()[0]["effect"] == "not_done"


@pytest.mark.parametrize("kwargs", [
    {"name": "Bob", "access": "none", "code": 0},
    {"name": "dana; rm", "access": "none", "code": 0},
    {"name": "dana", "access": "hunter2", "code": 0},
    {"name": "dana", "access": "none", "code": "0"},
    {"name": "dana", "access": "none", "code": 4096},
    {"name": ["dana"], "access": "none", "code": 0},
])
def test_root_refuses_what_is_not_an_account_bob_makes(kwargs):
    reply = C.answer("team.account_created", {**kwargs, "answers": [], "lang": "en", "terminal": False})
    assert reply[:2] == ("err", "Refused"), reply


@pytest.mark.parametrize("lang, words", [("en", ("SSH key", "as the screen reports it: 0", "the account exists")),
                                         ("fr", ("clé SSH", "selon l'écran : 0", "le compte existe"))])
def test_the_journal_line(lang, words):
    before = i18n.current_lang()
    i18n.init(lang)
    try:
        TJ.append("team", op="account", account="dana", attributes=[], value="key", rc=0, effect="done")
        lines, _code = journals.journal_lines("team", i18n.t)
    finally:
        i18n.init(before)
    line = next(ln for ln in lines if "dana" in ln)
    assert all(w in line for w in words), line


# --- the screens --------------------------------------------------------------------------------------

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl dana@example.invalid"


@pytest.fixture
def terminal(monkeypatch, host):
    """+ on, through sudo; what runs on the terminal is recorded and, for
    useradd, applied to the host's tables."""
    monkeypatch.setattr(screen, "OFFER_RUN", True)
    monkeypatch.setattr(team, "run_prefix", lambda: ["sudo"])
    state = SimpleNamespace(ran=[], passwd=[], answer={}, facts=_facts(), key_seen=None)
    monkeypatch.setattr(AC, "facts", lambda: state.facts)

    def _as_root(stdscr, command, runner=None, paused=None, stdin=None):
        state.ran.append((list(command), stdin))
        code, last = state.answer.get(len(state.ran), (0, ""))
        if code == 0 and command[1] in ("useradd", "adduser"):
            host.add(command[-1], mode=state.facts.home_mode)
        if code == 0 and command[1] == "chmod":
            host.modes[command[-1]] = 0o700
        if command[1] == "install" and command[2] == "-m":
            from pathlib import Path
            state.key_seen = (command[-2], Path(command[-2]).read_text())
        return code, last
    monkeypatch.setattr(switch, "_as_root", _as_root)

    def handover(stdscr, argv, t, runner=None, wait=None):
        state.passwd.append(list(argv))
        return state.answer.get("passwd", 0)
    monkeypatch.setattr("bob.tui.audit.handover", handover)
    return state


def _team_screen(*items):
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, t) == 0
    return scr


def _result(scr, name):
    return next(f for f in scr.frames if t("account_new.title", name=name) in f and "✔" in f)


def test_plus_is_announced_on_the_team_screen(terminal):
    _declare()
    scr = _team_screen("1", ESC, "q")
    assert "+ " + t("tui.keys.new_account") in scr.frames[1]
    assert _keys.resolve(_Curses, ord("+"), screen._TEAM_KEYS) == _keys.NEW_ACCOUNT


def test_a_key_account_shown_run_read_again_journaled_then_offered(terminal, host, tmp_path):
    _declare()
    scr = _team_screen("1", "+", "dana", ENTER, "2", "G", ENTER, KEY, ENTER, "x", "y", ESC, "n", ESC, "q")
    shown = next(f for f in scr.frames if t("account_new.plan_head", name="dana", shell="/bin/bash",
                                                home="/home/dana")[:30] in f)
    assert [c for c, _ in terminal.ran][:2] == [["sudo", "useradd", "-m", "-s", "/bin/bash", "dana"],
                                                ["sudo", "usermod", "-p", "*", "dana"]]
    for command, _stdin in terminal.ran:
        if "install" in command and "-d" not in command:
            continue                                     # the key's temporary path, checked below
        assert "    " + AC.Step(tuple(command[1:])).said(["sudo"]) in shown
    assert t("account_new.key_star", name="dana") in shown.replace("\n", " ") or "becomes *" in shown
    path, text = terminal.key_seen
    assert text == KEY + "\n" and str(tmp_path / ".cache" / "bob") in path
    from pathlib import Path
    assert not Path(path).exists()                       # removed afterwards
    result = _result(scr, "dana")
    assert "✔ " + t("account_new.step_done", command="sudo usermod -p '*' dana") in result
    assert "uid 1001" in result
    assert [(e["account"], e["value"], e["effect"]) for e in _made_events()] == [("dana", "key", "done")]
    assert t("account_new.add_to_team", name="dana") in scr.frames[-2] or any(
        t("account_new.add_to_team", name="dana") in f for f in scr.frames)
    assert terminal.passwd == []


def test_a_password_is_handed_to_passwd_on_the_terminal(terminal):
    _declare()
    terminal.answer["passwd"] = 10
    scr = _team_screen("1", "+", "dana", ENTER, "1", "x", "y", ESC, "n", ESC, "q")
    assert terminal.passwd == [["sudo", "passwd", "dana"]]
    assert all("passwd" not in c for c, _ in terminal.ran)
    result = next(f for f in scr.frames if t("account_new.title", name="dana") in f and "✖" in f)
    assert "code 10: no password set; dana stays locked" in result.replace("\n", " ")
    assert _made_events()[0]["rc"] == 10


def test_no_at_the_question_runs_nothing(terminal):
    _declare()
    scr = _team_screen("1", "+", "dana", ENTER, "3", "x", "n", ESC, "q")
    assert terminal.ran == [] and _made_events() == []
    assert t("team_wizard.cancelled") in "\n".join(scr.frames)


def test_esc_on_the_commands_runs_nothing(terminal):
    _declare()
    _team_screen("1", "+", "dana", ENTER, "3", ESC, ESC, "q")
    assert terminal.ran == []


def test_a_bad_name_is_refused_with_the_rule(terminal):
    _declare()
    scr = _team_screen("1", "+", "Dana", ENTER, ESC, "q")
    assert terminal.ran == []
    assert "lowercase letter" in "\n".join(scr.frames)


def test_the_first_failure_stops_the_rest(terminal):
    _declare()
    terminal.answer[1] = (9, "useradd: group dana exists")
    terminal.facts = _facts(home_mode=0o755, mode_from="umask")         # two commands: chmod follows
    scr = _team_screen("1", "+", "dana", ENTER, "3", "x", "y", ESC, ESC, "q")
    assert len(terminal.ran) == 1
    text = "\n".join(scr.frames)
    assert "useradd: group dana exists" in text and t("account_new.not_found", name="dana") in text
    assert t("account_new.not_run") in text and "    sudo chmod 700 /home/dana" in text
    assert _made_events()[0]["effect"] == "not_done"


def test_an_open_home_is_closed_and_said(terminal, host):
    _declare()
    terminal.facts = _facts(home_mode=0o755, mode_from="umask")
    scr = _team_screen("1", "+", "dana", ENTER, "3", "x", "y", ESC, "n", ESC, "q")
    assert ["sudo", "chmod", "700", "/home/dana"] in [c for c, _ in terminal.ran]
    assert "(UMASK in /etc/login.defs, no HOME_MODE)" in "\n".join(scr.frames).replace("\n", " ")


def test_a_key_account_s_key_is_chosen_among_the_caller_s(terminal, host, tmp_path, monkeypatch):
    # v0.50.0 (asked by the user, 11 December 2026) — the keys of the account
    # running BOB offered (here its agent's), never only a line to paste.
    from bob import ssh_keys as K
    monkeypatch.setattr(K, "agent_public_keys", lambda: ("listed", [K.parse_pub(KEY)]))
    _declare()
    scr = _team_screen("1", "+", "dana", ENTER, "2", ENTER, "x", "y", ESC, "n", ESC, "q")
    listing = next(f for f in scr.frames if "Paste a public key line…" in f)
    assert "dana@example.invalid" in listing and "agent" in listing
    _path, text = terminal.key_seen
    assert text == KEY + "\n"


def test_busybox_reads_its_star_on_stdin(terminal):
    _declare()
    terminal.facts = _facts(tool="adduser", usermod=False, shell="/bin/sh", home_mode=0o2755, mode_from="busybox")
    _team_screen("1", "+", "dana", ENTER, "2", "G", ENTER, KEY, ENTER, "x", "y", ESC, "n", ESC, "q")
    assert (["sudo", "chpasswd", "-e"], b"dana:*\n") in terminal.ran


def test_without_sudo_or_doas_nothing_is_made(terminal, monkeypatch):
    _declare()
    monkeypatch.setattr(team, "run_prefix", lambda: None)
    scr = _team_screen("1", "+", ESC, "q")
    assert t("account_new.no_privilege") in "\n".join(scr.frames)


def test_yes_adds_it_to_the_team(terminal, monkeypatch):
    _declare()
    _team_screen("1", "+", "dana", ENTER, "3", "x", "y", ESC, "y", " ", ENTER, ESC, ESC, "q")
    assert "dana" in team.load().members


def test_the_pick_list_ends_on_a_new_account(terminal):
    _declare()
    n = len(team.candidate_accounts(team.load()))
    scr = _team_screen("1", "n", *([DOWN] * (n + 1)), ENTER, "dana", ENTER, "3", "x", "y", ESC,
                       " ", ENTER, ESC, ESC, "q")
    assert "➕ " + t("account_new.pick_row") in scr.frames[2]
    if n == 0:
        assert "useradd" not in scr.frames[2]           # the row makes it: no command to copy
    assert "dana" in team.load().members


def test_a_typed_name_no_account_has_is_offered(terminal):
    _declare()
    n = len(team.candidate_accounts(team.load()))
    scr = _team_screen("1", "n", *([DOWN] * n), ENTER, "dana", ENTER, "y", "3", "x", "y", ESC,
                       " ", ENTER, ESC, ESC, "q")
    assert any(t("account_new.offer", name="dana") in f for f in scr.frames)
    assert "dana" in team.load().members


def test_declined_nothing_is_made_nor_added(terminal):
    _declare()
    n = len(team.candidate_accounts(team.load()))
    _team_screen("1", "n", *([DOWN] * n), ENTER, "dana", ENTER, "n", ESC, "q")
    assert terminal.ran == [] and "dana" not in team.load().members


def test_the_screens_are_in_the_key_table():
    from bob.tui import key_table
    topics = [s for _w, screens in key_table.SCREENS for s, _k in screens]
    assert "account_access" in topics and "account_new" in topics


# --- the key read back, as root only ----------------------------------------------------------------

def test_the_key_is_read_back_as_root(monkeypatch, tmp_path):
    from bob.tui import account_new
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys").write_text(KEY + "\n")
    monkeypatch.setattr("os.geteuid", lambda: 0)
    assert account_new.key_back(str(tmp_path), KEY) is True
    assert account_new.key_back(str(tmp_path), KEY.replace("dana", "eve")) is False
    assert account_new.key_back(str(tmp_path / "none"), KEY) is None


def test_the_key_is_not_claimed_read_by_the_person_s_account(monkeypatch, tmp_path):
    from bob.tui import account_new
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys").write_text(KEY + "\n")
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    assert account_new.key_back(str(tmp_path), KEY) is None


@pytest.mark.parametrize("read, said", [(None, "account_new.key_not_read"), (True, "account_new.key_read"),
                                        (False, "account_new.key_missing")])
def test_the_result_says_what_was_read(read, said):
    from bob.tui import account_new
    steps = AC.plan("dana", "key", _facts(), "/k.pub")
    ran = [(s, 0, "") for s in steps]
    m = AC.Made(True, 1001, "dana", "/bin/bash", "/home/dana", 0o700)
    text = "\n".join(x for x, _k in account_new.result_lines(t, "dana", "key", ran, steps, ["sudo"], m, read))
    assert t(said, name="dana") in text


def test_as_root_feeds_only_what_it_is_given(monkeypatch):
    """busybox's chpasswd -e reads NAME:* on its input; any other command
    gets nothing piped — sudo or doas reads the terminal itself."""
    from tests.test_v0450_root_relaunch import _Curses as _RCurses
    from tests.test_v0450_root_relaunch import _Runner
    from tests.test_v0450_root_relaunch import _Screen as _RScreen
    _RCurses.calls = []
    monkeypatch.setitem(sys.modules, "curses", _RCurses)
    runner = _Runner()
    switch._as_root(_RScreen([]), ["sudo", "chpasswd", "-e"], runner=runner, stdin=b"dana:*\n")
    switch._as_root(_RScreen([]), ["sudo", "useradd", "dana"], runner=runner)
    assert runner.seen[0][1]["input"] == b"dana:*\n"
    assert "input" not in runner.seen[1][1] and "stdin" not in runner.seen[1][1]


# --- the team's group in bold (asked by the user, 11 December 2026) ------------------------------------

class _Recorder:
    def __init__(self):
        self.pieces = []

    def addstr(self, row, col, text, attr=0):
        self.pieces.append((text, attr))


@pytest.mark.parametrize("has_color", [True, False])
def test_a_strong_piece_is_bold_in_its_line_s_colour(has_color):
    from bob import _names
    from bob.tui import fixlog
    curses = SimpleNamespace(A_BOLD=1 << 21, color_pair=lambda n: n << 8, error=Exception)
    scr = _Recorder()
    line_attr = 7 << 8
    fixlog.put_marked(scr, curses, 0, 0, "group: " + _names.strong("zgroup") + " — it reads", line_attr,
                      has_color, 120)
    assert scr.pieces == [("group: ", line_attr), ("zgroup", line_attr | curses.A_BOLD), (" — it reads", line_attr)]
    assert _names.plain(_names.strong("zgroup")) == "zgroup"


def test_the_team_s_group_is_in_bold_on_the_team_screen(terminal, monkeypatch):
    from bob import _names
    from bob.tui import fixlog
    seen = []
    real = fixlog.put_marked

    def spy(stdscr, curses, row, col, text, *a, **k):
        seen.append(text)
        return real(stdscr, curses, row, col, text, *a, **k)
    monkeypatch.setattr(fixlog, "put_marked", spy)
    _declare()
    _team_screen("1", ESC, "q")
    assert any(_names.strong("bob") + " — it reads" in s for s in seen)


def test_a_piece_after_an_emoji_starts_after_its_two_columns():
    """The notepads' list (user's screen, 11 December 2026): the name, placed
    one column short after 📓, hid the space between them."""
    from bob import _names
    from bob.tui import fixlog

    class _At(_Recorder):
        def addstr(self, row, col, text, attr=0):
            self.pieces.append((col, text))
    curses = SimpleNamespace(A_BOLD=1, color_pair=lambda n: n, error=Exception)
    scr = _At()
    fixlog.put_marked(scr, curses, 0, 0, "  📓 " + _names.mark("zeub's notepad") + "  you", 0, True, 120)
    assert scr.pieces == [(0, "  📓 "), (5, "zeub's notepad"), (19, "  you")]


def test_a_private_notepad_is_said_private_not_permission_denied(monkeypatch):
    """The user, master, on zeub's notepad (11 December 2026): "Cannot read
    zeub: Permission denied". Private to its owner until a right is given (B-052)."""
    from bob import notepads as N
    from bob.tui import notepads as screen_np

    def never(name):
        raise AssertionError("not read: the rights already say no")
    monkeypatch.setattr(N, "read_text", never)
    pad = SimpleNamespace(name="zeub", is_team=False, mine=0)
    said = screen_np._read(None, _Curses, t, False, pad)
    assert said.startswith("✖") and "private to zeub" in said and "with p" in said


def test_with_nothing_to_ask_the_steps_run_on_bob_s_screen_stdin_and_all(terminal, monkeypatch):
    """v0.51.0 (asked by the user, 12 December 2026: no black screen,
    "everywhere") — useradd, chpasswd -e…: on BOB's screen when sudo will ask
    nothing, what a step reads given to it there too."""
    recorder = switch._as_root
    monkeypatch.setattr(switch, "_quietly",
                        lambda stdscr, command, stdin=None: recorder(stdscr, command, stdin=stdin))

    def no_terminal(*a, **kw):
        raise AssertionError("the terminal was handed over")
    monkeypatch.setattr(switch, "_as_root", no_terminal)
    _declare()
    terminal.facts = _facts(tool="adduser", usermod=False, shell="/bin/sh", home_mode=0o2755, mode_from="busybox")
    _team_screen("1", "+", "dana", ENTER, "2", "G", ENTER, KEY, ENTER, "x", "y", ESC, "n", ESC, "q")
    assert (["sudo", "chpasswd", "-e"], b"dana:*\n") in terminal.ran

