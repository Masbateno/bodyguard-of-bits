"""v0.45.0 — B-058: ``bob --bob-tui`` without root, ``r`` relaunches it as root.

Asked by the user (28 November 2026): on the screen that says a wizard needs
root, offer root interactively, on a key announced in the message. Decided
with the user the same day: the whole menu is relaunched as root (``sudo bob
--bob-tui=SCREEN``, ``bob`` by its name — the command shown is the one run),
opened on the wizard asked for; key ``r``; leaving that menu ends this session
too; a command that ends otherwise is said, and the screen stays.

Screens are driven on a fake screen that RAISES (a BaseException) when its
keys run out — a fake screen answering a default key looped forever on 20
November and took the workstation down.
"""

from __future__ import annotations

import signal
import subprocess
import sys
from types import SimpleNamespace

import pytest

from bob import _privilege, cli, i18n
from bob.tui import _keys
from bob.tui import switch


class _Curses:
    A_BOLD, A_REVERSE, A_NORMAL, A_DIM, A_UNDERLINE = 1, 2, 0, 4, 8
    KEY_UP, KEY_DOWN, KEY_PPAGE, KEY_NPAGE, KEY_ENTER = 1001, 1002, 1003, 1004, 1005
    KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END, KEY_BACKSPACE, KEY_DC = 1006, 1007, 1008, 1009, 1010, 1011
    KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5 = 265, 266, 267, 268, 269
    COLOR_BLACK, COLOR_RED, COLOR_GREEN, COLOR_YELLOW = 0, 1, 2, 3
    COLOR_BLUE, COLOR_MAGENTA, COLOR_CYAN, COLOR_WHITE = 4, 5, 6, 7
    calls: "list[str]" = []

    class error(Exception):
        pass

    @staticmethod
    def curs_set(_n):
        return 0

    @staticmethod
    def color_pair(n):
        return n << 8

    @staticmethod
    def has_colors():
        return False

    @classmethod
    def def_prog_mode(cls):
        cls.calls.append("def_prog_mode")

    @classmethod
    def endwin(cls):
        cls.calls.append("endwin")

    @classmethod
    def reset_prog_mode(cls):
        cls.calls.append("reset_prog_mode")


class _KeysRanOut(BaseException):
    """BaseException: the code under test may catch Exception."""


class _Screen:
    def __init__(self, keys):
        self._keys = list(keys)
        self.rows: "dict[int, str]" = {}
        self.frames: "list[str]" = []

    def getmaxyx(self):
        return 30, 140

    def erase(self):
        self.rows.clear()

    clear = erase

    def addstr(self, row, col, text, attr=0):
        line = self.rows.get(row, "")
        self.rows[row] = line[:col].ljust(col) + text + line[col + len(text):]

    def addnstr(self, row, col, text, n, attr=0):
        self.addstr(row, col, text[:n], attr)

    def move(self, *_a):
        pass

    def clrtoeol(self):
        pass

    def keypad(self, *_a):
        pass

    def refresh(self):
        _Curses.calls.append("refresh")
        self.frames.append(self.frame())

    def getch(self):
        self.frames.append(self.frame())
        if not self._keys:
            raise _KeysRanOut("the screen asked for one key more than the test gave")
        return self._keys.pop(0)

    def frame(self) -> str:
        return "\n".join(self.rows[k] for k in sorted(self.rows))


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    _Curses.calls = []
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    yield
    i18n.init(before)


@pytest.fixture
def host(monkeypatch):
    """A host without root, with *tools* installed (sudo by default)."""
    def make(tools=("sudo",), euid=1000):
        monkeypatch.setattr(_privilege, "privilege_prefix",
                            lambda: "sudo" if "sudo" in tools else ("doas" if "doas" in tools else "sudo"))
        monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name in tools else None)
        monkeypatch.setattr(switch.os, "geteuid", lambda: euid)
    make()
    return make


class _Runner:
    def __init__(self, code=0, err=b""):
        self.code, self.err, self.seen = code, err, []

    def __call__(self, command, **kw):
        self.seen.append((command, kw, signal.getsignal(signal.SIGINT)))
        return SimpleNamespace(returncode=self.code, stderr=self.err)


# --- the command ---------------------------------------------------------------------

def test_the_command_names_bob_opens_the_screen_and_keeps_the_language(host):
    assert switch.relaunch("logs", "fr") == ["sudo", "bob", "--bob-tui=logs", "--french"]
    assert switch.relaunch("cron", "en") == ["sudo", "bob", "--bob-tui=cron", "--english"]


def test_doas_where_only_doas_is(host):
    host(tools=("doas",))
    assert switch.relaunch("logs", "en")[0] == "doas"


def test_no_command_without_sudo_or_doas(host):
    host(tools=())
    assert switch.relaunch("logs", "en") is None


# --- the screen ----------------------------------------------------------------------

def test_the_refusal_announces_r_and_the_exact_command(host):
    scr = _Screen([27])
    assert switch.said(scr, i18n.t, "logs", "This screen needs root") is None
    frame = scr.frame()
    assert "r relaunches the whole menu through sudo, on this screen, with:" in frame
    assert "    sudo bob --bob-tui=logs --english" in frame
    assert "r relaunch with root" in frame and "Esc back" in frame


def test_the_sentence_names_the_tool_the_command_runs(host):
    """v0.46.0 — the relaunched menu runs as the calling account (B-055 step 4):
    the sentence names the tool shown below it, never "as root"."""
    host(tools=("doas",))
    scr = _Screen([27])
    switch.said(scr, i18n.t, "logs", "This screen needs root")
    frame = scr.frame()
    assert "r relaunches the whole menu through doas, on this screen, with:" in frame
    assert "    doas bob --bob-tui=logs --english" in frame and "as root" not in frame


def test_without_sudo_or_doas_the_screen_stays_as_before(host):
    host(tools=())
    scr = _Screen([ord("r"), 27])          # r is not announced: it does nothing
    assert switch.said(scr, i18n.t, "logs", "why") is None
    assert "relaunch" not in scr.frame()


def test_as_root_already_r_is_not_offered(host):
    host(euid=0)
    runner = _Runner()
    assert switch.said(_Screen([ord("r"), 27]), i18n.t, "logs", "why", runner=runner) is None
    assert runner.seen == []


def test_r_runs_the_command_shown_and_a_clean_end_ends_this_session(host):
    runner = _Runner(code=0)
    scr = _Screen([ord("r"), ord("y")])
    assert switch.said(scr, i18n.t, "logs", "why", runner=runner) == 0
    (command, kw, _sigint), = runner.seen
    assert command == switch.relaunch("logs") == ["sudo", "bob", "--bob-tui=logs", "--english"]
    assert kw["stderr"] is subprocess.PIPE and kw["check"] is False
    # Measured on the test Mint: without a refresh after reset_prog_mode,
    # curses.wrapper's endwin() failed (exit 3); the screen emptied first, so
    # the refusal does not flash before BOB ends.
    assert _Curses.calls[-4:] == ["def_prog_mode", "endwin", "reset_prog_mode", "refresh"]
    assert scr.frames[-1].strip() == ""


def test_the_password_goes_to_sudo_alone(host):
    """Nothing is piped to the command's input: sudo reads the terminal."""
    runner = _Runner()
    switch.said(_Screen([ord("r"), ord("y")]), i18n.t, "logs", "why", runner=runner)
    kw = runner.seen[0][1]
    assert "stdin" not in kw and "input" not in kw


def test_ctrl_c_goes_to_the_command_not_to_this_session(host):
    before = signal.getsignal(signal.SIGINT)
    runner = _Runner()
    switch.said(_Screen([ord("r"), ord("y")]), i18n.t, "logs", "why", runner=runner)
    command, kw, during = runner.seen[0]
    assert during == signal.SIG_IGN                    # this session ignores it meanwhile
    assert signal.getsignal(signal.SIGINT) == before   # and takes it back after
    try:
        kw["preexec_fn"]()                             # the child: back to the default
        assert signal.getsignal(signal.SIGINT) == signal.SIG_DFL
    finally:
        signal.signal(signal.SIGINT, before)


def test_a_command_that_ends_otherwise_is_said_and_the_screen_stays(host):
    runner = _Runner(code=1, err=b"[sudo] something\nsudo: bob: command not found\n")
    scr = _Screen([ord("r"), ord("y"), 27])
    assert switch.said(scr, i18n.t, "logs", "why", runner=runner) is None
    frame = scr.frames[-1]
    assert "The command ended with code 1: still without root." in frame
    assert "sudo: bob: command not found" in frame


def test_a_command_that_cannot_start_is_said_too(host):
    def missing(command, **kw):
        raise FileNotFoundError(2, "No such file or directory", command[0])
    scr = _Screen([ord("r"), ord("y"), 27])
    assert switch.said(scr, i18n.t, "logs", "why", runner=missing) is None
    assert "code 127" in scr.frames[-1]


def test_what_the_command_wrote_is_shown_without_its_escapes(host):
    runner = _Runner(code=1, err=b"\x1b]0;title\x07sudo: denied\n")
    scr = _Screen([ord("r"), ord("y"), 27])
    switch.said(scr, i18n.t, "logs", "why", runner=runner)
    assert "\x1b" not in scr.frames[-1] and "sudo: denied" in scr.frames[-1]


def test_french(host):
    i18n.init("fr")
    scr = _Screen([27])
    switch.said(scr, i18n.t, "cron", "Cet écran demande root")
    frame = scr.frame()
    assert "r relance tout le menu par sudo, sur cet écran, avec :" in frame
    assert "    sudo bob --bob-tui=cron --french" in frame
    assert "r relancer avec root" in frame


# --- the switcher --------------------------------------------------------------------

def _launch(launched, plan):
    def launch(target, *_a):
        launched.append(target)
        step = plan.pop(0)
        if isinstance(step, int):
            return step
        raise _keys.SwitchScreen(step)
    return launch


def test_leaving_the_root_menu_ends_this_session_with_its_code(monkeypatch):
    monkeypatch.setattr(switch.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(switch, "said", lambda *a, **k: 0)
    launched = []
    rc = switch.run(object(), "explain", {}, None, i18n.t, launch=_launch(launched, ["logs"]))
    assert (rc, launched) == (0, ["explain"])           # explain not reopened: BOB ends


def test_bob_tui_on_a_screen_says_its_refusal_first_then_the_menu(monkeypatch):
    monkeypatch.setattr(switch.os, "geteuid", lambda: 1000)
    seen = []
    monkeypatch.setattr(switch, "said", lambda scr, t, target, why: seen.append(target))
    monkeypatch.setattr(switch, "hub", lambda scr, t, came_from, config=None: None)
    launched = []
    rc = switch.run(object(), "logs", {}, None, i18n.t, launch=_launch(launched, []), check_first=True)
    assert (rc, seen, launched) == (0, ["logs"], [])


def test_bob_tui_on_a_screen_root_may_open_opens_it(monkeypatch):
    monkeypatch.setattr(switch.os, "geteuid", lambda: 0)
    monkeypatch.setattr(switch, "_logs_to_show", lambda uc: True)
    launched = []
    rc = switch.run(object(), "logs", {}, None, i18n.t, launch=_launch(launched, [5]), check_first=True)
    assert (rc, launched) == (5, ["logs"])


# --- the option ----------------------------------------------------------------------

@pytest.mark.parametrize("screen", ["logs", "cron", "team", "explain"])
def test_bob_tui_takes_a_screen(screen):
    config = cli.parse_args([f"--bob-tui={screen}"])
    assert config.bob_tui and config.bob_tui_start == screen


def test_bob_tui_alone_opens_the_menu():
    config = cli.parse_args(["--bob-tui"])
    assert config.bob_tui and config.bob_tui_start is None


def test_an_unknown_screen_is_refused():
    with pytest.raises(cli.CLIError, match="team, cron, logs, config, explain"):
        cli.parse_args(["--bob-tui=shell"])


def test_the_parser_knows_the_switchers_screens():
    assert cli.BOB_TUI_SCREENS == switch.TARGETS


def test_root_is_its_own_key_and_conflicts_with_nothing_on_its_screen():
    assert _keys.conflicts(switch._SAID_ROOT_KEYS) == []


class _Screen80(_Screen):
    def getmaxyx(self):
        return 24, 80


@pytest.mark.parametrize("lang, screen", [("en", "logs"), ("fr", "cron")])
def test_the_command_is_written_in_full_at_80_columns(host, lang, screen):
    """Measured in a pty (28 November 2026): after the sentence, at 80
    columns, the command lost its last word. It has a line of its own."""
    i18n.init(lang)
    scr = _Screen80([27])
    switch.said(scr, i18n.t, screen, "why")
    command = " ".join(switch.relaunch(screen))
    assert any(row.strip() == command for row in scr.frame().splitlines())


def test_an_older_bob_on_roots_path_is_explained(host):
    """Tried by the user (28 November 2026): root's bob was 0.44.0, which
    exits 3 on --bob-tui=logs. The screen says what that means and the
    command that still opens the wizard."""
    runner = _Runner(code=3, err=b"Error: Unknown option: '--bob-tui=logs'\n")
    scr = _Screen([ord("r"), ord("y"), 27])
    switch.said(scr, i18n.t, "logs", "why", runner=runner)
    frame = scr.frames[-1]
    assert "The command ended with code 3" in frame and "Unknown option: '--bob-tui=logs'" in frame
    assert "an older BOB" in frame and "sudo bob --manage-logs" in frame


def test_another_failure_is_not_called_an_older_bob(host):
    runner = _Runner(code=1, err=b"sudo: 3 incorrect password attempts\n")
    scr = _Screen([ord("r"), ord("y"), 27])
    switch.said(scr, i18n.t, "logs", "why", runner=runner)
    assert "older BOB" not in scr.frames[-1]


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_the_older_bob_lines_fit_80_columns(host, lang):
    i18n.init(lang)
    runner = _Runner(code=3, err=b"Error: Unknown option: '--bob-tui=logs'\n")
    scr = _Screen80([ord("r"), ord("y"), 27])
    switch.said(scr, i18n.t, "logs", "why", runner=runner)
    rows = [r.rstrip() for r in scr.frames[-1].splitlines()]
    assert "    sudo bob --manage-logs" in rows
    for key in ("switch.relaunch_older", "switch.relaunch_older_then"):
        assert "  " + i18n.t(key) in rows
