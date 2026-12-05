"""v0.45.0 (B-059) — h opens the help of the screen it is pressed on.

Asked by the user (29 November 2026): on every wizard screen, main or below,
a help that goes straight to the point and explains the screen's context —
for example, that the team attribute ``note`` is about the notes on audit
reports, not the notepads. Decided with the user: ``h`` everywhere; the
history of a report's host moves from ``h`` to ``i``. Text input and y/n
confirmations take no help: every printable key there is typed.
"""

from __future__ import annotations

import ast
import importlib
import json
import re
import sys
from pathlib import Path

import pytest

from bob import i18n
from bob.tui import _keys

ROOT = Path(__file__).resolve().parent.parent

#: Every screen that reads its keys through a tuple, and the tuples without
#: help: text input and y/n confirmation (every printable key is typed there),
#: the help screen itself, and _EDIT_KEYS (kept, read by no screen).
_MODULES = ("bob.tui.team", "bob.tui.notepads", "bob.tui.journals", "bob.tui.fixlog",
            "bob.tui.cron", "bob.tui.switch", "bob.manage_logs", "bob.explain")
_NO_HELP = {
    ("bob.tui.fixlog", "_NOTE_INPUT_KEYS"), ("bob.tui.cron", "_CONFIRM_KEYS"),
    ("bob.tui.cron", "_INPUT_KEYS"), ("bob.tui.cron", "_EDIT_KEYS"),
    ("bob.manage_logs", "_INPUT_KEYS"), ("bob.manage_logs", "_PATH_INPUT_KEYS"),
}


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def _locale(lang):
    return json.loads((ROOT / "bob" / "locales" / f"{lang}.json").read_text(encoding="utf-8"))


def _topics_in_code() -> "set[str]":
    """The topics the screens name: _help.handled/show(…, "topic") and topic="…"."""
    found: "set[str]" = set()
    for path in [*(ROOT / "bob" / "tui").glob("*.py"), ROOT / "bob" / "manage_logs.py",
                 ROOT / "bob" / "explain.py"]:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.FunctionDef):     # def _checks(…, topic="member")
                a = node.args
                for arg, default in zip(a.args[len(a.args) - len(a.defaults):] + a.kwonlyargs,
                                        a.defaults + a.kw_defaults, strict=True):
                    if arg.arg == "topic" and isinstance(default, ast.Constant) \
                            and isinstance(default.value, str):
                        found.add(default.value)
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if isinstance(f, ast.Attribute) and f.attr in ("handled", "show") and \
                    isinstance(f.value, ast.Name) and f.value.id == "_help":
                # handled(act, stdscr, curses, t, has_color, topic); show(stdscr, …, topic)
                for arg in node.args[5 if f.attr == "handled" else 4:]:
                    found |= {c.value for c in ast.walk(arg)
                              if isinstance(c, ast.Constant) and isinstance(c.value, str)}
            for kw in node.keywords:
                if kw.arg == "topic":
                    found |= {c.value for c in ast.walk(kw.value)
                              if isinstance(c, ast.Constant) and isinstance(c.value, str)}
    return found


# --- the keys ---------------------------------------------------------------------------------

def test_h_is_help_and_the_history_moved_to_i():
    assert _keys._LITERAL[_keys.HELP] == (ord("h"), ord("H"))
    assert _keys._LITERAL[_keys.HISTORY] == (ord("i"), ord("I"))
    assert _keys._GLYPH[_keys.HELP] == "h" and _keys._GLYPH[_keys.HISTORY] == "i"


def test_every_wizard_screen_offers_help():
    missing = []
    for name in _MODULES:
        mod = importlib.import_module(name)
        for attr, value in vars(mod).items():
            if attr.endswith("KEYS") and isinstance(value, tuple) and value \
                    and all(isinstance(a, str) for a in value) \
                    and (name, attr) not in _NO_HELP and _keys.HELP not in value:
                missing.append(f"{name}.{attr}")
    assert not missing


def test_the_numbered_menus_offer_help():
    from bob.tui import cron
    assert _keys.HELP in cron._menu_keys(4)


def test_no_screen_binds_h_to_anything_but_help():
    for name in _MODULES:
        for attr, value in vars(importlib.import_module(name)).items():
            if attr.endswith("KEYS") and isinstance(value, tuple) and _keys.HELP in value:
                others = [a for a in value if a != _keys.HELP and not a.startswith(_keys._PICK)
                          and ord("h") in _keys._LITERAL.get(a, ())]
                assert not others, f"{name}.{attr}: {others}"


# --- the texts --------------------------------------------------------------------------------

@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_topic_a_screen_names_has_its_text(lang):
    helps = _locale(lang)["screen_help"]
    used = _topics_in_code()
    assert len(used) >= 30
    for topic in used:
        assert helps[topic]["title"].strip() and len(helps[topic]["body"]) > 40, topic
    assert "{screen}" in helps["title"]


def test_no_help_text_is_left_without_its_screen():
    assert set(_locale("en")["screen_help"]) - {"title"} == _topics_in_code()
    assert set(_locale("fr")["screen_help"]) == set(_locale("en")["screen_help"])


@pytest.mark.parametrize("lang,report,pads", [
    ("en", "notes on audit reports", "not the notepads"),
    ("fr", "notes sur les rapports d'audit", "pas les blocs-notes"),
])
def test_the_team_help_says_note_is_about_report_notes(lang, report, pads):
    """The case the user met: ``note`` read as the notepads."""
    d = _locale(lang)
    team = d["screen_help"]["team"]["body"]
    assert report in team and pads in team
    assert "rapport d'audit" in d["screen_help"]["member"]["body"] if lang == "fr" \
        else "audit report" in d["screen_help"]["member"]["body"]
    label = d["team_tui"]["attr"]["note"]
    assert ("audit report" in label and "notepads" in label) if lang == "en" \
        else ("rapport d'audit" in label and "blocs-notes" in label)


def test_the_screen_keys_the_help_names_are_the_screens_own():
    """A help that names a key the screen does not take misleads: each
    ``x does`` of the journals' help is a key of the journals' list."""
    from bob.tui import journals
    body = _locale("en")["screen_help"]["journals"]["body"]
    named = set(re.findall(r"(?:^|\. |\n)([a-z]) [a-z]+s ", body))
    glyphs = {_keys._glyph(a) for a in journals._LIST_KEYS if _keys.base(a) in _keys._GLYPH}
    assert named and named <= glyphs, named - glyphs


def test_a_heading_line_is_drawn_as_a_title():
    from bob.tui import _help
    rows = _help.lines("x", lambda key, **_: "# Keys\nEnter opens\n\nEsc back")
    assert rows == [("  Keys", "title"), ("  Enter opens", "body"), ("", "body"), ("  Esc back", "body")]


# --- the screen, key by key ----------------------------------------------------------------
# A fake screen that RAISES (a BaseException) when its keys run out: a fake
# screen answering a default key looped forever on 20 November.

class _Curses:
    A_BOLD, A_REVERSE, A_NORMAL, A_DIM, A_UNDERLINE = 1, 2, 0, 4, 8
    KEY_UP, KEY_DOWN, KEY_PPAGE, KEY_NPAGE, KEY_ENTER = 1001, 1002, 1003, 1004, 1005
    KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END, KEY_BACKSPACE, KEY_DC = 1006, 1007, 1008, 1009, 1010, 1011
    KEY_F1, KEY_F2, KEY_F3, KEY_F4, KEY_F5 = 265, 266, 267, 268, 269
    COLOR_BLACK, COLOR_RED, COLOR_GREEN, COLOR_YELLOW = 0, 1, 2, 3
    COLOR_BLUE, COLOR_MAGENTA, COLOR_CYAN, COLOR_WHITE = 4, 5, 6, 7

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


class _KeysRanOut(BaseException):
    pass


class _Screen:
    def __init__(self, keys):
        self._keys = list(keys)
        self.rows: "dict[int, str]" = {}
        self.frames: "list[str]" = []

    def getmaxyx(self):
        return 40, 160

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

    def nodelay(self, *_a):
        pass

    def refresh(self):
        pass

    def getch(self):
        self.frames.append("\n".join(self.rows[k] for k in sorted(self.rows)))
        if not self._keys:
            raise _KeysRanOut("the screen asked for one key more than the test gave")
        return self._keys.pop(0)


@pytest.fixture
def curses_stub(monkeypatch):
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    return _Curses


def test_h_on_the_journals_opens_their_help_and_esc_comes_back(curses_stub, monkeypatch):
    from bob.tui import _keys as K
    from bob.tui import journals
    monkeypatch.setattr(K, "complete_escape", lambda s, c, ch: ch)
    scr = _Screen([ord("h"), 27, 27])
    journals.run(scr, _Curses, i18n.t, False)
    listing, helped, back = scr.frames
    assert "h help" in listing
    assert "help — BOB's journals" in helped and "chained to the one before" in helped
    assert "h help" not in helped and "Esc back" in helped
    assert back == listing


def test_h_on_a_member_s_attributes_says_note_is_about_report_notes(curses_stub, monkeypatch):
    from bob.tui import _help
    monkeypatch.setattr(_keys, "complete_escape", lambda s, c, ch: ch)
    scr = _Screen([27])
    _help.show(scr, _Curses, i18n.t, False, "member")
    assert "help — A member's attributes" in scr.frames[0]
    assert "attached to an audit report" in scr.frames[0] and "not the team's notepads" in scr.frames[0]


def test_another_key_than_help_is_left_to_the_screen(curses_stub):
    from bob.tui import _help
    scr = _Screen([])
    assert _help.handled(_keys.BACK, scr, _Curses, i18n.t, False, "journals") is False
    assert scr.frames == []
