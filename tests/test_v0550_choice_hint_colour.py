"""v0.55.0 — B-104: the help under a choice screen's list is information, in cyan.

Seen by the user (18 December 2026) on ``--bob-tui``'s F7 → Profile in 0.54.0:
"A profile chosen here is kept…" and "Yours would be in ~/.config/bob/profiles…"
drawn in the screen's plain white. Decided that day: cyan, as every line that
informs (``DOCUMENTS/CONVENTIONS.md``), on the three screens that have such a
help — F7's profile, ``--manage-cron``'s profile and language steps. Not
yellow: yellow is a warning or a question.

Three levels, so the next screen cannot slip past:

1. the common choice screen draws every line of its help in ``CONTEXT_INFO``
   (cyan) — the plain attribute on a terminal without colours — and neither
   its question nor its options in that colour;
2. F7's picker, driven whole, draws its two lines in cyan;
3. every call in ``bob/`` that gives a choice screen a help is listed here,
   its text read as information (a warning passed there would come out cyan,
   which it must not): a new one fails until it is read and added.

The fake screens RAISE when their keys run out — never a default key.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

from bob import i18n
from bob.tui._palette import CONTEXT_INFO, CONTEXT_PROMPT
from tests.test_v0450_masters_screen import _Curses

ROOT = Path(__file__).resolve().parent.parent
ESC = 27


class _KeysRanOut(BaseException):
    """BaseException: the screen's key reader catches Exception."""


class _Colours(_Curses):
    @staticmethod
    def has_colors():
        return True


class _Plain(_Curses):
    @staticmethod
    def has_colors():
        return False


class _Recorder:
    """Each write and its attribute; raises when the test's keys run out."""

    def __init__(self, keys, h=40, w=150):
        self._keys = list(keys)
        self._h, self._w = h, w
        self.writes: "list[tuple[int, int, str, int]]" = []

    def getmaxyx(self):
        return self._h, self._w

    def erase(self):
        pass

    clear = erase

    def refresh(self):
        pass

    def move(self, *_a):
        pass

    def clrtoeol(self):
        pass

    def addstr(self, row, col, text, attr=0):
        self.writes.append((row, col, text, attr))

    def getch(self):
        if not self._keys:
            raise _KeysRanOut("the screen asked for one key more than the test gave")
        return self._keys.pop(0)

    def get_wch(self):
        return self.getch()

    def attr_of(self, words: str) -> "set[int]":
        """The attributes every write holding *words* was drawn with."""
        return {attr for _r, _c, text, attr in self.writes if words in text}


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


def _choose(monkeypatch, curses_module, hint, *, prompt="The question:", options=("first", "second"),
            h=40, w=150):
    from bob.tui import cron
    monkeypatch.setitem(sys.modules, "curses", curses_module)
    scr = _Recorder([ESC], h, w)
    assert cron._curses_choice_screen(scr, i18n.t, "title", prompt, list(options), 0, hint=hint) is None
    return scr


# --- 1. the common choice screen ------------------------------------------------------------------

def test_every_line_of_the_help_is_cyan(monkeypatch):
    scr = _choose(monkeypatch, _Colours, "One line that informs.\nAnother one.")
    cyan = _Colours.color_pair(CONTEXT_INFO)
    assert scr.attr_of("One line that informs.") == {cyan}
    assert scr.attr_of("Another one.") == {cyan}


def test_the_help_is_not_the_prompt_s_yellow(monkeypatch):
    scr = _choose(monkeypatch, _Colours, "Information.")
    assert _Colours.color_pair(CONTEXT_PROMPT) not in scr.attr_of("Information.")


def test_neither_the_question_nor_the_options_take_the_help_s_colour(monkeypatch):
    scr = _choose(monkeypatch, _Colours, "Information.", prompt="Which one:", options=("alpha", "beta"))
    cyan = _Colours.color_pair(CONTEXT_INFO)
    for words in ("Which one:", "alpha", "beta"):
        assert scr.attr_of(words), words
        assert cyan not in scr.attr_of(words), words


def test_without_colours_the_help_is_plain(monkeypatch):
    scr = _choose(monkeypatch, _Plain, "Information.")
    assert scr.attr_of("Information.") == {_Plain.A_NORMAL}


# --- 1b. wrapped, never cut (80 columns) ---------------------------------------------------------

HELP_KEYS = ["install_cron.profile_hint", "install_cron.lang_hint",
             "audit_tui.profile_kept", "audit_tui.profile_folder",
             "audit_tui.profile_folder_none", "audit_tui.profile_folder_unread",
             "audit_tui.profile_skipped"]


def _help_rows(scr):
    cyan = _Colours.color_pair(CONTEXT_INFO)
    return [(row, col, text) for row, col, text, attr in scr.writes if attr == cyan]


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("key", HELP_KEYS)
def test_on_80_columns_every_help_is_said_whole(monkeypatch, lang, key):
    """Measured on 18 December 2026: the cron profile step's help took 85
    columns in English, 102 in French; F7's "not offered" line 84 and 100 —
    their end was cut on an 80-column terminal."""
    i18n.init(lang)
    text = i18n.t(key, folder="~/.config/bob/profiles", count=3)
    scr = _choose(monkeypatch, _Colours, text, h=40, w=80)
    rows = _help_rows(scr)
    assert " ".join(piece for _r, _c, piece in rows).split() == text.split()
    assert all(col + len(piece) <= 79 for _r, col, piece in rows), rows


def test_a_long_help_takes_rows_in_order(monkeypatch):
    i18n.init("fr")
    scr = _choose(monkeypatch, _Colours, i18n.t("install_cron.profile_hint"), h=40, w=80)
    numbers = [row for row, _c, _p in _help_rows(scr)]
    assert len(numbers) >= 2 and numbers == list(range(numbers[0], numbers[0] + len(numbers)))


def test_on_a_short_screen_the_help_stops_above_the_context_line(monkeypatch):
    from bob.tui import _chrome, cron
    words = " ".join(f"word{n}" for n in range(200))
    scr = _choose(monkeypatch, _Colours, words, h=14, w=40)
    below = _chrome.context_row(i18n.t, cron._menu_keys(2), 14, 40)
    rows = _help_rows(scr)
    assert rows, "some of the help is drawn"
    assert max(row for row, _c, _p in rows) < below


def test_f7_s_not_offered_line_whole_on_80_columns(picker, mine_unnamed):
    i18n.init("fr")
    scr = picker(h=40, w=80)
    said = " ".join(piece for _r, _c, piece in _help_rows(scr))
    assert said.split() == " ".join([i18n.t("audit_tui.profile_kept"),
                                     i18n.t("audit_tui.profile_folder_none", folder="~/.config/bob/profiles"),
                                     i18n.t("audit_tui.profile_skipped", count=1)]).split()


# --- 2. F7's picker, driven whole --------------------------------------------------------------

@pytest.fixture
def picker(monkeypatch, tmp_path):
    from bob.tui import audit
    monkeypatch.setitem(sys.modules, "curses", _Colours)
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "home")
    monkeypatch.setattr("bob.profiles._USER_PROFILES_DIR", tmp_path / "home/.config/bob/profiles")

    def _run(h=40, w=150):
        scr = _Recorder([ESC], h, w)
        audit._pick_profile(scr, i18n.t, audit.Choices())
        return scr
    return _run


@pytest.fixture
def mine_unnamed(tmp_path):
    """One .conf file whose name is not a profile's: counted, not offered."""
    d = tmp_path / "home/.config/bob/profiles"
    d.mkdir(parents=True)
    (d / "not a name!.conf").write_text("[profile]\nname = x\n")
    return d


def test_f7_s_profile_picker_says_its_two_lines_in_cyan(picker):
    scr = picker()
    cyan = _Colours.color_pair(CONTEXT_INFO)
    assert scr.attr_of("A profile chosen here is kept for the audits after, as --profile is.") == {cyan}
    assert scr.attr_of("Yours would be in ~/.config/bob/profiles (NAME.conf): none there.") == {cyan}


def test_f7_s_profile_picker_in_french_too(picker):
    i18n.init("fr")
    scr = picker()
    cyan = _Colours.color_pair(CONTEXT_INFO)
    assert scr.attr_of(i18n.t("audit_tui.profile_kept")) == {cyan}


# --- 3. every help given to a choice screen, read ----------------------------------------------

#: (file, function, the help's source) — each read as information, not a warning.
#: A new one: read its text in both locales, then add it here.
HELPS_READ = sorted([
    ("bob/tui/audit.py", "_pick_profile", '"\\n".join(hint)'),
    ("bob/tui/cron.py", "_run_install_cron_curses", 't("install_cron.profile_hint")'),
    ("bob/tui/cron.py", "_run_install_cron_curses", 't("install_cron.lang_hint")'),
])


def _helps_given() -> "list[tuple[str, str, str]]":
    """Each call in bob/ giving ``_curses_choice_screen`` a ``hint``: its file,
    the innermost function holding it, the help's source."""
    found = []
    for path in sorted((ROOT / "bob").rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            if name != "_curses_choice_screen":
                continue
            for kw in node.keywords:
                if kw.arg != "hint":
                    continue
                holder = parent.get(node)
                while holder is not None and not isinstance(holder, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    holder = parent.get(holder)
                found.append((path.relative_to(ROOT).as_posix(), holder.name if holder else "<module>",
                              ast.get_source_segment(source, kw.value)))
    return sorted(found)


def test_every_help_given_to_a_choice_screen_has_been_read():
    assert _helps_given() == HELPS_READ


@pytest.mark.parametrize("key", HELP_KEYS)
def test_the_helps_read_carry_no_warning_glyph(key):
    """A help says no ⚠/✖: one that warned would need yellow or red, not the help's cyan."""
    for lang in ("en", "fr"):
        i18n.init(lang)
        text = i18n.t(key, folder="~/x", count=1)
        assert not text.startswith("["), (lang, key)
        assert not any(g in text for g in "⚠✖"), (lang, key, text)
