"""v0.49.0 (asked by the user, 5 December 2026) — on the menu of
``bob --bob-tui``, ``t`` opens the table of every key, screen by screen.

The table is read from the very tuples each screen's banner is drawn from:
a key announced on a screen is in the table under it, and only there. The
sweep below makes a new screen's keys fail here until the table lists it (or
says why it does not: a text field, a confirmation).
"""

from __future__ import annotations

import importlib
import json
import pkgutil
from pathlib import Path

import pytest

import bob.tui
from bob import i18n
from bob.tui import _keys, key_table, switch
from tests.test_v0440_switch_screens import _Curses, _english, _Screen  # noqa: F401

_LOCALES = Path(i18n.__file__).parent / "locales"


class _Recording(_Screen):
    """The fake screen, keeping every frame drawn before a key is read."""

    def __init__(self, keys):
        super().__init__(keys)
        self.frames: "list[str]" = []

    def getch(self):
        self.frames.append(self.frame())
        return super().getch()


def _module_sets() -> "set[str]":
    mods = [importlib.import_module("bob.manage_logs"), importlib.import_module("bob.explain")]
    mods += [importlib.import_module("bob.tui." + m.name) for m in pkgutil.iter_modules(bob.tui.__path__)]
    return {f"{mod.__name__}:{name}" for mod in mods for name, val in vars(mod).items()
            if "_KEYS" in name and isinstance(val, tuple) and val and all(isinstance(x, str) for x in val)}


def test_t_on_the_menu_opens_the_table_and_esc_comes_back():
    scr = _Recording([ord("t"), 27, ord("q")])
    assert switch.hub(scr, i18n.t, None) is None
    assert "t keys" in scr.frames[0]
    table = scr.frames[1]
    assert "Every key, screen by screen" in table and "bob --bob-tui" in table
    assert "BOB's wizards" in scr.frames[2]                            # Esc: the menu again


def test_every_screen_s_keys_are_in_the_table_or_said_not_listed():
    listed = {ref for _w, screens in key_table.SCREENS for _topic, refs in screens for ref in refs
              if not ref.endswith(")")}
    module_level = _module_sets() - {"bob.tui.key_table:_KEYS"}
    assert not module_level - listed - key_table.NOT_LISTED
    assert not (listed | key_table.NOT_LISTED) - module_level        # no reference to a tuple gone


def _section(heading: str, width: int = 200) -> "list[tuple[str, str]]":
    """The (key, action) rows of the screen *heading*, read out of its box."""
    rows = [line for line, _kind in key_table.lines(i18n.t, width)]
    start = next(i for i, r in enumerate(rows) if r.startswith("  │ " + heading + " "))
    end = next(i for i in range(start, len(rows)) if not rows[i].startswith("  │"))
    return [tuple(c.strip() for c in r.split("│")[2:4]) for r in rows[start:end]]


def test_each_screen_lists_exactly_the_keys_its_banner_announces():
    i18n.init("en")
    folders = _section("Report folders")
    for action in (_keys.SELECT, _keys.CHANGE, _keys.CEILING):
        assert (_keys._glyph(action), i18n.t(_keys._label_key(action))) in folders
    assert ("d", "forget folder") in folders                            # the label of B-075, read from the tuple
    jobs = _section("Scheduled audits")
    assert ("n", "new job") in jobs and ("d", "forget folder") not in jobs


@pytest.mark.parametrize("lang", ["en", "fr"])
@pytest.mark.parametrize("width", [60, 80, 100, 160])
def test_the_table_is_ruled_and_fits_the_terminal(lang, width):
    """v0.49.0 (user, 5 December 2026: "le tableau n'est pas assez lisible, il
    faudrait le présenter sous forme de tableau délimité") — each wizard's keys
    in one box: every line of a box as wide as its frame, its rules at the same
    columns, the whole within the terminal (a cell too long goes on below)."""
    i18n.init(lang)
    try:
        drawn = [line for line, _kind in key_table.lines(i18n.t, width)]
    finally:
        i18n.init("en")
    assert max(len(line) for line in drawn) <= width - 2
    boxed = [line for line in drawn if line[2:3] in ("┌", "│", "├", "└")]
    assert sum(line[2] == "┌" for line in boxed) == len(key_table.SCREENS)
    frame = boxed[0]
    rules = [i for i, c in enumerate(frame) if c in "┌┬┐"]
    for line in boxed:
        assert len(line) == len(frame) and [i for i, c in enumerate(line) if c in "┌┬┐│├┼┤└┴┘"] == rules, line


@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_screen_named_has_its_title_in_both_languages(lang):
    help_ = json.loads((_LOCALES / f"{lang}.json").read_text(encoding="utf-8"))["screen_help"]
    topics = {topic for _w, screens in key_table.SCREENS for topic, _refs in screens}
    assert topics <= set(help_) and "key_table" in help_


def test_t_takes_no_key_another_action_holds_on_the_menu():
    assert not _keys.conflicts(switch._HUB_KEYS)
    assert _keys.KEY_TABLE in switch._HUB_KEYS
