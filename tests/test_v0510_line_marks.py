"""v0.51.0 (asked by the user, 12 December 2026: "Avec l'option « i directive
sheet », il serait bien de signaler les lignes qui comportent un warning
(ligne de couleur avec le ⚠)") — i's list of a file's lines marks the lines
the file's view marks: ⚠ (✖ for an ALERT) after the number, the row in that
colour; none outside an open file view (the audit never run again for it).
"""

from __future__ import annotations

from bob import _names
from bob import config_files as C
from bob.scoring import Finding, FindingLevel
from bob.tui import config as screen
from bob.tui import pick
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import ENTER, ESC
from tests.test_v0510_cups_screens import cups, flat  # noqa: F401 — CUPS's files, seamed


def test_the_rows_take_the_colour_given_unless_marked():
    out = pick.rows(["a", "b", "c"], {2}, set(), "", numbered=False, kinds={0: "warn", 2: "alert"})
    assert [k for _t, k in out] == ["warn", "body", "marked"]


def test_line_puts_the_glyph_and_the_colour_on_the_lines_given(monkeypatch):
    got = {}

    def choose(stdscr, curses, t, has_color, title, head, items, **kw):
        got.update(items=items, kinds=kw["kinds"])
        return None
    monkeypatch.setattr(pick, "choose", choose)
    pick.line(None, None, t, False, "T", "# c\nA 1\nB 2\nC 3\n", tones={2: "warn", 4: "alert"})
    raw = _names.as_is
    assert got["items"] == [f"2 ⚠ {raw('A 1')}", f"3   {raw('B 2')}", f"4 ✖ {raw('C 3')}"]
    assert got["kinds"] == {0: "warn", 2: "alert"}
    pick.line(None, None, t, False, "T", "A 1\n", tones=None)
    assert got["items"] == [f"1  {raw('A 1')}"] and got["kinds"] == {}


def test_i_marks_the_lines_the_file_s_view_marks(cups, monkeypatch):
    monkeypatch.setattr(C, "findings", lambda tool, t: [
        Finding(level=FindingLevel.WARN, message="Browsing is on", key="cups.browsing_on")])
    scr = run("5", "1", ENTER, "i", ESC, ESC, ESC, ESC, "q")
    view = next(f for f in flat(scr) if "Browsing No" in f and "Browsing is on" in f)
    assert "4 ⚠ Browsing No" in view
    lines = next(f for f in flat(scr) if "Browsing No" in f and "Browsing is on" not in f)
    assert "4 ⚠ Browsing No" in lines and "1 LogLevel debug" in lines
    # The view left: nothing kept for a later list.
    assert screen._FOUND == {}


def test_without_an_open_view_no_mark_and_no_audit(monkeypatch):
    monkeypatch.setattr(C, "findings", lambda tool, t: (_ for _ in ()).throw(AssertionError("audit run")))

    class F:
        tool = "cups"
    assert screen.line_tones(t, F())("Browsing Yes\n") == {}
