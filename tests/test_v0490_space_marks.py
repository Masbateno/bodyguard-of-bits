"""v0.49.0 (B-074, asked by the user, 5 December 2026) — wherever Space marks
a row, the ✔ tick is shown, in addition to the colour.

Three ways lived side by side until then: ``[x]`` (a member's attributes, the
categories recorded), ``✓`` without colour (the team's lists, the accounts to
pick), ``✓`` coloured (``--manage-logs``), ``✔`` (``--manage-cron``). One now:
``✔`` and a colour — the marks' red on a list, the green of what turns on in
a box. The screens themselves are driven in test_v0430_team_screen.py and
test_v0430_team_accounts.py; this file holds what applies to all of them.
"""

from __future__ import annotations

from pathlib import Path

from bob.tui import fixlog
from bob.tui._palette import POSITIVE, marked_attr

ROOT = Path(__file__).resolve().parent.parent


class _C:
    A_BOLD, A_NORMAL, A_UNDERLINE, A_REVERSE = 1, 0, 8, 2

    @staticmethod
    def color_pair(n):
        return n << 8


def test_no_screen_draws_the_old_tick():
    """One mark: ✔. A ✓ left anywhere in BOB is a mark of the old way."""
    found = [f"{p.relative_to(ROOT)}:{i}" for p in sorted((ROOT / "bob").rglob("*.py"))
             for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if "\u2713" in line]
    assert found == []


def test_a_marked_row_and_a_ticked_box_have_their_colour():
    on_colour = fixlog._attrs(_C, True)
    assert on_colour["marked"] == marked_attr(_C, True)
    assert on_colour["on"] == (POSITIVE << 8) | _C.A_BOLD
    plain = fixlog._attrs(_C, False)            # no colour: the mark still stands out
    assert plain["marked"] == marked_attr(_C, False) == _C.A_UNDERLINE and plain["on"] == _C.A_BOLD


def test_the_conventions_say_the_tick_and_the_colour():
    en = " ".join((ROOT / "DOCUMENTS" / "CONVENTIONS.md").read_text(encoding="utf-8").split())
    fr = " ".join((ROOT / "DOCUMENTS" / "CONVENTIONS_FR.md").read_text(encoding="utf-8").split())
    assert "a \u2713 before the number" not in en and "un \u2713 devant le num" not in fr
    assert "a ✔ before the number, in addition to the colour" in en
    assert "un ✔ devant le numéro, en plus de la couleur" in fr
