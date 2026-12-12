"""v0.51.0 — found by the user (12 December 2026), ``sudo python3 -m bob
--bob-tui``: every attribute granted from the team's screen stopped BOB with
"Fatal error: [Errno 0] Refused: team.command: argument 'args' refused".
0.51.0's new attributes (services, edit:cups, edit:kernel) made the list 259
characters; root's side took no word longer than 254. A list of known
attributes now crosses whole, any other long word is still refused; and a
refusal of root's side is said on the status line, never a fatal error.
Run through the real ``answer`` (JSON up, pickle down), as
test_v0460_team_screens_split.py does.
"""

from __future__ import annotations

import pytest

from bob import _collector as C, i18n, team
from tests.test_v0460_team_screens_split import ME, _english, _sent, _Wire, declare  # noqa: F401 — fixtures

EVERY = ",".join(team.ATTRIBUTES)


def test_every_attribute_crosses_to_root_in_one_word(monkeypatch):
    assert len(EVERY) > 254                     # the case the user met
    declare(master="alice")
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    _Wire().dialog("team.command", {"args": ["grant", ME, EVERY]}, lambda q: True, lambda s: None)
    assert team.load().members[ME] == list(team.ATTRIBUTES)


@pytest.mark.parametrize("word", [
    "x" * 255,                                  # no attribute at all
    EVERY[:250] + ",bogus" + "x" * 10,          # one unknown among them
    EVERY + ",audit",                           # longer than every attribute joined
])
def test_any_other_long_word_is_still_refused(word):
    reply = _sent("team.command", args=["grant", ME, word])
    assert reply[:2] == ("err", "Refused"), reply


def test_a_refusal_of_root_s_side_is_said_on_the_screen_not_fatal(monkeypatch):
    from bob.tui import team as screen

    def refused(args, t, ask=None, say=None):
        raise C.CollectionFailed("Refused", "team.command: argument 'args' refused")
    monkeypatch.setattr(team, "command", refused)
    said = screen._command(None, None, i18n.t, ["grant", ME, "audit"])
    assert "argument 'args' refused" in said
