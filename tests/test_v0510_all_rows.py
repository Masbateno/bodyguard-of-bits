"""v0.51.0 (asked by the user, 12 December 2026) — in ``bob --manage-team``,
"une ligne placée avant le premier utilisateur appelée tous les
utilisateurs / all users, pour pouvoir attribuer les mêmes attributs à tout
le monde en un seul coup"; and the notepads' permissions (p) "à tous les
utilisateurs d'un coup ou à chacun indépendamment, mais sur un seul écran".
Driven key by key on the fake screens that raise when their keys run out.
"""

from __future__ import annotations

from bob import i18n, team
from bob import notepads as N
from tests.test_v0430_team_screen import DOWN, ENTER, ESC, _english, declare, run  # noqa: F401 — fixtures
from tests.test_v0450_notepads import _Curses, _Screen, decl, pads, screen  # noqa: F401 — fixtures

UP = 1001


# --- the team -----------------------------------------------------------------

def test_the_row_of_all_users_stands_above_the_first_member(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=["audit"], m2=[])
    scr = run(monkeypatch, ENTER, ESC, "q")
    frame = scr.frames[1]
    assert "👥  All users — the 2 member(s): their attributes at once" in frame
    assert frame.index("All users") < frame.index(" 1  m1")


def test_enter_on_it_grants_an_attribute_to_every_member_at_once(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=["audit"], m2=[])
    # The cursor starts on m1: up to the row of all, Enter; its boxes: all, audit…
    scr = run(monkeypatch, ENTER, UP, ENTER, DOWN, " ", ENTER, ESC, ESC, "q")
    assert any("Attributes of m1, m2" in f for f in scr.frames)
    assert team.load().members == {"m1": ["audit"], "m2": ["audit"]}
    # Held by both, ticked at the start: unticked, taken from both.
    run(monkeypatch, ENTER, UP, ENTER, DOWN, " ", ENTER, ESC, ESC, "q")
    assert team.load().members == {"m1": [], "m2": []}


def test_enter_on_a_member_still_opens_that_member_alone(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=[], m2=[])
    scr = run(monkeypatch, ENTER, ENTER, ESC, ESC, "q")
    assert any("Attributes of m1" in f and "m1, m2" not in f for f in scr.frames)


def test_space_on_it_marks_every_member_then_none(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=["audit"], m2=["audit"], m3=["audit"])
    run(monkeypatch, ENTER, UP, " ", "d", "y", ESC, "q")
    assert team.load().members == {}
    declare(m1=["audit"], m2=["audit"])
    scr = run(monkeypatch, ENTER, UP, " ", " ", ESC, "q")
    assert " ✔👥  All users" in scr.frames[3] and " ✔ 1  m1" in scr.frames[3]
    assert " ✔" not in scr.frames[4]


# --- every member's rights on every notepad, on one screen ------------------------
# Asked by the user (12 December 2026): "il faut que dans le même écran on puisse
# établir les permissions bloc-notes de tous le monde vers tous les blocs-notes".
# The fixture's team: master, alice, bob2 — each with a notepad. Rows: All users,
# alice, bob2, master; columns: All notepads, alice, bob2, master.

LEFT, RIGHT = _Curses.KEY_LEFT, _Curses.KEY_RIGHT


def _grid(screen, monkeypatch, *keys):
    applied = []
    monkeypatch.setattr(team, "_actor", lambda: "master")
    monkeypatch.setattr(N, "set_rights", lambda name, account, rights, decl, t, rec:
                        applied.append((name, account, rights)) or f"{account} {rights}")
    # Down to alice's notepad (the secret notepad's row, then the team's), p:
    # the cursor on alice's row, in alice's column.
    scr = _Screen([_Curses.KEY_DOWN, _Curses.KEY_DOWN, ord("p"), *keys, 27, 27])
    screen.run(scr, _Curses, i18n.t, False)
    return scr, sorted(applied)


def test_the_grid_shows_every_member_against_every_notepad(screen, monkeypatch):
    scr, _applied = _grid(screen, monkeypatch)
    frame = scr.frames[3]
    assert "Who may read or write which notepad" in frame
    assert "next rights" in frame                # Space named for what it does
    head = next(ln for ln in frame.splitlines() if "All notepads (3)" in ln)
    assert head.index("alice") < head.index("bob2") < head.index("master")
    rows = [ln.split() for ln in frame.splitlines() if ln.split()[:1] in (["alice"], ["bob2"], ["master"])]
    # Its own notepad: ·, the cursor's cell in brackets; no access elsewhere.
    assert rows == [["alice", "—", "[·]", "—", "—"], ["bob2", "—", "—", "·", "—"], ["master", "—", "—", "—", "·"]]


def test_the_grid_reads_the_rights_each_acl_holds(screen, monkeypatch, decl):
    from tests.test_v0450_notepads import _Log
    N.set_rights("alice", "bob2", N.R, decl, i18n.t, _Log())
    scr, _applied = _grid(screen, monkeypatch)
    row = next(ln.split() for ln in scr.frames[3].splitlines() if ln.split()[:1] == ["bob2"])
    assert row == ["bob2", "~", "r", "·", "—"]


def test_a_cell_sets_one_member_on_one_notepad(screen, monkeypatch):
    # Down to bob2, right to bob2's own column (refused), left back to alice's, Space twice, Enter.
    scr, applied = _grid(screen, monkeypatch, DOWN, RIGHT, ord(" "), LEFT, ord(" "), ord(" "), 10)
    assert applied == [("alice", "bob2", N.R | N.W)]
    assert any("bob2's own notepad: its owner always reads and writes it" in f for f in scr.frames)


def test_the_row_of_all_users_sets_a_notepad_for_everyone(screen, monkeypatch):
    _scr, applied = _grid(screen, monkeypatch, UP, ord(" "), 10)
    assert applied == [("alice", "bob2", N.R), ("alice", "master", N.R)]


def test_the_column_of_all_notepads_sets_a_member_everywhere(screen, monkeypatch):
    _scr, applied = _grid(screen, monkeypatch, DOWN, LEFT, ord(" "), 10)
    assert applied == [("alice", "bob2", N.R), ("master", "bob2", N.R)]


def test_the_corner_sets_everyone_on_every_notepad(screen, monkeypatch):
    _scr, applied = _grid(screen, monkeypatch, UP, LEFT, ord(" "), 10)
    assert applied == [("alice", "bob2", N.R), ("alice", "master", N.R), ("bob2", "alice", N.R),
                       ("bob2", "master", N.R), ("master", "alice", N.R), ("master", "bob2", N.R)]


def test_rights_that_differ_are_said_and_walk_from_no_access(screen, monkeypatch):
    # bob2 → read and write on alice's (two Spaces), up: the row of all says they
    # differ; Space → no access for both (where differing rights start), Space → read for both, Enter.
    scr, applied = _grid(screen, monkeypatch, DOWN, ord(" "), ord(" "), UP, UP, ord(" "), ord(" "), 10)
    assert any("[~]" in f for f in scr.frames)
    assert applied == [("alice", "bob2", N.R), ("alice", "master", N.R)]


# --- a member holding every attribute: said in two words --------------------------
# Asked by the user (12 December 2026): "au lieu d'afficher la liste complète …
# on pourrait simplement mettre « tous les attributs / all attributes »".

def test_every_attribute_held_is_said_all_attributes(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=list(team.ATTRIBUTES), m2=["audit"])
    scr = run(monkeypatch, ENTER, ESC, "q")
    row = next(ln for ln in scr.frames[1].splitlines() if " 1  m1" in ln)
    assert row.rstrip().endswith("all attributes") and "edit:ssh" not in row
    assert next(ln for ln in scr.frames[1].splitlines() if " 2  m2" in ln).rstrip().endswith("audit")


def test_one_attribute_short_the_list_is_named(monkeypatch):
    monkeypatch.setattr(team, "_account_exists", lambda n: True)
    declare(m1=[a for a in team.ATTRIBUTES if a != "fix:*"])
    scr = run(monkeypatch, ENTER, ESC, "q")
    row = next(ln for ln in scr.frames[1].splitlines() if " 1  m1" in ln)
    assert "all attributes" not in row and "audit, note" in row


def test_the_legend_wraps_on_a_narrow_screen(screen, monkeypatch):
    """Measured in the bench (12 December 2026): cut at the terminal's edge."""
    monkeypatch.setattr(_Screen, "getmaxyx", lambda self: (30, 80))
    scr, _applied = _grid(screen, monkeypatch)
    assert "their own notepad · ~ differ" in " ".join(scr.frames[3].split())
