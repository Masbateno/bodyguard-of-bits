"""v0.45.0 — B-050: deleting a journal's oldest archives, through BOB.

Decided with the user (27 November 2026): BOB deleted no archive in 0.44.0;
their deletion is the master's action, which they may delegate to one or more
accounts (the attribute ``archives``), and is written. Only the oldest, in one
run: a hole in the middle could not be told from a falsification. The
deletion is written first, in the journal itself — which archives, and the
digest the first line kept follows — so the chain reads as starting there; a
beginning removed any other way still breaks it.
"""

from __future__ import annotations

import json

import pytest

from bob import fix_journal as FJ
from bob import fix_witness as FW
from bob import i18n
from bob import journals as J
from bob import team


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


@pytest.fixture
def archived(monkeypatch):
    """The cron journal with several archives (a ceiling of 1500 bytes).

    The author of each line is fixed: its size decides where the journal is
    archived. Found by the full validation (29 November 2026): run from a
    systemd unit, the login uid is set and every line names its login — the
    deletion's own line then archived the journal, and these tests, green from
    a shell with no login uid, failed."""
    monkeypatch.setattr(FJ, "_operator", lambda: {"uid": 1000})
    monkeypatch.setattr(FJ, "ceiling", lambda: 1500)
    for i in range(30):
        J.append("cron", "address_added", category="carnet", address=f"ops{i}@example.com")
    names = FJ.archive_names("cron.journal")
    assert len(names) >= 4
    return names


def _delete(count):
    return FJ.delete_archives(count, name="cron.journal", genesis=J._genesis("cron"),
                              tag=J.CHANNELS["cron"][1], describe=J.witness_message)


def test_the_oldest_archives_go_and_the_chain_starts_where_the_deletion_says(archived):
    event = _delete(2)
    assert event["kind"] == "archives_deleted" and event["archives"] == archived[:2]
    assert FJ.archive_names("cron.journal") == archived[2:]
    journal = J.load("cron")
    assert journal.intact and journal.deleted["archives"] == archived[:2]
    assert journal.deleted["start"] == json.loads((FJ.DIR / archived[2]).read_text().splitlines()[0])["prev"]


def test_every_archive_can_go_the_journal_stays(archived):
    _delete(len(archived))
    assert FJ.archive_names("cron.journal") == []
    assert J.load("cron").intact


def test_a_beginning_removed_by_hand_still_breaks_the_chain(archived):
    (FJ.DIR / archived[0]).unlink()
    journal = J.load("cron")
    assert not journal.intact and journal.deleted is None


def test_a_deletion_does_not_excuse_a_later_one_by_hand(archived):
    _delete(1)
    (FJ.DIR / archived[1]).unlink()                 # the next oldest, not through BOB
    assert not J.load("cron").intact


@pytest.mark.parametrize("count", [0, 99])
def test_a_count_out_of_range_deletes_nothing(archived, count):
    with pytest.raises(FJ.FixJournalError) as err:
        _delete(count)
    assert err.value.key == "archives_count" and FJ.archive_names("cron.journal") == archived


def test_root_only(archived, monkeypatch):
    monkeypatch.setattr(FJ.os, "geteuid", lambda: FJ._JOURNAL_UID + 1)
    with pytest.raises(FJ.FixJournalError) as err:
        _delete(1)
    assert err.value.key == "needs_root"


def test_the_journal_says_it(archived):
    _delete(2)
    from bob import _names
    lines, code = J.journal_lines("cron", i18n.t)
    text = " ".join(" ".join(_names.plain(ln).split()) for ln in lines)
    assert code == 0 and "2 oldest archive(s) were deleted through BOB" in text
    assert "oldest archives deleted — 2" in text


def _witness_items_and_journal(deleted):
    from datetime import datetime
    kept_at = "2026-11-29T01:00:00+01:00"
    line = FJ.Line(number=1, kind="run", id="kept01", at=kept_at, digest="d" * 64, body="b" * 64,
                   witness="sent", append_only=None)
    journal = FJ.Journal(entries=[], seen=[line], deleted=deleted)
    old = FW.Witness(kind="run", id="gone01", digest="e" * 64, body="f" * 64,
                     at=datetime.fromisoformat("2026-11-28T10:00:00+01:00"), message="")
    kept = FW.Witness(kind="run", id="kept01", digest="d" * 64, body="b" * 64,
                      at=datetime.fromisoformat(kept_at), message="")
    return journal, FW.WitnessRead(state="ok", items=[old, kept])


def test_the_witness_does_not_count_a_deleted_archives_lines_as_removed():
    """The journal of fixes: a witness line older than the first line kept
    belonged to a deleted archive — not "removed" from the journal."""
    journal, witness = _witness_items_and_journal({"archives": ["fixes.journal.0001"]})
    assert [w.id for w in FW.verify(journal, witness, append_only=None).removed] == []


def test_the_deleted_lines_of_the_same_second_are_not_removed():
    """Measured on the real Mint: the last lines deleted and the first kept,
    written in the same second, read as removed by the clock alone. The
    deletion records its last line deleted; the system log's lines up to it
    are the deleted archives'."""
    from datetime import datetime
    same = "2026-11-29T01:00:00+01:00"
    line = FJ.Line(number=1, kind="run", id="kept01", at=same, digest="d" * 64, body="b" * 64,
                   witness="sent", append_only=None)
    journal = FJ.Journal(entries=[], seen=[line], deleted={"archives": ["x.0001"], "through": "gone02"})
    items = [FW.Witness(kind="run", id=i, digest="e" * 64, body="f" * 64,
                        at=datetime.fromisoformat(same), message="") for i in ("gone01", "gone02", "kept01")]
    assert FW.verify(journal, FW.WitnessRead(state="ok", items=items), append_only=None).removed == []


def test_a_line_after_the_cut_missing_from_the_journal_is_still_removed():
    from datetime import datetime
    same = "2026-11-29T01:00:00+01:00"
    line = FJ.Line(number=1, kind="run", id="kept01", at=same, digest="d" * 64, body="b" * 64,
                   witness="sent", append_only=None)
    journal = FJ.Journal(entries=[], seen=[line], deleted={"archives": ["x.0001"], "through": "gone01"})
    items = [FW.Witness(kind="run", id=i, digest="e" * 64, body="f" * 64,
                        at=datetime.fromisoformat(same), message="") for i in ("gone01", "kept01", "erased")]
    assert [w.id for w in FW.verify(journal, FW.WitnessRead(state="ok", items=items), append_only=None).removed] == ["erased"]


def test_the_deletion_records_its_last_line(archived):
    last = json.loads((FJ.DIR / archived[1]).read_text().splitlines()[-1])["id"]
    assert _delete(2)["through"] == last


def test_without_a_recorded_deletion_the_same_line_is_removed():
    journal, witness = _witness_items_and_journal(None)
    assert [w.id for w in FW.verify(journal, witness, append_only=None).removed] == ["gone01"]


# --- the command and the attribute ----------------------------------------------------------

def test_the_attribute_exists_for_delegation():
    assert "archives" in team.ATTRIBUTES


def test_the_command_asks_and_deletes(archived, monkeypatch):
    monkeypatch.setattr(team, "gate", lambda *a, **k: True)
    lines = J.delete_archives("cron", "2", i18n.t, ask=lambda q: True)
    assert lines == ["2 oldest archive(s) of the journal cron deleted, the deletion written in it"]
    assert FJ.archive_names("cron.journal") == archived[2:]


def test_the_command_abandoned_deletes_nothing(archived, monkeypatch):
    monkeypatch.setattr(team, "gate", lambda *a, **k: True)
    J.delete_archives("cron", "2", i18n.t, ask=lambda q: False)
    assert FJ.archive_names("cron.journal") == archived


def test_outside_the_perimeter_refused_deletes_nothing(archived, monkeypatch):
    monkeypatch.setattr(team, "gate", lambda attribute, action, t, **k: attribute != "archives")
    J.delete_archives("cron", "2", i18n.t, ask=lambda q: True)
    assert FJ.archive_names("cron.journal") == archived


def test_without_a_terminal_it_is_not_done(archived, monkeypatch):
    monkeypatch.setattr(team, "gate", lambda *a, **k: True)
    monkeypatch.setattr(J.sys.stdin, "isatty", lambda: False)
    with pytest.raises(team.TeamError) as err:
        J.delete_archives("cron", "2", i18n.t)
    assert err.value.key == "delete_archives_terminal" and FJ.archive_names("cron.journal") == archived


@pytest.mark.parametrize("args", [["delete-archives", "nope", "1"], ["delete-archives", "cron", "two"]])
def test_a_wrong_command_says_its_usage(args, capsys):
    assert J.run(args, i18n.t) == 3
    assert "delete-archives team|cron|admin|fixes N" in capsys.readouterr().err


def test_the_event_is_said_in_red():
    event = J.Event(number=1, kind="archives_deleted", at="", who={},
                    data={"archives": ["cron.journal.0001", "cron.journal.0002"]})
    from bob import _names
    assert _names.plain(J.event_text(event, i18n.t)) == \
        "oldest archives deleted — 2: cron.journal.0001, cron.journal.0002"


def test_the_witness_reader_knows_the_line():
    assert FW._HEAD.match("archives_deleted id=abcdef123456 sha256=" + "0" * 64 + " body=" + "1" * 64)


def test_the_screens_d_asks_how_many_then_deletes(archived, monkeypatch):
    from bob import manage_logs as ml
    from bob.tui import journals as TJ
    monkeypatch.setattr(team, "gate", lambda *a, **k: True)
    monkeypatch.setattr(ml, "_context_input", lambda stdscr, t, prev, prompt: "1")
    monkeypatch.setattr(ml, "_context_confirm", lambda stdscr, t, prev, q: True)
    status = TJ._delete_action(object(), i18n.t, "cron")
    assert "1 oldest archive(s) of the journal cron deleted" in status
    assert FJ.archive_names("cron.journal") == archived[1:]


def test_the_screen_says_a_journal_with_no_archive():
    from bob.tui import journals as TJ
    assert "has no archive" in TJ._delete_action(object(), i18n.t, "team")


class _KeysRanOut(BaseException):
    pass


class _Screen:
    def __init__(self, keys):
        self._keys = list(keys)

    def getmaxyx(self):
        return 30, 140

    def erase(self):
        pass

    clear = erase

    def addstr(self, *a, **k):
        pass

    def addnstr(self, *a, **k):
        pass

    def move(self, *a):
        pass

    def clrtoeol(self):
        pass

    def keypad(self, *a):
        pass

    def refresh(self):
        pass

    def getch(self):
        if not self._keys:
            raise _KeysRanOut("one key more than the test gave")
        return self._keys.pop(0)


def test_d_on_the_journals_list_acts(monkeypatch):
    """Only the keys a screen announces act — and each one it announces does."""
    import sys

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
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    from bob.tui import journals as TJ
    asked = []
    monkeypatch.setattr(TJ, "_delete_action", lambda stdscr, t, name: asked.append(name) or "")
    TJ.run(_Screen([ord("d"), 27]), _Curses, i18n.t, False)
    assert asked == [list(J.CHANNELS)[0]]


@pytest.mark.parametrize("count", [2, "all"])
def test_the_deletion_s_own_line_may_archive_the_journal_the_chain_still_reads(monkeypatch, count):
    """Lines that name their login (longer): the deletion written first
    crosses the ceiling, so the journal is archived as it is written. The
    archive born so holds the lines after those deleted, and is kept; the
    chain reads intact, starting where the deletion says."""
    monkeypatch.setattr(FJ, "_operator", lambda: {"uid": 1000, "login": "eve"})
    monkeypatch.setattr(FJ, "ceiling", lambda: 1500)
    for i in range(30):
        J.append("cron", "address_added", category="carnet", address=f"ops{i}@example.com")
    before = FJ.archive_names("cron.journal")
    n = len(before) if count == "all" else count
    _delete(n)
    after = FJ.archive_names("cron.journal")
    born = [a for a in after if a not in before]
    assert born, "the deletion's line no longer archives here: this test sees nothing"
    assert after == before[n:] + born
    journal = J.load("cron")
    assert journal.intact and journal.deleted
