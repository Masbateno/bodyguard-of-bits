"""v0.45.0 — ``--manage-team``'s fourth choice: the masters and their mail.

B-045 and B-049 on the screen (decided with the user, 22 and 29 November
2026): every change through the very commands — ``--team master``,
``handover``, ``mail``, ``mail-when``, ``mail-at`` — the screen staying, the
outcome on the status line. Driven key by key on a fake screen that RAISES a
BaseException when its keys run out: the cron choice screen it opens catches
Exception, and a fake screen answering a default key looped forever on
20 November.
"""

from __future__ import annotations

import sys

import pytest

from bob import i18n, team
from bob import journals as J
from bob.tui import team as screen

ENTER, ESC, DOWN, UP = 10, 27, 1002, 1001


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

    @staticmethod
    def init_pair(*_a):
        pass

    @staticmethod
    def start_color():
        pass

    @staticmethod
    def use_default_colors():
        pass


class _KeysRanOut(BaseException):
    pass


class _Screen:
    def __init__(self, keys):
        self._keys = list(keys)
        self.rows: "dict[int, str]" = {}
        self.frames: "list[str]" = []

    def getmaxyx(self):
        return 40, 150

    def erase(self):
        self.rows.clear()

    clear = erase

    def addstr(self, row, col, text, attr=0):
        # v0.50.0 — *col* counts the terminal's columns, as curses does: an
        # emoji takes two (bob/tui/fixlog.put_marked places its pieces so).
        from bob.output import _visual_width as width

        def cut(s, cols):
            used = 0
            for i, ch in enumerate(s):
                if used >= cols:
                    return i
                used += width(ch)
            return len(s)
        line = self.rows.get(row, "")
        head = line[:cut(line, col)]
        tail = line[len(head):]
        self.rows[row] = head + " " * max(0, col - width(head)) + text + tail[cut(tail, width(text)):]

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

    def get_wch(self):
        k = self.getch()
        return chr(k) if k < 256 else k


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(team, "_account_exists", lambda name: True)
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    yield
    i18n.init(before)


@pytest.fixture(autouse=True)
def book(monkeypatch, tmp_path):
    """The address book of --manage-cron, the test's own (never the host's)."""
    from bob import config
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "book")

    def _fill(*addresses):
        for address in addresses:
            config.EmailStore.load().add(address)
        return config.EmailStore.load().all()
    return _fill


def keys(*items):
    out = []
    for item in items:
        out += [ord(c) for c in item] if isinstance(item, str) else [item]
    return out


def run(monkeypatch, *items, actor="alice"):
    monkeypatch.setattr(team, "_actor", lambda: actor)
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, i18n.t) == 0
    return scr


def declare(co=(), mail=None, when="", at="", **members):
    decl = team.Declaration(master="alice", co_masters=list(co), mail=dict(mail or {}),
                            mail_when=when, mail_at=at,
                            members={k: list(v) for k, v in members.items()})
    digest = team.write(decl)
    J.append("team", "team", op="init", account="alice", attributes=[], digest=digest,
             mail_digest=decl.mail_digest)


def test_the_fourth_choice_shows_the_masters_and_their_mail(monkeypatch):
    declare(co=["carol"], mail={"carol": "carol@example.com"})
    scr = run(monkeypatch, "4", ESC, "q")
    assert "4  ✉ The masters (alice, carol) and their mail: the first of the day" in scr.frames[0]
    shown = scr.frames[1]
    assert "★ alice" in shown and "no address — nothing mailed" in shown and "← you" in shown
    assert "★ carol" in shown and "mailed at carol@example.com" in shown
    assert "When: the first of the day, and a daily summary" in shown and "Daily summary at: 23:59" in shown
    assert "No daily summary scheduled." in shown and "At most 3 masters" in shown
    assert "t hand over" in shown and "h help" in shown


def test_enter_on_your_row_chooses_your_address_in_your_address_book(monkeypatch, book):
    book("ops@example.com", "alice@example.com")
    declare()
    scr = run(monkeypatch, "4", ENTER, DOWN, DOWN, ENTER, ESC, "q")
    assert team.load().mail == {"alice": "alice@example.com"}
    picker = next(f for f in scr.frames if "Your address, from your address book" in f)
    assert "— no address: no more mail" in picker and "ops@example.com" in picker
    assert "the one of --manage-cron" in picker and "readable by root alone" in picker
    assert any("alice is mailed at alice@example.com" in f for f in scr.frames)


def test_n_adds_an_address_to_the_book_then_enter_chooses_it(monkeypatch, book):
    declare()
    scr = run(monkeypatch, "4", ENTER, "n", "alice@example.com", ENTER, ENTER, ESC, "q")
    assert team.load().mail == {"alice": "alice@example.com"} and book() == ["alice@example.com"]
    assert any("alice@example.com added to your address book" in f for f in scr.frames)


def test_a_bad_address_is_refused_and_not_added(monkeypatch, book):
    declare()
    scr = run(monkeypatch, "4", ENTER, "n", "not-an-address", ENTER, ESC, ESC, "q")
    assert book() == [] and team.load().mail == {}
    assert any("Not an email address: not-an-address" in f for f in scr.frames)


def test_the_first_row_stops_your_mail_and_esc_changes_nothing(monkeypatch, book):
    book("alice@example.com")
    declare(mail={"alice": "alice@example.com"})
    run(monkeypatch, "4", ENTER, ESC, ESC, "q")
    assert team.load().mail == {"alice": "alice@example.com"}
    scr = run(monkeypatch, "4", ENTER, UP, ENTER, ESC, "q")       # the cursor starts on the current one
    assert team.load().mail == {} and any("✔ alice@example.com" in f for f in scr.frames)


def test_an_address_set_before_the_book_held_it_is_shown_current(monkeypatch, book):
    declare(mail={"alice": "old@example.com"})
    scr = run(monkeypatch, "4", ENTER, ESC, ESC, "q")
    assert any("✔ old@example.com" in f for f in scr.frames) and book() == []


def test_h_opens_the_address_book_help(monkeypatch):
    declare()
    scr = run(monkeypatch, "4", ENTER, "h", ESC, ESC, ESC, "q")
    assert any("help — Your address, from your address book" in f and "never the address" in f
               for f in scr.frames)


def test_another_master_s_address_is_theirs(monkeypatch):
    declare(co=["carol"])
    scr = run(monkeypatch, "4", DOWN, ENTER, ESC, "q")
    assert any("Only carol declares their own address" in f for f in scr.frames)
    assert team.load().mail == {}


def test_d_removes_the_master_under_the_cursor_after_asking(monkeypatch):
    declare(co=["carol"])
    run(monkeypatch, "4", DOWN, "d", "y", ESC, "q")
    decl = team.load()
    assert team.masters(decl) == ["alice"] and decl.members == {"carol": []}


def test_when_is_chosen_from_the_four(monkeypatch):
    declare()
    run(monkeypatch, "4", DOWN, ENTER, "3", ESC, "q")        # the row after the masters; 3: summary only
    assert team.load().mail_when == "summary"


def test_the_summary_time_is_typed(monkeypatch):
    declare()
    scr = run(monkeypatch, "4", DOWN, DOWN, ENTER, "07:30", ENTER, ESC, "q")
    assert team.load().mail_at == "07:30"
    assert any("Daily summary at: 07:30" in f for f in scr.frames)


def test_t_hands_your_role_over_the_members_offered_first(monkeypatch):
    declare(dave=["audit"])
    scr = run(monkeypatch, "4", "t", ENTER, "y", ESC, "q")
    assert any("The team's members first" in f for f in scr.frames)
    decl = team.load()
    assert team.masters(decl) == ["dave"] and decl.members == {"alice": []}


def test_n_by_a_member_is_refused_and_written(monkeypatch):
    declare(dave=["equipe"], erin=[])
    scr = run(monkeypatch, "4", "n", ENTER, ESC, "q", actor="dave")
    assert any("dave is not a master of the team" in f for f in scr.frames)
    assert [e.data["outcome"] for e in J.load("team").events if e.kind == "attempt"] == ["refused"]


def test_h_opens_the_masters_help(monkeypatch):
    declare()
    scr = run(monkeypatch, "4", "h", ESC, ESC, "q")
    assert any("help — The masters and their mail" in f and "never the last" in f for f in scr.frames)


def test_the_team_list_shows_every_master(monkeypatch):
    declare(co=["carol"], dave=["audit"])
    scr = run(monkeypatch, "1", ESC, "q")
    shown = scr.frames[1]
    assert "★ alice" in shown and "★ carol" in shown and " 1  dave" in shown


# --- a test message (asked by the user, 29 November 2026) ---------------------------------------

@pytest.fixture
def sent(monkeypatch):
    from bob import mail_probe
    box = []
    monkeypatch.setattr(mail_probe.shutil, "which", lambda name: "/usr/sbin/sendmail")
    monkeypatch.setattr(mail_probe, "_send", lambda to, *a: box.append(to) or True)
    return box


def test_e_on_a_master_s_row_tests_their_address(monkeypatch, sent):
    declare(co=["carol"], mail={"carol": "carol@example.com"})
    scr = run(monkeypatch, "4", "e", DOWN, "e", ESC, "q")
    assert sent == ["carol@example.com"]
    assert any("alice has no address: no test message to send" in f for f in scr.frames)
    assert any("Test accepted by sendmail for carol@example.com" in f for f in scr.frames)
    assert "e test mail" in scr.frames[1]


def test_e_in_the_address_book_tests_the_address_under_the_cursor(monkeypatch, book, sent):
    book("ops@example.com")
    declare()
    scr = run(monkeypatch, "4", ENTER, "e", DOWN, "e", ESC, ESC, "q")
    assert sent == ["ops@example.com"] and team.load().mail == {}
    assert any("put the cursor on an address to test it" in f for f in scr.frames)


# --- v0.49.0 (B-073, asked by the user, 5 December 2026) — the time row only
# for a sending choice that includes a daily summary --------------------------


@pytest.mark.parametrize("when, shown", [("each", False), ("off", False), ("first", True), ("summary", True)])
def test_the_summary_time_row_shows_only_for_a_choice_with_a_summary(monkeypatch, when, shown):
    declare(when=when, at="07:30")
    frame = run(monkeypatch, "4", ESC, "q").frames[1]
    assert "When: " + i18n.t(f"team.mail_when.{when}") in frame
    assert ("Daily summary at: 07:30" in frame) is shown


def test_the_cursor_does_not_stop_on_a_hidden_time_row(monkeypatch):
    declare(when="each")
    # Two steps down from the only master stay on "When": Enter opens its choice.
    scr = run(monkeypatch, "4", DOWN, DOWN, ENTER, ESC, ESC, "q")
    assert any("Mail the masters:" in f for f in scr.frames)
    assert not any("Daily summary at" in f for f in scr.frames)


def test_the_time_recorded_is_kept_and_shown_again_with_a_summary(monkeypatch):
    declare(when="each", at="07:30")
    scr = run(monkeypatch, "4", DOWN, ENTER, "2", ESC, "q")       # 2: the first of the day, and a summary
    decl = team.load()
    assert decl.mail_when == "" and decl.mail_at == "07:30"        # "first" is the default, written as ""
    assert "Daily summary at: 07:30" in scr.frames[-2]
