"""v0.45.0 — a test message wherever BOB mails (bob/mail_probe.py).

Asked by the user (29 November 2026): "--test-email" everywhere an email can
be sent — --manage-cron (its address book, a job's addresses) and the masters'
mail of --manage-team. The checks are --test-email's: a valid address, a
sendmail binary, a real hand-over whose answer is said as it is (accepted is
not delivered). A test for a master is traced with the account, never the
address: the team reads the admin journal, the addresses are root's alone.
"""

from __future__ import annotations

import io
import sys

import pytest

from bob import i18n, journals, mail_probe, team, team_mail
from bob.tui import _chrome


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    from bob import config
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "book")
    monkeypatch.setattr(mail_probe.shutil, "which", lambda name: "/usr/sbin/sendmail")
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


@pytest.fixture
def sent(monkeypatch):
    """Messages handed over (to, subject, plain); a False answer to refuse."""
    class _Sent(list):
        answer = True
    box = _Sent()

    def send(to, subject, html, plain):
        box.append((to, subject, plain))
        return box.answer
    monkeypatch.setattr(mail_probe, "_send", send)
    return box


def _traces():
    return [e.data for e in journals.load("admin").events if e.kind == "config"]


# --- the test itself ------------------------------------------------------------------------------

def test_a_test_message_is_handed_over_said_and_traced(sent):
    ok, said = mail_probe.send_test("ops@example.com", t, "cron")
    assert ok and "Test accepted by sendmail for ops@example.com" in said
    assert "accepted is not delivered" in said
    [(to, subject, body)] = sent
    assert to == "ops@example.com" and subject.startswith("BOB — test message from ")
    assert "can send the reports of its scheduled audits to this address" in body
    assert _traces()[-1]["op"] == "test_email" and _traces()[-1]["value"] == "ops@example.com"


def test_a_master_s_test_is_traced_with_the_account_not_the_address(sent):
    ok, _said = mail_probe.send_test("alice@example.com", t, "masters", account="alice")
    assert ok and "its team's mail to the masters" in sent[0][2]
    assert _traces()[-1]["value"] == "alice"
    assert "alice@example.com" not in journals.path("admin").read_text()


@pytest.mark.parametrize("case, expected", [
    ("bad", "Not an email address: nope"),
    ("offline", "--offline: no test message sent."),
    ("no_sendmail", "No sendmail on this machine"),
    ("refused", "sendmail refused the test for ops@example.com"),
    ("raises", "The test message could not be sent: boom"),
])
def test_what_stops_a_test_is_said_and_nothing_traced(monkeypatch, sent, case, expected):
    if case == "no_sendmail":
        monkeypatch.setattr(mail_probe.shutil, "which", lambda name: None)
    if case == "refused":
        sent.answer = False
    if case == "raises":
        monkeypatch.setattr(mail_probe, "_send", lambda *a: (_ for _ in ()).throw(OSError("boom")))
    ok, said = mail_probe.send_test("nope" if case == "bad" else "ops@example.com", t, "cron",
                                    offline=case == "offline")
    assert not ok and expected in said
    assert _traces() == []
    if case in ("bad", "offline", "no_sendmail"):
        assert sent == []


# --- --manage-cron: the address book and a job's addresses ----------------------------------------

class _Out(BaseException):
    pass


class _Screen:
    """Raises once its keys run out: a screen asking one key more fails the
    test instead of looping (a default key looped forever on 20 November)."""

    def __init__(self, keys):
        self._keys = list(keys)
        self.drawn: "list[str]" = []

    def getmaxyx(self):
        return 30, 120

    def erase(self):
        pass

    clear = refresh = erase

    def addstr(self, row, col, text, attr=0):
        self.drawn.append(text)

    def addnstr(self, row, col, text, n, attr=0):
        self.drawn.append(text[:n])

    def move(self, *_a):
        pass

    def clrtoeol(self):
        pass

    def keypad(self, *_a):
        pass

    def getch(self):
        if not self._keys:
            raise _Out()
        return self._keys.pop(0)

    get_wch = getch


@pytest.fixture
def cron_screen(monkeypatch):
    from tests.test_v0320_manage_logs_peer import _FakeCurses
    monkeypatch.setitem(sys.modules, "curses", _FakeCurses)
    from bob.config import EmailStore
    for address in ("ops@example.com", "dev@example.org"):
        EmailStore.load().add(address)
    return _Screen


def test_e_in_the_address_book_tests_the_address_under_the_cursor(cron_screen, sent):
    from bob.tui import cron
    scr = cron_screen([ord("j"), ord("e"), 27])
    cron._curses_email_store_sub(scr, t)
    assert [s[0] for s in sent] == ["dev@example.org"]
    assert any("e test mail" in x for x in scr.drawn)
    assert any("Test accepted by sendmail for dev@example.org" in x for x in scr.drawn)


def test_e_among_a_job_s_addresses_tests_and_ticks_nothing(cron_screen, sent):
    from bob.tui import cron
    scr = cron_screen([ord("e"), 10])
    assert cron._curses_email_list_sub(scr, "", t) == ""
    assert [s[0] for s in sent] == ["ops@example.com"]
    assert any("e test mail" in x for x in scr.drawn)


def test_a_refused_test_is_said_refused(cron_screen, sent):
    from bob.tui import cron
    sent.answer = False
    scr = cron_screen([ord("e"), 27])
    cron._curses_email_store_sub(scr, t)
    assert any(_chrome.refused("sendmail refused the test for ops@example.com") in x for x in scr.drawn)


def test_the_text_address_book_tests_by_number(monkeypatch, capsys, sent):
    from bob.config import EmailStore
    from bob.cron import _manage
    for address in ("ops@example.com", "dev@example.org"):
        EmailStore.load().add(address)
    monkeypatch.setattr("sys.stdin", io.StringIO("e 2\ne 9\nq\n"))
    _manage._manage_email_store(t)
    out = capsys.readouterr().out
    assert "e 1      send a test message to address 1" in out
    assert [s[0] for s in sent] == ["dev@example.org"]
    assert "✔ Test accepted by sendmail for dev@example.org" in out
    assert "✖ Not an address number (1 to 2)." in out


def test_a_member_without_config_is_asked_first_and_nothing_goes(monkeypatch, cron_screen, sent):
    """The team's perimeter, as --test-email asks it: abandoned, nothing sent."""
    from bob.tui import cron
    decl = team.Declaration(master="alice", members={"dave": ["audit"]})
    team.write(decl)
    monkeypatch.setattr(team, "_actor", lambda: "dave")
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    scr = cron_screen([ord("e"), ord("n"), 27])
    cron._curses_email_store_sub(scr, t)
    assert sent == []
    assert [e.data["outcome"] for e in __import__("bob.team_journal", fromlist=["x"]).load().events
            if e.kind == "attempt"] == ["abandoned"]


# --- --manage-team's text menu --------------------------------------------------------------------

def test_the_team_menu_tests_your_own_address(monkeypatch, capsys, sent):
    from bob import team_wizard
    decl = team.Declaration(master="alice", mail={"alice": "alice@example.com"})
    team.write(decl)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    monkeypatch.setattr("sys.stdin", io.StringIO("q\n"))
    team_wizard.run(t)
    out = capsys.readouterr().out
    number = next(ln.split()[0] for ln in out.splitlines() if "Send a test message to your address" in ln)
    monkeypatch.setattr("sys.stdin", io.StringIO(f"{number}\nq\n"))
    team_wizard.run(t)
    assert [s[0] for s in sent] == ["alice@example.com"]
    assert "✔ Test accepted by sendmail for alice@example.com" in capsys.readouterr().out
    team_mail.OFFLINE = True
    try:
        monkeypatch.setattr("sys.stdin", io.StringIO(f"{number}\nq\n"))
        team_wizard.run(t)
        assert len(sent) == 1 and "✖ --offline: no test message sent." in capsys.readouterr().out
    finally:
        team_mail.OFFLINE = False
