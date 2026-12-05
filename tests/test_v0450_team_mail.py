"""v0.45.0 — B-045 (the masters mailed) and B-049 (co-masters, handing over).

Decided with the user:

- 22 November 2026 — a mail at the first action outside a perimeter of the
  day and a daily summary at a time of their choice (23:59 by default);
  ``each`` / ``first`` (the default) / ``summary`` / ``off``; a daily "nothing
  to report"; a systemd timer with ``Persistent=true``, cron otherwise; every
  missed mail written with its reason — the machine off, seen at the next
  boot; offline, no sendmail, on the moment; otherwise "not established",
  never guessed; a missed summary sent late, saying so.
- 29 November 2026 — each master's address in the team declaration
  (``sudo bob --team mail ADDRESS``), its change written to the team journal;
  at most three masters; only a master names or removes one; every change
  written and mailed to the other masters; never the last one removed.

The clock and the time zone are fixed (a test that reads the real clock
passed or failed by the hour, 21 November 2026).
"""

from __future__ import annotations

import io
import time as _time
from datetime import datetime, timedelta

import pytest

from bob import fix_journal as FJ
from bob import i18n, journals, team, team_mail
from bob import team_journal as TJ

#: The real _deliver, before conftest replaces it for every test.
REAL_DELIVER = team_mail._deliver

DAY = "2026-11-20"


@pytest.fixture(autouse=True)
def _english_paris(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setenv("TZ", "Europe/Paris")
    _time.tzset()
    yield
    monkeypatch.undo()
    _time.tzset()
    i18n.init(before)


@pytest.fixture(autouse=True)
def _book(monkeypatch, tmp_path):
    """The address book of --manage-cron, the test's own (never the host's)."""
    from bob import config
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "book")
    return config.EmailStore


@pytest.fixture
def clock(monkeypatch):
    """Every event written at the time set (Paris)."""
    state = {"at": f"{DAY}T10:00:00+01:00"}
    monkeypatch.setattr(FJ, "_now", lambda: state["at"])

    def _set(at):
        state["at"] = at
    return _set


@pytest.fixture
def mailed(monkeypatch):
    """Mails handed over, (to, subject, body); a reason to refuse them."""
    class _Sent(list):
        pass
    sent = _Sent()
    state = {"why": None}

    def deliver(to, subject, body):
        sent.append((to, subject, body))
        return state["why"]
    monkeypatch.setattr(team_mail, "_deliver", deliver)
    sent.refuse = lambda why: state.update(why=why)
    return sent


@pytest.fixture
def as_(monkeypatch):
    def _set(account, answer="n"):
        monkeypatch.setattr(team, "_actor", lambda: account)
        monkeypatch.setattr(team, "_interactive", lambda: True)
        monkeypatch.setattr("sys.stdin", io.StringIO(answer + "\n"))
    monkeypatch.setattr(team, "_account_exists", lambda name: name != "ghost")
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    return _set


def declare(master="alice", co=(), mail=None, when="", at="", **members):
    decl = team.Declaration(master=master, co_masters=list(co), mail=dict(mail or {}),
                            mail_when=when, mail_at=at,
                            members={k: list(v) for k, v in members.items()})
    digest = team.write(decl)
    TJ.append("team", op="init", account=master, attributes=[], digest=digest, mail_digest=decl.mail_digest)
    if mail:
        TJ.append("team", op="mail", account=master, attributes=[], value="set", digest=digest,
                  mail_digest=decl.mail_digest)
    return decl


def events(kind=None):
    return [e.data for e in TJ.load().events if kind is None or e.kind == kind]


def t(key, **kw):
    return i18n.t(key, **kw)


# --- the declaration --------------------------------------------------------------------------

def test_three_masters_and_their_addresses_are_written_and_read_back():
    decl = team.Declaration(master="alice", co_masters=["carol", "erin"],
                            mail={"alice": "alice@example.com", "erin": "erin@example.org"},
                            mail_when="summary", mail_at="07:30", members={"dave": ["audit"]})
    text, mail_text = team.render(decl), team.render_mail(decl)
    assert "master: alice\nmaster: carol\nmaster: erin\n" in text and "mail-when: summary\n" in text
    # The addresses are not in team.conf, which every account reads (29 November 2026).
    assert "@" not in text and "mail alice: alice@example.com\n" in mail_text
    back = team.parse(text, mail_text)
    assert team.masters(back) == ["alice", "carol", "erin"] and back.mail == decl.mail
    assert (back.mail_when, back.mail_at, back.members, back.unread_lines) == ("summary", "07:30", {"dave": ["audit"]}, [])


def test_a_fourth_master_an_address_of_no_master_and_a_bad_address_are_not_read():
    back = team.parse("master: a\nmaster: b\nmaster: c\nmaster: d\n"
                      "mail-when: sometimes\nmail-at: 25:00\ndave: audit\nmail c: c@example.com\n",
                      "mail dave: d@example.com\nmail a: not an address\n")
    assert team.masters(back) == ["a", "b", "c"]
    assert back.mail == {} and back.mail_when == "" and back.mail_at == ""
    assert len(back.unread_lines) == 6          # an address in team.conf is not read either


def test_a_co_master_holds_every_attribute_and_is_not_a_member():
    decl = team.parse("master: alice\nmaster: carol\ncarol: audit\n")
    assert all(team.allows(decl, "carol", a) for a in team.ATTRIBUTES)
    assert "carol" not in decl.members


def test_the_defaults_first_and_23_59():
    decl = team.Declaration(master="alice")
    assert (team.mail_when(decl), team.mail_at(decl)) == ("first", "23:59")
    assert "mail-when" not in team.render(decl) and "mail-at" not in team.render(decl)


# --- the masters (B-049) ------------------------------------------------------------------------

def test_a_master_names_a_master_written_red_and_mailed_to_the_others(as_, mailed):
    declare(co=["carol"], mail={"alice": "alice@example.com"})
    decl = team.load()
    decl.mail["carol"] = "carol@example.com"
    team.write(decl)
    as_("carol")
    lines = team.command(["master", "add", "erin"], t)
    assert team.masters(team.load()) == ["alice", "carol", "erin"]
    assert events("team")[-1]["op"] == "master_add"
    assert [to for to, _s, _b in mailed] == ["alice@example.com"]          # not the author
    assert "carol named erin master" in mailed[0][2]
    assert "erin is a master too" in lines[0]
    ev = TJ.load().events[-2]
    assert ev.kind == "team" and "\x1b" not in journals.event_text(ev, t) and \
        journals._OP_TONE["master_add"] == "bad"


def test_only_a_master_names_one_and_the_refusal_is_written(as_, mailed):
    declare(dave=["equipe"])
    as_("dave")
    with pytest.raises(team.TeamError) as exc:
        team.command(["master", "add", "erin"], t)
    assert exc.value.key == "not_master"
    assert events("attempt")[-1]["outcome"] == "refused" and events("attempt")[-1]["attribute"] == "master"
    assert team.masters(team.load()) == ["alice"]


def test_three_masters_at_most(as_):
    declare(co=["carol", "erin"])
    as_("alice")
    with pytest.raises(team.TeamError) as exc:
        team.command(["master", "add", "frank"], t)
    assert exc.value.key == "masters_full"


def test_the_last_master_is_never_removed(as_):
    declare()
    as_("alice")
    with pytest.raises(team.TeamError) as exc:
        team.command(["master", "remove", "alice"], t)
    assert exc.value.key == "last_master"


def test_a_master_removed_stays_a_member_with_nothing(as_, mailed):
    declare(co=["carol"], mail={"alice": "a@example.com"})
    decl = team.load()
    decl.mail["carol"] = "c@example.com"
    team.write(decl)
    as_("alice")
    team.command(["master", "remove", "carol"], t)
    decl = team.load()
    assert team.masters(decl) == ["alice"] and decl.members["carol"] == [] and "carol" not in decl.mail


def test_handing_over_replaces_the_master_who_stays_with_no_attribute(as_, mailed):
    declare(co=["carol"], mail={"alice": "alice@example.com"}, dave=["audit"])
    decl = team.load()
    decl.mail["carol"] = "carol@example.com"
    team.write(decl)
    as_("alice")
    team.command(["handover", "dave"], t)
    decl = team.load()
    assert team.masters(decl) == ["dave", "carol"]
    assert decl.members == {"alice": []} and "alice" not in decl.mail
    assert [to for to, _s, _b in mailed] == ["carol@example.com"]
    assert "alice handed the master role over to dave" in mailed[0][2]


@pytest.mark.parametrize("args, key", [
    (["handover", "alice"], "already_master"), (["handover", "ghost"], "no_account"),
    (["master", "add", "mail-when"], "reserved"), (["master", "remove", "dave"], "not_a_master"),
    (["master", "promote", "dave"], "usage"), (["grant", "master", "audit"], "reserved"),
])
def test_what_is_refused_is_said(as_, args, key):
    declare(dave=["audit"])
    as_("alice")
    with pytest.raises(team.TeamError) as exc:
        team.command(args, t)
    assert exc.value.key == key


def test_a_co_master_is_not_granted_attributes(as_):
    declare(co=["carol"])
    as_("alice")
    with pytest.raises(team.TeamError) as exc:
        team.command(["grant", "carol", "audit"], t)
    assert exc.value.key == "is_master"


# --- the masters' mail (B-045) ----------------------------------------------------------------

def test_a_master_declares_their_own_address_written_to_the_journal(as_):
    declare()
    as_("alice")
    assert "alice is mailed at alice@example.com" in team.command(["mail", "alice@example.com"], t)[0]
    assert team.load().mail == {"alice": "alice@example.com"}
    ev = events("team")[-1]
    assert (ev["op"], ev["account"], ev["value"]) == ("mail", "alice", "set")
    team.command(["mail", "off"], t)
    assert team.load().mail == {} and events("team")[-1]["value"] == "off"


@pytest.mark.parametrize("args, key", [(["mail", "not-an-address"], "bad_address"),
                                       (["mail-when", "hourly"], "bad_when"),
                                       (["mail-at", "24:00"], "bad_time"), (["mail"], "usage")])
def test_a_bad_value_is_refused_before_anything(as_, args, key):
    declare()
    as_("alice")
    with pytest.raises(team.TeamError) as exc:
        team.command(args, t)
    assert exc.value.key == key
    assert [e["op"] for e in events("team")] == ["init"]


def test_a_member_does_not_change_the_masters_mail(as_):
    declare(dave=["equipe"])
    as_("dave")
    with pytest.raises(team.TeamError) as exc:
        team.command(["mail-when", "each"], t)
    assert exc.value.key == "not_master"


def test_the_summary_is_scheduled_by_cron_without_systemd_and_removed_when_off(as_):
    team_mail.CRON_FILE.parent.mkdir(parents=True)
    declare()
    as_("alice")
    lines = team.command(["mail", "alice@example.com"], t)
    text = team_mail.CRON_FILE.read_text()
    assert "59 23 * * *  root " in text and text.rstrip().endswith("--team mail-summary")
    assert any(str(team_mail.CRON_FILE) in ln for ln in lines)
    team.command(["mail-at", "07:05"], t)
    assert "5 7 * * *  root " in team_mail.CRON_FILE.read_text()
    team.command(["mail-when", "off"], t)
    assert not team_mail.CRON_FILE.exists()


def test_the_cron_file_is_not_one_manage_cron_lists():
    assert not team_mail.CRON_FILE.name.startswith("bob-")


def test_with_systemd_a_persistent_timer_is_written_and_started(as_, monkeypatch):
    asked = []
    team_mail.UNIT_DIR.mkdir(parents=True)
    monkeypatch.setattr(team_mail, "_systemd", lambda: True)
    monkeypatch.setattr(team_mail, "_systemctl", lambda *a: asked.append(a))
    declare()
    as_("alice")
    lines = team.command(["mail", "alice@example.com"], t)
    timer = (team_mail.UNIT_DIR / "bob-team-mail.timer").read_text()
    assert "OnCalendar=*-*-* 23:59:00" in timer and "Persistent=true" in timer
    assert "--team mail-summary" in (team_mail.UNIT_DIR / "bob-team-mail.service").read_text()
    assert asked == [("daemon-reload",), ("enable", "--now", "bob-team-mail.timer")]
    assert "bob-team-mail.timer" in lines[-1]
    team.command(["mail", "off"], t)
    assert not (team_mail.UNIT_DIR / "bob-team-mail.timer").exists()
    assert ("disable", "--now", "bob-team-mail.timer") in asked


def test_summary_only_needs_no_timer_when_each(as_, monkeypatch):
    team_mail.CRON_FILE.parent.mkdir(parents=True)
    declare()
    as_("alice")
    team.command(["mail-when", "each"], t)
    team.command(["mail", "alice@example.com"], t)
    assert not team_mail.CRON_FILE.exists()


# --- mailed now -----------------------------------------------------------------------------------

def _outside(as_, answer="n"):
    as_("dave", answer)
    return team.gate("purge", "purge_report", t)


def test_first_mode_mails_the_first_action_of_the_day_only(as_, mailed, clock):
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    _outside(as_)
    clock(f"{DAY}T11:00:00+01:00")
    _outside(as_)
    assert len(mailed) == 1
    to, subject, body = mailed[0]
    assert to == "alice@example.com" and "dave" in subject and "outside the declared perimeter" in subject
    assert "abandoned" in body and "first action outside a perimeter today" in body
    [ev] = events("mail")
    assert (ev["what"], ev["outcome"], ev["account"]) == ("first", "sent", "alice") and "to" not in ev
    clock("2026-11-21T09:00:00+01:00")                     # the next day: the first again
    _outside(as_)
    assert len(mailed) == 2


def test_each_mode_mails_every_one(as_, mailed, clock):
    declare(mail={"alice": "alice@example.com"}, when="each", dave=["audit"])
    _outside(as_)
    _outside(as_, "y")
    assert len(mailed) == 2 and "confirmed" in mailed[1][2]


@pytest.mark.parametrize("when", ["summary", "off"])
def test_summary_and_off_mail_nothing_now(as_, mailed, when):
    declare(mail={"alice": "alice@example.com"}, when=when, dave=["audit"])
    _outside(as_)
    assert mailed == [] and events("mail") == []


def test_an_action_with_no_login_session_is_not_mailed(as_, mailed):
    declare(mail={"alice": "alice@example.com"}, when="each")
    as_(None)
    team.gate("purge", "purge_report", t)
    assert mailed == [] and events("attempt")[-1]["outcome"] == "unattributed"


def test_no_address_no_mail_and_nothing_written(as_, mailed):
    declare(dave=["audit"])
    _outside(as_)
    assert mailed == [] and events("mail") == []


def test_offline_nothing_leaves_and_it_is_written(as_, monkeypatch, capsys):
    monkeypatch.setattr(team_mail, "_deliver", REAL_DELIVER)
    monkeypatch.setattr(team_mail, "OFFLINE", True)
    monkeypatch.setattr(team_mail.shutil, "which", lambda name: pytest.fail("sendmail looked for"))
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    _outside(as_)
    [ev] = events("mail")
    assert (ev["outcome"], ev["reason"]) == ("not_sent", "offline")
    from bob import _names
    assert "mail NOT sent — first of the day to alice: offline mode (--offline)" in \
        _names.plain(journals.event_text(TJ.load().events[-1], t))


def test_no_sendmail_is_written_with_its_reason(as_, monkeypatch):
    monkeypatch.setattr(team_mail, "_deliver", REAL_DELIVER)
    monkeypatch.setattr(team_mail.shutil, "which", lambda name: None)
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    _outside(as_)
    ev = TJ.load().events[-1]
    assert ev.data["reason"] == "no_sendmail"
    from bob import _names
    assert "mail NOT sent — first of the day to alice: no sendmail" in \
        _names.plain(journals.event_text(ev, t))


def test_a_refusal_by_sendmail_is_written(as_, mailed):
    mailed.refuse("rejected")
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    _outside(as_)
    assert events("mail")[-1]["reason"] == "rejected"


def test_a_mail_that_fails_never_stops_the_action(as_, monkeypatch):
    def boom(*a):
        raise RuntimeError("smtp")
    monkeypatch.setattr(team_mail, "_after_attempt", boom)
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    assert _outside(as_, "y") is True


def test_the_mail_is_sent_where_the_attempt_is_written():
    """Under sudo bob the attempt is written by root (bob/_collector.py): the
    mail goes from there, not from the account behind sudo."""
    import inspect
    assert "team_mail.after_attempt" in inspect.getsource(TJ.append)


# --- the daily summary ------------------------------------------------------------------------------

def _paris(at):
    return datetime.fromisoformat(at).astimezone()


def _set_up(as_, clock, at=f"{DAY}T09:00:00+01:00", at_time="", **kw):
    """The masters' mail set (its own events are that day's); *at_time* the
    summary's time (23:59 by default)."""
    clock(at)
    declare(mail={"alice": "alice@example.com"}, at=at_time, **kw)


def test_nothing_to_report_is_said_every_day(as_, mailed, clock):
    _set_up(as_, clock, at="2026-11-19T09:00:00+01:00")          # the day before: its events are its own
    lines = team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"), _boots_fn=lambda: [], _booted_fn=lambda: None)
    [(_to, _s, before), (to, subject, body)] = mailed
    assert "declaration: init" in before
    assert subject == f"[BOB {team_mail._host()}] team summary, {DAY}" and "LATE" not in body
    assert "Nothing to report" in body and "chain is intact" in body
    assert events("mail")[-1]["what"] == "summary" and events("mail")[-1]["day"] == DAY
    assert "Summary for 2026-11-20" in lines[1]
    again = team_mail.summary(t, _paris(f"{DAY}T23:59:40+01:00"))
    assert len(mailed) == 2 and "nothing due" in again[0]


def test_the_day_s_actions_outside_a_perimeter_are_listed(as_, mailed, clock):
    _set_up(as_, clock, when="summary", dave=["audit"])
    clock(f"{DAY}T14:05:00+01:00")
    _outside(as_)
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    body = mailed[0][2]
    assert "14:05" in body and "outside the declared perimeter, abandoned" in body and "Nothing" not in body


def test_before_its_time_today_s_summary_is_not_due(as_, mailed, clock):
    _set_up(as_, clock, at=f"{DAY}T09:00:00+01:00")
    team_mail.summary(t, _paris(f"{DAY}T12:00:00+01:00"))
    assert mailed == [] and events("mail_missed") == []


def test_a_day_missed_machine_off_is_written_then_sent_late(as_, mailed, clock):
    _set_up(as_, clock)
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    # off from the 21st 20:00 to the 23rd 08:00: the 21st and the 22nd missed.
    boots = [(_paris(f"{DAY}T08:00:00+01:00"), _paris("2026-11-21T20:00:00+01:00")),
             (_paris("2026-11-23T08:00:00+01:00"), _paris("2026-11-23T08:01:00+01:00"))]
    clock("2026-11-23T08:01:00+01:00")
    team_mail.summary(t, _paris("2026-11-23T08:01:00+01:00"), _boots_fn=lambda: boots, _booted_fn=lambda: None)
    missed = events("mail_missed")
    assert [(m["day"], m["reason"]) for m in missed] == [("2026-11-21", "machine_off"), ("2026-11-22", "machine_off")]
    late = mailed[1:]
    assert len(late) == 2 and all("LATE" in s for _to, s, _b in late)
    assert "it was due on 2026-11-21 23:59" in late[0][2] and "the machine was off" in late[0][2]


def test_a_day_missed_with_the_machine_up_is_not_established(as_, mailed, clock):
    _set_up(as_, clock)
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    boots = [(_paris(f"{DAY}T08:00:00+01:00"), _paris("2026-11-22T10:00:00+01:00"))]
    team_mail.summary(t, _paris("2026-11-22T10:00:00+01:00"), _boots_fn=lambda: boots)
    assert events("mail_missed")[0]["reason"] == "unknown"
    assert "why is not established" in mailed[1][2]


def test_without_the_system_log_s_boots_a_later_boot_is_said_not_off(as_, mailed, clock):
    _set_up(as_, clock)
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    team_mail.summary(t, _paris("2026-11-22T10:00:00+01:00"), _boots_fn=lambda: None,
                      _booted_fn=lambda: _paris("2026-11-22T09:00:00+01:00"))
    m = events("mail_missed")[0]
    assert (m["reason"], m["detail"]) == ("started_after", "2026-11-22T09:00+01:00")
    assert "whether it was off then is not established" in mailed[1][2]


def test_a_summary_not_run_at_its_time_goes_late_the_next_morning(as_, mailed, clock):
    _set_up(as_, clock)
    team_mail.summary(t, _paris("2026-11-21T08:00:00+01:00"), _boots_fn=lambda: None, _booted_fn=lambda: None)
    assert [e["day"] for e in events("mail")] == [DAY]
    assert len(mailed) == 1 and "LATE" in mailed[0][1]


def test_a_day_planned_before_the_mail_was_set_is_never_missed(as_, mailed, clock):
    clock(f"{DAY}T23:59:30+01:00")
    declare(mail={"alice": "alice@example.com"})             # set after the 20th's 23:59
    team_mail.summary(t, _paris("2026-11-21T08:00:00+01:00"))
    assert mailed == [] and events("mail_missed") == []


def test_more_than_31_days_are_said_not_sent(as_, mailed, clock):
    _set_up(as_, clock)
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    first = len(mailed)
    lines = team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00") + timedelta(days=40), _boots_fn=lambda: None)
    assert first == 1 and "9 day(s) not summarised" in lines[0]
    assert len(mailed) == first + 31
    assert events("mail_missed")[0]["reason"] == "too_old"


def test_a_broken_chain_is_said_in_the_summary(as_, mailed, clock):
    _set_up(as_, clock)
    path = TJ.path()
    text = path.read_text().splitlines(keepends=True)
    path.write_text(text[0].replace('"init"', '"grant"') + "".join(text[1:]))
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))
    assert "chain is BROKEN" in mailed[0][2]


@pytest.mark.parametrize("when, said", [("each", "set to each action"), ("off", "set to none")])
def test_no_summary_when_not_asked(as_, mailed, clock, when, said):
    _set_up(as_, clock, when=when)
    assert said in team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"))[0] and mailed == []


def test_the_summary_runs_as_root_with_no_login_session(as_, mailed, clock, monkeypatch):
    _set_up(as_, clock)
    monkeypatch.setattr(team, "_actor", lambda: None)
    monkeypatch.setattr(team_mail, "summary", lambda t: ["ran"])
    assert team.command(["mail-summary"], t) == ["ran"]


# --- what establishes "the machine was off" ----------------------------------------------------

def test_boots_are_read_from_journalctl_json():
    from types import SimpleNamespace
    out = '[{"index":-1,"boot_id":"x","first_entry":1763622000000000,"last_entry":1763650800000000}]'
    boots = team_mail._boots(_run=lambda: SimpleNamespace(stdout=out, returncode=0))
    assert boots == [(datetime.fromtimestamp(1763622000).astimezone(), datetime.fromtimestamp(1763650800).astimezone())]


def test_the_boot_running_now_lasts_until_now():
    from types import SimpleNamespace
    out = '[{"index":-1,"first_entry":1763622000000000,"last_entry":1763625600000000},' \
          '{"index":0,"first_entry":1763650800000000,"last_entry":1763654400000000}]'
    boots = team_mail._boots(_run=lambda: SimpleNamespace(stdout=out, returncode=0))
    assert boots[1][1] >= datetime.now().astimezone() - timedelta(seconds=5)
    assert team_mail.missed_reason(datetime.now().astimezone() - timedelta(seconds=1), boots) == ("unknown", "")


@pytest.mark.parametrize("stdout, rc", [("not json", 0), ('[{"index": 0}]', 0), ("[]", 1)])
def test_boots_that_cannot_be_read_establish_nothing(stdout, rc):
    from types import SimpleNamespace
    assert team_mail._boots(_run=lambda: SimpleNamespace(stdout=stdout, returncode=rc)) is None


def test_missed_reason_polarity():
    at = _paris(f"{DAY}T23:59:00+01:00")
    covered = [(at - timedelta(hours=1), at + timedelta(hours=1))]
    assert team_mail.missed_reason(at, covered) == ("unknown", "")
    between = [(at - timedelta(days=2), at - timedelta(hours=3)), (at + timedelta(hours=8), at + timedelta(hours=9))]
    assert team_mail.missed_reason(at, between) == ("machine_off", "")
    assert team_mail.missed_reason(at, list(reversed(between))) == ("machine_off", "")   # not in time order
    assert team_mail.missed_reason(at, None, at + timedelta(hours=8))[0] == "started_after"
    assert team_mail.missed_reason(at, None, at - timedelta(hours=8)) == ("unknown", "")
    assert team_mail.missed_reason(at, None, None) == ("unknown", "")


def test_before_the_oldest_boot_the_system_log_knows_off_is_not_said():
    """The system log forgets its oldest boots (and a volatile one knows only
    this boot): a time before them is not "off"."""
    at = _paris(f"{DAY}T23:59:00+01:00")
    later = [(at + timedelta(hours=8), at + timedelta(days=1))]
    assert team_mail.missed_reason(at, later) == ("started_after", (at + timedelta(hours=8)).isoformat(timespec="minutes"))


def test_the_first_summary_catches_up_every_day_since_the_mail_was_set(as_, mailed, clock):
    _set_up(as_, clock, at="2026-11-17T09:00:00+01:00")      # never run since
    team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"), _boots_fn=lambda: None, _booted_fn=lambda: None)
    days = [e["day"] for e in events("mail")]
    assert days == ["2026-11-17", "2026-11-18", "2026-11-19", DAY]
    assert [e["late"] for e in events("mail")] == [True, True, True, False]


# --- the numbered menu (no terminal) ---------------------------------------------------------

def _menu(monkeypatch, *answers, actor="alice"):
    from bob import team_wizard
    monkeypatch.setattr(team, "_actor", lambda: actor)
    monkeypatch.setattr("sys.stdin", io.StringIO("".join(a + "\n" for a in answers)))
    assert team_wizard.run(t) == 0


def test_the_menu_offers_the_masters_and_their_mail(as_, monkeypatch, capsys):
    declare(dave=["audit"])
    _menu(monkeypatch, "q")
    out = capsys.readouterr().out
    for label in ("Name a master", "Remove a master", "Hand your master role over",
                  "Your address, as a master", "When the masters are mailed", "The daily summary's time"):
        assert label in out


def test_the_menu_names_a_master_and_sets_the_address(as_, monkeypatch, capsys):
    declare(dave=["audit"])
    _menu(monkeypatch, "q")
    out = capsys.readouterr().out
    add = next(ln.split()[0] for ln in out.splitlines() if "Name a master" in ln)
    mail = next(ln.split()[0] for ln in out.splitlines() if "Your address, as a master" in ln)
    # 1: dave, the first member; then the book is empty: 1 is "another address".
    _menu(monkeypatch, add, "1", mail, "1", "alice@example.com", "q")
    decl = team.load()
    assert team.masters(decl) == ["alice", "dave"] and decl.mail == {"alice": "alice@example.com"}
    assert _book_addresses() == ["alice@example.com"]          # added to the book too


def test_with_no_login_session_no_master_is_guessed(as_):
    declare()
    as_(None)
    with pytest.raises(team.TeamError) as exc:
        team.command(["mail", "alice@example.com"], t)
    assert exc.value.key == "no_login" and team.load().mail == {}


def test_a_timer_calling_a_missing_bob_is_not_scheduled(as_, monkeypatch):
    team_mail.CRON_FILE.parent.mkdir(parents=True)
    monkeypatch.setattr(team_mail, "_binary", lambda: ("/usr/local/bin/bob", False))
    declare()
    as_("alice")
    lines = team.command(["mail", "alice@example.com"], t)
    assert not team_mail.CRON_FILE.exists()
    assert "would call /usr/local/bin/bob, which does not exist here" in lines[-1]


def test_a_master_removed_is_told_at_the_address_they_had(as_, mailed):
    declare(co=["carol"], mail={"alice": "alice@example.com"})
    decl = team.load()
    decl.mail["carol"] = "carol@example.com"
    team.write(decl)
    as_("alice")
    team.command(["master", "remove", "carol"], t)
    assert [to for to, _s, _b in mailed] == ["carol@example.com"]
    assert "alice removed carol from the masters" in mailed[0][2]


def test_a_mail_sent_now_writes_nothing_over_a_screen(as_, mailed, capsys):
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    as_("dave")
    capsys.readouterr()
    team.gate("purge", "purge_report", t, ask=lambda q: False, say=lambda line: None)
    assert len(mailed) == 1 and capsys.readouterr().err == ""


# --- the addresses, root's alone (decided with the user, 29 November 2026) -----------------------

def test_the_addresses_are_written_0600_apart_and_removed_with_the_last(as_):
    declare()
    as_("alice")
    team.command(["mail", "alice@example.com"], t)
    assert "@" not in team.CONF.read_text()
    assert team.MAIL_CONF.read_text().endswith("mail alice: alice@example.com\n")
    assert oct(team.MAIL_CONF.stat().st_mode & 0o777) == "0o600"
    assert oct(team.CONF.stat().st_mode & 0o777) == "0o644"
    team.command(["mail", "off"], t)
    assert not team.MAIL_CONF.exists()


def test_no_address_reaches_the_team_journal(as_, mailed, clock):
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    as_("alice")
    team.command(["mail", "alice@example.org"], t)
    _outside(as_)
    assert len(mailed) == 1 and mailed[0][0] == "alice@example.org"
    raw = TJ.path().read_text()
    assert "alice@example" not in raw
    from bob import _names
    shown = "\n".join(_names.plain(journals.event_text(e, t)) for e in TJ.load().events)
    assert "address set" in shown and "mail handed to sendmail — first of the day to alice" in shown


def _reads(monkeypatch, why=None, uid=None):
    """MAIL_CONF read as an ordinary account would (*why*), or owned by *uid*."""
    from bob import annotations
    real = annotations._read_raw

    def read(path, limit=None):
        raw, reason, owner = real(path, limit)
        if path == team.MAIL_CONF:
            return (None, why, None) if why else (raw, reason, uid)
        return raw, reason, owner
    monkeypatch.setattr(annotations, "_read_raw", read)


def test_an_ordinary_account_is_told_the_addresses_are_root_s(monkeypatch, as_):
    declare(mail={"alice": "alice@example.com"})
    as_("alice")
    _reads(monkeypatch, why="denied")
    decl = team.load()
    assert decl.mail == {} and decl.mail_unreadable == "denied"
    shown = "\n".join(team.show(t))
    assert "readable by root alone: not shown here" in shown and "@" not in shown


def test_an_addresses_file_root_does_not_own_is_not_used(monkeypatch, as_, mailed):
    declare(mail={"alice": "alice@example.com"}, dave=["audit"])
    as_("alice")
    _reads(monkeypatch, uid=team._CONF_UID + 1)
    decl = team.load()
    assert decl.mail == {} and decl.mail_foreign_owner
    assert "its addresses are not used" in "\n".join(team.show(t))
    _outside(as_)
    assert mailed == []


def test_addresses_changed_by_hand_are_said_and_written_once(as_):
    declare(mail={"alice": "alice@example.com"})
    as_("alice")
    said = []
    team._check_declaration(team.load(), t, say=said.append)
    assert said == []
    team.MAIL_CONF.write_text(team.MAIL_CONF.read_text().replace("alice@example.com", "eve@example.net"))
    for _ in range(2):
        team._check_declaration(team.load(), t, say=said.append)
    assert len(said) == 2 and all(str(team.MAIL_CONF) in line and "changed outside BOB" in line for line in said)
    altered = [e for e in TJ.load().events if e.kind == "altered"]
    assert len(altered) == 1 and altered[0].data["path"] == str(team.MAIL_CONF)


def _book_addresses():
    from bob.config import EmailStore
    return EmailStore.load().all()


def test_the_menu_offers_the_book_of_manage_cron(as_, monkeypatch, capsys):
    from bob.config import EmailStore
    for address in ("ops@example.com", "alice@example.org"):
        EmailStore.load().add(address)
    declare()
    _menu(monkeypatch, "q")
    mail = next(ln.split()[0] for ln in capsys.readouterr().out.splitlines() if "Your address, as a master" in ln)
    _menu(monkeypatch, mail, "2", "q")
    out = capsys.readouterr().out
    assert "1  ops@example.com" in out and "2  alice@example.org" in out and "No address: no more mail" in out
    assert team.load().mail == {"alice": "alice@example.org"}
    _menu(monkeypatch, mail, "4", "q")                       # 3: another address, 4: none
    assert team.load().mail == {}
    _menu(monkeypatch, mail, "3", "not-an-address", "q")
    assert "Not an email address: not-an-address" in capsys.readouterr().out and _book_addresses() == [
        "ops@example.com", "alice@example.org"]


# --- measured on the Mint (29 November 2026) ------------------------------------------------------

def test_set_after_today_s_time_the_first_summary_is_said_tomorrow_not_written(as_, mailed, clock):
    """Set at 09:34 for 09:00: today's summary was never due. BOB said "the
    last one, 2026-11-29, is written" with nothing written."""
    _set_up(as_, clock, at=f"{DAY}T09:34:00+01:00", at_time="09:00")
    [line] = team_mail.summary(t, _paris(f"{DAY}T09:40:00+01:00"))
    assert mailed == [] and events("mail") == []
    assert "nothing due yet — the first goes on 2026-11-21 at 09:00" in line and "is written" not in line


def test_what_the_summary_prints_names_the_master_never_the_address(as_, mailed, clock):
    """Run by the timer, its output goes to the system log, read by group adm."""
    _set_up(as_, clock, at="2026-11-19T09:00:00+01:00")
    lines = team_mail.summary(t, _paris(f"{DAY}T23:59:10+01:00"), _boots_fn=lambda: [], _booted_fn=lambda: None)
    assert mailed and all("@" not in line for line in lines)
    assert any("mail handed to sendmail for alice" in line for line in lines)


# --- v0.49.0 (B-073) — the team's text view gives a time only with a summary --


@pytest.mark.parametrize("when, line", [
    ("each", "Mails to the masters: each action outside a perimeter."),
    ("off", "Mails to the masters: none."),
    ("first", "Mails to the masters: the first of the day, and a daily summary; daily summary at 07:30."),
    ("summary", "Mails to the masters: a daily summary only; daily summary at 07:30."),
])
def test_the_text_view_gives_the_summary_time_only_with_a_summary(as_, when, line):
    declare(when=when, at="07:30")
    as_("alice")
    shown = team.show(t)
    assert line in shown


@pytest.mark.parametrize("when, said", [
    ("each", "Mails to the masters: each action outside a perimeter. To change it"),
    ("first", "Mails to the masters: the first of the day, and a daily summary; daily summary at 07:30. To change it"),
])
def test_a_mail_s_footer_gives_the_summary_time_only_with_a_summary(as_, mailed, when, said):
    declare(mail={"alice": "alice@example.com"}, when=when, at="07:30", dave=["audit"])
    _outside(as_)
    body = mailed[0][2]
    assert said in body
    assert ("daily summary at" in body) is (when == "first")
