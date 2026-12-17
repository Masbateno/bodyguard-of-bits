"""v0.53.0 (B-055 step 5, block A) — the team's daily summary sent by bob-audit.

Decided with the user (14 December 2026, on a design presented the same
night): root prepares everything — the lock, the declaration, the days due
and why late (the system log's boots read by root), the "missed" written, the
text of each mail — then splits; the account bob-audit only hands each mail
(address, subject, body: what the mail carries) to sendmail and reports what
sendmail answered, through the one operation root serves that split, for a
mail of root's own plan, once. Root writes it as reported, and writes every
mail its child never reported. The immediate mails (each, first, the masters)
stay root's. Without a fitting account root sends, the reason in the mail; a
timer written before 0.53.0 is said with the command that writes it again.

The clock, the time zone, the journals and sendmail are the 0.45.0 tests'
(tests/test_v0450_team_mail.py); no fork happens here: the split is a seam.
"""

from __future__ import annotations

import pytest

from bob import _collector as C
from bob import audit_account as A
from bob import team_mail
from tests.test_v0450_team_mail import (  # noqa: F401 — fixtures, autouse ones included
    DAY, _book, _english_paris, _paris, _set_up, as_, clock, events, mailed, t,
)

OK = A.State("ok", (990, 990, [990]))
WHEN = f"{DAY}T23:59:10+01:00"


def _summary(account, **kw):
    return team_mail.summary(t, _paris(WHEN), _boots_fn=lambda: [], _booted_fn=lambda: None,
                             _account=lambda invoker: account, **kw)


@pytest.fixture
def split(monkeypatch):
    """The fork, as a seam: ``side`` "child" returns None (this process is
    then bob-audit's child), an int is the parent's exit code; ``during``
    runs as the child would have, before the parent goes on."""
    rec = {"side": "child", "calls": [], "during": None}

    def fake(identity, served=None):
        rec["calls"].append((identity, served, set(C._SCOPES)))
        if rec["side"] == "child":
            return None
        if rec["during"]:
            rec["during"]()
        return rec["side"]
    monkeypatch.setattr(C, "split", fake)
    monkeypatch.setattr(C, "_SCOPES", set())
    return rec


def test_the_child_hands_root_s_mails_to_sendmail_and_root_writes_them_as_reported(as_, mailed, clock, split):
    _set_up(as_, clock, at="2026-11-19T09:00:00+01:00")
    lines = _summary(OK)
    [(identity, served, scopes)] = split["calls"]
    assert identity == OK.identity and served == frozenset({"team_mail.reported"})
    assert "team_summary" in scopes
    assert [to for to, _s, _b in mailed] == ["alice@example.com"] * 2          # the 19th and the 20th
    sent = events("mail")
    assert [(e["day"], e["outcome"], e["reported"]) for e in sent] == \
        [("2026-11-19", "sent", "bob-audit"), (DAY, "sent", "bob-audit")]
    assert any(f"Summary for {DAY}" in ln for ln in lines)


def test_what_the_child_never_reports_root_writes_unreported(as_, mailed, clock, split):
    _set_up(as_, clock)
    split["side"] = 0
    lines = _summary(OK)
    assert mailed == []                                                # root sends nothing itself
    [ev] = events("mail")
    assert (ev["outcome"], ev["reason"], ev["reported"]) == ("not_sent", "unreported", "bob-audit")
    assert t("team_mail.reason.unreported") in " ".join(lines)


def test_a_report_counts_once_for_a_mail_of_root_s_plan_only(as_, mailed, clock, split):
    _set_up(as_, clock)
    split["side"] = 0
    refused = []

    def child():
        team_mail.reported(index=0, outcome="not_sent", reason="rejected")
        for kw in ({"index": 0, "outcome": "sent", "reason": ""},          # twice
                   {"index": 7, "outcome": "sent", "reason": ""},          # not in the plan
                   ):
            with pytest.raises(ValueError):
                team_mail.reported(**kw)
            refused.append(kw)
    split["during"] = child
    _summary(OK)
    [ev] = events("mail")
    assert (ev["outcome"], ev["reason"], ev["reported"]) == ("not_sent", "rejected", "bob-audit")
    assert len(refused) == 2


@pytest.mark.parametrize("outcome,reason", [("sent", "rejected"), ("not_sent", ""), ("not_sent", "smtp")])
def test_an_outcome_and_a_reason_that_disagree_are_refused(as_, mailed, clock, split, outcome, reason):
    _set_up(as_, clock)
    split["side"] = 0

    def child():
        with pytest.raises(ValueError):
            team_mail.reported(index=0, outcome=outcome, reason=reason)
    split["during"] = child
    _summary(OK)
    assert events("mail")[0]["reason"] == "unreported"


def test_no_plan_no_report(monkeypatch):
    monkeypatch.setattr(team_mail, "_PLAN", None)
    with pytest.raises(ValueError):
        team_mail.reported(index=0, outcome="sent", reason="")


def test_a_child_that_ended_badly_is_said(as_, mailed, clock, split):
    _set_up(as_, clock)
    split["side"] = 70
    assert t("team_mail.child_ended", account="bob-audit", code=70) in _summary(OK)


def test_the_plan_is_forgotten_after_the_split(as_, mailed, clock, split):
    _set_up(as_, clock)
    split["side"] = 0
    _summary(OK)
    assert team_mail._PLAN is None


@pytest.mark.parametrize("why", ["absent", "shell", "team_group"])
def test_without_a_fitting_account_root_sends_and_the_mail_says_why(as_, mailed, clock, split, why):
    _set_up(as_, clock)
    _summary(A.State(why))
    assert split["calls"] == []
    [(_to, _subject, body)] = mailed
    said = t("team_mail.summary.as_root", account="bob-audit", why=t(f"audit_account.why.{why}"))
    assert said in body
    assert (t("audit_account.create_hint") in body) == (why == "absent")
    assert "reported" not in events("mail")[0]


def test_by_hand_root_sends_and_says_nothing_of_an_account(as_, mailed, clock, split):
    _set_up(as_, clock)
    _summary(None)
    [(_to, _subject, body)] = mailed
    assert "Sent as root" not in body and split["calls"] == []


def test_a_timer_written_before_0530_is_said_with_the_command_that_writes_it_again(as_, mailed, clock, split):
    _set_up(as_, clock)
    team_mail.CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
    team_mail.CRON_FILE.write_text("59 23 * * *  root  /usr/local/bin/bob --team mail-summary\n")
    _summary(None)
    assert t("team_mail.summary.old_timer", at="23:59") in mailed[-1][2]
    team_mail.CRON_FILE.write_text("59 23 * * *  root  BOB_SCHEDULED=1 /usr/local/bin/bob --team mail-summary\n")
    assert not team_mail._timer_unmarked()


def test_the_timer_and_the_cron_line_mark_the_run_scheduled(monkeypatch):
    monkeypatch.setattr(team_mail, "_binary", lambda: ("/usr/local/bin/bob", True))
    service, _timer = team_mail._timer_text("23:59")
    assert "\nEnvironment=BOB_SCHEDULED=1\n" in service
    team_mail.CRON_FILE.parent.mkdir(parents=True, exist_ok=True)
    team_mail._install("07:05", t)
    assert "5 7 * * *  root  BOB_SCHEDULED=1 /usr/local/bin/bob --team mail-summary" in team_mail.CRON_FILE.read_text()


def test_root_s_crontab_line_is_marked_too(monkeypatch):
    put = []
    monkeypatch.setattr(team_mail, "_binary", lambda: ("/usr/local/bin/bob", True))
    monkeypatch.setattr(team_mail, "_systemd", lambda: False)
    monkeypatch.setattr(team_mail, "CRON_FILE", team_mail.CRON_FILE.parent / "absent" / "bob_team_mail")
    monkeypatch.setattr(team_mail, "_use_crontab", lambda: True)
    monkeypatch.setattr(team_mail, "_crontab_put", put.append)
    monkeypatch.setattr(team_mail, "_crontab_path", lambda: "/etc/crontabs/root")
    team_mail._install("07:05", t)
    assert put == ["5 7 * * *  BOB_SCHEDULED=1 /usr/local/bin/bob --team mail-summary"]


def test_the_journal_says_who_reported_the_mail():
    from bob.journals import Event, event_text
    ev = Event(1, "mail", f"{DAY}T23:59:10+01:00", {}, {"what": "summary", "day": DAY, "account": "alice",
                                                         "outcome": "sent", "reason": "", "reported": "bob-audit"})
    assert t("team_mail.reported_by", account="bob-audit") in event_text(ev, t)
    ev.data.pop("reported")
    assert t("team_mail.reported_by", account="bob-audit") not in event_text(ev, t)


def test_the_operation_is_served_to_the_summary_s_split_only(monkeypatch):
    op = C.registry()["team_mail.reported"]
    assert op.scope == "team_summary" and ("bob.team_mail", "reported") in op.sites
    assert "team_mail.reported" not in C.collections()
    monkeypatch.setattr(C, "_SCOPES", set())
    refused = C.answer("team_mail.reported", {"index": 0, "outcome": "sent", "reason": ""})
    assert refused[0] == "err" and "not served" in refused[2]
    # a child cannot open it itself
    assert "team_summary" not in C._SCOPE_GATES
    assert C.answer("collector.open_scope", {"scope": "team_summary"})[0] == "err"


@pytest.mark.parametrize("kwargs", [{"index": -1, "outcome": "sent", "reason": ""},
                                    {"index": 0, "outcome": "delivered", "reason": ""},
                                    {"index": 0, "outcome": "not_sent", "reason": "any text"},
                                    {"index": 0, "outcome": "sent", "reason": "", "day": DAY}])
def test_the_operation_s_arguments_are_closed(monkeypatch, kwargs):
    monkeypatch.setattr(C, "_SCOPES", {"team_summary"})
    monkeypatch.setattr(team_mail, "_PLAN", None)
    reply = C.answer("team_mail.reported", kwargs)
    assert reply[0] == "err" and "refused" in reply[2]


def test_the_child_lets_go_of_root_s_lock_before_it_sends(as_, mailed, clock, split, monkeypatch):
    """The lock file is root's (/var/log/bob): its descriptor, inherited by
    the fork, is closed by bob-audit's child before anything else."""
    import os
    _set_up(as_, clock)
    order, lock = [], []
    real_open, real_close, real_deliver = os.open, os.close, team_mail._deliver

    def opened(path, *a, **k):
        fd = real_open(path, *a, **k)
        if str(path).endswith("team-mail.lock"):
            lock.append(fd)
        return fd
    monkeypatch.setattr(team_mail.os, "open", opened)
    monkeypatch.setattr(team_mail.os, "close",
                        lambda fd: (order.append("close lock") if fd in lock else None) or real_close(fd))
    monkeypatch.setattr(team_mail, "_deliver", lambda *a: order.append("deliver") or real_deliver(*a))
    _summary(OK)
    assert len(lock) == 1 and order[0] == "close lock" and "deliver" in order
