"""v0.45.0 (B-045, B-049) — the masters are mailed about what the team journal holds.

Decided with the user (22 and 29 November 2026):

- **What is mailed**: an action outside a declared perimeter (confirmed,
  abandoned, not confirmed, refused) — one with no login session is not, it
  stays in the summary; and every change of the masters, to the other masters.
- **When** (``mail-when`` in the declaration): ``each`` action; the ``first``
  of the day and a daily summary (the default); the ``summary`` only; ``off``.
- **The daily summary**, at ``mail-at`` (23:59 by default): the day's events of
  the team journal, or "nothing to report" — a sign of life, since a silence
  does not say whether BOB runs — and the journal's chain. A systemd timer
  (``Persistent=true``: a time missed while the machine was off is caught up at
  the next boot), cron where there is no systemd.
- **Nothing missed is left unsaid**: a mail not sent is written to the team
  journal with its reason (offline, no sendmail, refused by it); a summary that
  did not go at its time is written with what is established of why — the
  machine was off (no boot of the system log covers that time), it started
  after (only the current boot is known), or not established — then sent, late,
  saying so.
- **Where**: each master's own address, ``mail <account>: <address>`` in the
  declaration (bob/team.py).

Root sends: the team journal is root's, and under ``sudo bob`` the attempt is
written by root (bob/_collector.py), so this runs as root. Never raises: a mail
that cannot go is said and written, the action it is about is not stopped.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from datetime import date, datetime, time, timedelta
from pathlib import Path
from dataclasses import dataclass

#: Set by bob/__main__.py from ``--offline``: then nothing leaves the machine.
OFFLINE = False

#: What an immediate mail is about.
_MAILED_OUTCOMES = ("confirmed", "abandoned", "unconfirmed", "refused")
#: The days a late summary catches up at most; older ones are said, not sent.
MAX_LATE_DAYS = 31
#: A summary sent this long after its time is late.
LATE_AFTER = timedelta(minutes=30)

#: The scheduler's files (seams for the tests).
UNIT_DIR = Path("/etc/systemd/system")
UNIT = "bob-team-mail"
#: v0.53.0 — marks a scheduled run (bob/audit_account.py): the summary then
#: splits, its mails handed to sendmail by the account bob-audit.
SCHEDULED_MARK = "BOB_SCHEDULED=1"
#: Not ``bob-*``: --manage-cron lists those as scheduled audits.
CRON_FILE = Path("/etc/cron.d/bob_team_mail")
_CRONTAB_BEGIN = "# BEGIN BOB team-mail"
_CRONTAB_END = "# END BOB team-mail"


def _t():
    from bob import i18n
    return i18n.t


def _host() -> str:
    try:
        return socket.gethostname() or "?"
    except OSError:
        return "?"


def _day(at: str) -> str:
    try:
        return datetime.fromisoformat(at).astimezone().date().isoformat()
    except (TypeError, ValueError):
        return ""


def recipients(decl, exclude=()) -> "list[tuple[str, str]]":
    """(master, address) for every master with an address, *exclude* left out."""
    from bob import team
    return [(m, decl.mail[m]) for m in team.masters(decl) if m in decl.mail and m not in exclude]


# ---------------------------------------------------------------------------
# Sending
# ---------------------------------------------------------------------------

def _deliver(to: str, subject: str, body: str) -> "str | None":
    """Hand one mail to sendmail; None when accepted, else why not (a seam
    for the tests). Accepted is not delivered: sendmail queues it."""
    if OFFLINE:
        return "offline"
    if not shutil.which("sendmail"):
        return "no_sendmail"
    import html
    from bob.report_markdown import send_html_email
    try:
        ok = send_html_email(recipient=to, subject=subject,
                             html_content=f"<html><body><pre>{html.escape(body)}</pre></body></html>",
                             plain_text_fallback=body)
    except Exception:                       # noqa: BLE001 — never stops the action
        return "error"
    return None if ok else "rejected"


def _write(kind: str, **data) -> None:
    """One event of the team journal — straight to it: a mail event never
    triggers a mail."""
    from bob import journals as J
    from bob.fix_journal import FixJournalError
    try:
        J.append("team", kind, **data)
    except (FixJournalError, OSError) as exc:
        import sys
        print("  " + _t()("team_mail.not_recorded", reason=getattr(exc, "strerror", None) or str(exc)),
              file=sys.stderr)


def _send(what: str, to: "list[tuple[str, str]]", subject: str, body: str, **extra) -> "list[str]":
    """Send to each; each outcome written; what to say."""
    t = _t()
    said = []
    for account, address in to:
        why = _deliver(address, subject, body)
        # The master, not the address: the team journal is read by the team
        # (group bob), the addresses by root alone (team.MAIL_CONF).
        _write("mail", what=what, account=account,
               outcome="sent" if why is None else "not_sent", reason=why or "", **extra)
        # The master, not the address: run by the daily timer, this goes to the
        # system log, which more than root reads (group adm).
        said.append(t("team_mail.sent", account=account) if why is None
                    else t("team_mail.not_sent", account=account, reason=t(f"team_mail.reason.{why}")))
    return said


def _footer(decl, t) -> str:
    from bob import team
    # v0.49.0 (B-073) — a summary time only for a choice that sends a summary.
    when = t(f"team.mail_when.{team.mail_when(decl)}")
    if not team.has_summary(decl):
        return t("team_mail.footer_no_summary", host=_host(), when=when)
    return t("team_mail.footer", host=_host(), when=when, at=team.mail_at(decl))


def after_attempt(data: dict) -> None:
    """Root, just after an attempt was written to the team journal: mailed
    now when ``mail-when`` says so. Never raises."""
    try:
        _after_attempt(data)
    except Exception:                       # noqa: BLE001 — the action goes on
        pass


def _after_attempt(data: dict) -> None:
    from bob import team
    from bob import team_journal as TJ
    if data.get("outcome") not in _MAILED_OUTCOMES:
        return
    try:
        decl = team.load()
    except team.TeamError:
        return
    if decl is None:
        return
    when = team.mail_when(decl)
    if when not in ("each", "first"):
        return
    to = recipients(decl)
    if not to:
        return
    from bob import fix_journal as FJ
    today = _day(FJ._now())               # the journal's clock: the day the attempt was written
    if when == "first" and any(e.kind == "mail" and e.data.get("what") == "first" and _day(e.at) == today
                               for e in TJ.load().events):
        return
    t = _t()
    action = t(f"team.action.{data.get('action', '')}")
    account = str(data.get("account") or "?")
    subject = t("team_mail.attempt.subject", host=_host(), account=account, action=action)
    body = "\n".join([
        t("team_mail.attempt.body", host=_host(), account=account, action=action,
          attribute=str(data.get("attribute", "")),
          outcome=t(f"team_mail.outcome.{data.get('outcome')}")),
        "",
        t("team_mail.attempt.first_of_day") if when == "first" else "",
        "",
        _footer(decl, t),
    ])
    # Written to the team journal, not printed: this runs under a full
    # screen too (--manage-logs, --manage-team), which a line would garble.
    _send(when, to, subject, body)


def masters_changed(decl, verb: str, actor: str, account: str, before: "list[str]", t,
                    before_mail: "dict[str, str] | None" = None) -> "list[str]":
    """A change of the masters, mailed to every other master — before and
    after, the author left out, a master just removed included (at the
    address they had) — whatever ``mail-when`` says but ``off``."""
    from bob import team
    if team.mail_when(decl) == "off":
        return []
    after = team.masters(decl)
    known = {**(before_mail or {}), **decl.mail}
    to = [(m, known[m]) for m in dict.fromkeys(before + after) if m != actor and m in known]
    if not to:
        return []
    subject = t("team_mail.masters.subject", host=_host())
    body = "\n".join([t(f"team_mail.masters.{verb}", host=_host(), actor=actor, account=account),
                      "", t("team_mail.masters.now", masters=", ".join(after)), "", _footer(decl, t)])
    return _send("masters", to, subject, body, op=verb)


# ---------------------------------------------------------------------------
# The daily summary
# ---------------------------------------------------------------------------

def _boots(_run=None) -> "list[tuple[datetime, datetime]] | None":
    """Each boot the system log knows, (first, last) entry; None when it
    cannot be read (no journalctl: BusyBox, OpenRC)."""
    import json
    if not shutil.which("journalctl") and _run is None:
        return None
    run = _run or (lambda: subprocess.run(["journalctl", "--list-boots", "-o", "json", "--no-pager"],
                                          capture_output=True, text=True, timeout=20))
    try:
        done = run()
        rows = json.loads(done.stdout or "null")
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    if done.returncode != 0 or not isinstance(rows, list):
        return None
    boots = []
    for row in rows:
        try:
            first = datetime.fromtimestamp(int(row["first_entry"]) / 1e6).astimezone()
            last = datetime.fromtimestamp(int(row["last_entry"]) / 1e6).astimezone()
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            return None
        # The boot running now (index 0) lasts until now: its last entry is
        # only the last line written. Measured on the real Mint (29 November
        # 2026): without this, "now" read as "the machine was off".
        if row.get("index") == 0:
            last = max(last, datetime.now().astimezone() + timedelta(minutes=1))
        boots.append((first, last))
    return boots


def _booted_at() -> "datetime | None":
    """When this boot started (/proc/stat btime)."""
    try:
        for line in Path("/proc/stat").read_text().splitlines():
            if line.startswith("btime "):
                return datetime.fromtimestamp(int(line.split()[1])).astimezone()
    except (OSError, ValueError, IndexError):
        return None
    return None


def missed_reason(planned: datetime, boots=None, booted=None) -> "tuple[str, str]":
    """Why a summary did not go at *planned*, as far as it is established:
    ("machine_off", "") — *planned* falls between two boots the system log
    knows, covered by neither; ("started_after", <boot>) — the oldest boot
    known (or, without the system log, this one) began later, so what came
    before is not known; ("unknown", "") — a boot covers it, or nothing says.

    Measured on the real Linux Mint 22.3 (29 November 2026): boots are not in
    time order and one spans 47 days (a clock once wrong), and the system log
    forgets its oldest boots — so "off" is said only between two known boots."""
    if boots:
        if any(first <= planned <= last for first, last in boots):
            return "unknown", ""
        earliest = min(first for first, _last in boots)
        if planned < earliest:
            return "started_after", earliest.isoformat(timespec="minutes")
        return "machine_off", ""
    if booted is not None and booted > planned:
        return "started_after", booted.isoformat(timespec="minutes")
    return "unknown", ""


def _planned(day: date, at: str) -> datetime:
    hh, mm = (int(x) for x in at.split(":"))
    return datetime.combine(day, time(hh, mm)).astimezone()


def day_lines(journal, day: str, t) -> "list[str]":
    """The day's events of the team journal, in text, its mails left out."""
    from bob import _names
    from bob.annotations import who_label
    from bob.journals import event_text
    from bob.fixlog import clock
    rows = []
    for ev in journal.events:
        if _day(ev.at) != day or ev.kind in ("mail", "mail_missed", "rotate"):
            continue
        who = who_label(ev.who) if ev.who else "?"
        rows.append(f"  {clock(ev.at)[:5]}  {who}  {_names.plain(event_text(ev, t))}")
    return rows


def configured_since(journal) -> "datetime | None":
    """When the masters' mail was first set (a summary is planned from then
    on), per the team journal; None when it does not say."""
    since = None
    for ev in journal.events:
        if ev.kind == "team" and ev.data.get("op") in ("mail", "mail_when", "mail_at", "handover",
                                                      "master_add") and since is None:
            try:
                since = datetime.fromisoformat(ev.at).astimezone()
            except ValueError:
                continue
    return since


def summary(t, now: "datetime | None" = None, *, _boots_fn=None, _booted_fn=None,
            _account=None) -> "list[str]":
    """``sudo bob --team mail-summary`` (the daily timer): each summary due
    and not yet written, sent — the late ones said late. What was done."""
    import fcntl
    from bob import fix_journal as FJ
    from bob import team
    from bob import team_journal as TJ
    decl = team.load()
    if decl is None:
        return [t("team.none", path=str(team.CONF))]
    when = team.mail_when(decl)
    if when not in ("first", "summary"):
        return [t("team_mail.summary_not_due", when=t(f"team.mail_when.{when}"))]
    to = recipients(decl)
    if not to:
        return [t("team_mail.no_address")]
    now = now or datetime.now().astimezone()
    at = team.mail_at(decl)
    last_due = now.date() if now >= _planned(now.date(), at) else now.date() - timedelta(days=1)
    FJ.DIR.mkdir(mode=0o755, parents=True, exist_ok=True)
    lock = os.open(FJ.DIR / "team-mail.lock", os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        journal = TJ.load()
        done = {str(e.data.get("day")) for e in journal.events
                if e.kind in ("mail", "mail_missed") and e.data.get("what") == "summary"}
        covered = sorted(d for d in done if d and d != "None")
        # A summary is due from when the masters' mail was set: a day before
        # it was never planned, so never missed; the days since, up to the
        # last one due, are caught up (the first run too).
        since = configured_since(journal)
        start = (date.fromisoformat(covered[-1]) + timedelta(days=1) if covered
                 else since.date() if since else last_due)
        days = []
        d = start
        while d <= last_due:
            if since is None or _planned(d, at) >= since:
                days.append(d)
            d += timedelta(days=1)
        lines: "list[str]" = []
        if len(days) > MAX_LATE_DAYS:
            skipped, days = days[:-MAX_LATE_DAYS], days[-MAX_LATE_DAYS:]
            _write("mail_missed", what="summary", day=skipped[-1].isoformat(), first=skipped[0].isoformat(),
                   reason="too_old", planned="")
            lines.append(t("team_mail.too_old", count=len(skipped), first=skipped[0].isoformat(),
                           last=skipped[-1].isoformat()))
        if not days:
            if covered and covered[-1] >= last_due.isoformat():
                return lines + [t("team_mail.summary_done_already", day=last_due.isoformat())]
            # Set after today's time (measured on the Mint, 29 November 2026:
            # "the last one is written" was said with nothing written).
            first = max(start, last_due + timedelta(days=1))
            while since is not None and _planned(first, at) < since:
                first += timedelta(days=1)
            return lines + [t("team_mail.summary_first_due", day=first.isoformat(), at=at)]
        boots = (_boots_fn or _boots)()
        booted = (_booted_fn or _booted_at)()
        # v0.53.0 (B-055 step 5, block A — decided with the user, 14 December
        # 2026): root prepares every mail, then the account bob-audit only
        # hands them to sendmail (:func:`_send_as_account`); without it, root
        # sends them, the reason said in each.
        from bob import audit_account
        account = (_account or audit_account.for_this_run)(None)
        notes = _as_root_notes(account, at, t)
        mails: "list[Mail]" = []
        for day in days:
            planned = _planned(day, at)
            late = now - planned > LATE_AFTER
            reason, detail = missed_reason(planned, boots, booted) if late else ("", "")
            if late:
                _write("mail_missed", what="summary", day=day.isoformat(),
                       planned=planned.isoformat(timespec="minutes"), reason=reason, detail=detail)
                journal = TJ.load()
            subject, body = _compose(decl, journal, day, planned, late, reason, detail, t, notes)
            mails += [Mail(len(mails) + i, day.isoformat(), late, master, address, subject, body)
                      for i, (master, address) in enumerate(to)]
        if account is not None and account.identity is not None:
            return lines + _send_as_account(account.identity, mails, lock, t)
        return lines + _deliver_all(mails, t)
    finally:
        try:
            os.close(lock)
        except OSError:
            pass                            # the account's child closed its copy first


@dataclass(frozen=True)
class Mail:
    """One summary to one master, prepared by root: its place in the plan
    (what bob-audit reports against), the day, and what the mail carries."""
    index: int
    day: str
    late: bool
    account: str
    address: str
    subject: str
    body: str


#: v0.53.0 — the plan root handed to bob-audit's child: index → [Mail,
#: reported]. Set by root around its split only (:func:`_send_as_account`).
_PLAN: "dict[int, list] | None" = None

#: What sendmail may have answered, as _deliver says it (a closed set).
_REASONS = ("offline", "no_sendmail", "rejected", "error")


def _as_root_notes(account, at: str, t) -> "list[str]":
    """The lines a summary sent by root carries about it (v0.53.0): the
    account bob-audit missing or unfit; a timer written before 0.53.0."""
    from bob import audit_account
    if account is not None and account.identity is None:
        said = t("team_mail.summary.as_root", account=audit_account.NAME,
                 why=t("audit_account.why." + account.why))
        return [said + (" " + t("audit_account.create_hint") if account.why == "absent" else "")]
    if account is None and _timer_unmarked():
        return [t("team_mail.summary.old_timer", at=at)]
    return []


def _timer_unmarked() -> bool:
    """Whether the summary's own scheduling, read by root, was written before
    0.53.0 (no BOB_SCHEDULED=1): its runs stay root until it is written again."""
    where, path = scheduled()
    if not where:
        return False
    try:
        if where == "systemd":
            text = (UNIT_DIR / f"{UNIT}.service").read_text(encoding="utf-8", errors="replace")
        elif where == "cron":
            text = CRON_FILE.read_text(encoding="utf-8", errors="replace")
        else:
            text = _crontab_read()
            text = text[text.find(_CRONTAB_BEGIN):text.find(_CRONTAB_END)]
    except OSError:
        return False
    return SCHEDULED_MARK not in text


def _deliver_all(mails: "list[Mail]", t) -> "list[str]":
    """Root sends (no account to do it): each mail handed to sendmail, each
    outcome written, what was done said — one line a day."""
    said: "dict[str, list[str]]" = {}
    for m in mails:
        why = _deliver(m.address, m.subject, m.body)
        _write("mail", what="summary", account=m.account,
               outcome="sent" if why is None else "not_sent", reason=why or "", day=m.day, late=m.late)
        said.setdefault(m.day, []).append(_said(m, why, t))
    return _day_lines(mails, said, t)


def _said(m: "Mail", why: "str | None", t) -> str:
    return (t("team_mail.sent", account=m.account) if why is None
            else t("team_mail.not_sent", account=m.account, reason=t(f"team_mail.reason.{why}")))


def _day_lines(mails: "list[Mail]", said: "dict[str, list[str]]", t) -> "list[str]":
    days = list(dict.fromkeys(m.day for m in mails))
    late = {m.day: m.late for m in mails}
    return [t("team_mail.summary_for", day=d, late=t("team_mail.late_tag") if late[d] else "")
            + " — " + "; ".join(said.get(d, [])) for d in days if d in said]


def _send_as_account(identity, mails: "list[Mail]", lock: int, t) -> "list[str]":
    """v0.53.0 — the mails, prepared by root, handed to sendmail by the
    account bob-audit: root splits and answers one operation only
    (:func:`reported`), for a mail of this plan, once. The child says what it
    sent; root writes, afterwards, every mail its child never reported."""
    global _PLAN
    from bob import _collector
    from bob import audit_account
    _PLAN = {m.index: [m, False] for m in mails}
    _collector.mark_open("team_summary")
    try:
        code = _collector.split(identity, frozenset({"team_mail.reported"}))
    except OSError as exc:
        _PLAN = None
        return _deliver_all(mails, t) + [t("team_mail.split_failed", error=exc.strerror or str(exc))]
    if code is None:                        # the child: bob-audit, the lock not its
        os.close(lock)
        said: "dict[str, list[str]]" = {}
        for m in mails:
            why = _deliver(m.address, m.subject, m.body)
            try:
                reported(index=m.index, outcome="sent" if why is None else "not_sent", reason=why or "")
            except Exception:               # noqa: BLE001 — root writes it unreported
                pass
            said.setdefault(m.day, []).append(_said(m, why, t))
        return _day_lines(mails, said, t)
    try:
        lines, said = [], {}
        for m, done in _PLAN.values():
            if done:
                continue
            _write("mail", what="summary", account=m.account, outcome="not_sent", reason="unreported",
                   day=m.day, late=m.late, reported=audit_account.NAME)
            said.setdefault(m.day, []).append(_said(m, "unreported", t))
        lines = _day_lines(mails, said, t)
        if code != 0:
            lines.append(t("team_mail.child_ended", account=audit_account.NAME, code=code))
        return lines
    finally:
        _PLAN = None


def reported(index: int, outcome: str, reason: str) -> None:
    """Root, served to bob-audit's child (bob/_collector.py): what sendmail
    answered for mail *index* of the plan root made — accepted for a mail of
    this plan only, once, its outcome and reason consistent; written to the
    team journal as reported by the account."""
    from bob import audit_account
    entry = (_PLAN or {}).get(index)
    if entry is None or entry[1]:
        raise ValueError("not a mail of this plan, or already reported")
    if (outcome == "sent") != (reason == "") or (reason and reason not in _REASONS):
        raise ValueError("outcome and reason disagree")
    entry[1] = True
    m = entry[0]
    _write("mail", what="summary", account=m.account, outcome=outcome, reason=reason,
           day=m.day, late=m.late, reported=audit_account.NAME)


def _compose(decl, journal, day: date, planned: datetime, late: bool, reason: str,
             detail: str, t, notes: "list[str]") -> "tuple[str, str]":
    """The subject and body of *day*'s summary, composed by root."""
    from bob import journals as J
    events = day_lines(journal, day.isoformat(), t)
    head = t("team_mail.summary.subject", host=_host(), day=day.isoformat())
    if late:
        head = t("team_mail.summary.late_subject", host=_host(), day=day.isoformat())
    body = [t("team_mail.summary.title", host=_host(), day=day.isoformat()), ""]
    if late:
        body += [t("team_mail.summary.late", planned=planned.strftime("%Y-%m-%d %H:%M"),
                   reason=t(f"team_mail.missed.{reason}", boot=detail)), ""]
    body += [t("team_mail.summary.events", count=len(events))] + events if events \
        else [t("team_mail.summary.nothing")]
    chain = (t("team_mail.summary.chain_intact", count=len(journal.events)) if journal.intact
             else t("team_mail.summary.chain_broken", line=J.broken_where(journal, t)))
    body += ["", chain] + (["", *notes] if notes else []) + ["", _footer(decl, t)]
    return head, "\n".join(body)


# ---------------------------------------------------------------------------
# The timer
# ---------------------------------------------------------------------------

def _systemd() -> bool:
    return Path("/run/systemd/system").is_dir() and bool(shutil.which("systemctl"))


def _binary() -> "tuple[str, bool]":
    """The ``bob`` the timer will run, and whether it exists (as --install-cron)."""
    from bob.cron._io import resolve_audit_binary
    return resolve_audit_binary()


def _command() -> str:
    from bob import i18n
    binary, _exists = _binary()
    lang = " --french" if i18n.current_lang() == "fr" else ""
    return f"{binary} --team mail-summary{lang}"


def _systemctl(*args: str) -> "str | None":
    """None when it worked, else what it said."""
    try:
        done = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    return None if done.returncode == 0 else (done.stderr.strip().splitlines() or ["rc " + str(done.returncode)])[-1]



def _timer_text(at: str) -> "tuple[str, str]":
    from bob.cron import _timer
    service = ("# BOB — the team's daily summary to its masters (bob --team mail-at / mail-when)\n"
               "[Unit]\nDescription=BOB: the team's daily summary to its masters\n\n"
               f"[Service]\nType=oneshot\nEnvironment={SCHEDULED_MARK}\nExecStart={_command()}\n"
               # v0.53.0 (B-055 step 5, block B) — the scheduled audits'
               # hardening, and what writing the team journal takes besides.
               + _timer.hardening(_timer.TEAM_CAPS))
    timer = ("# BOB — written by bob --team; removed by sudo bob --team mail-when off\n"
             "[Unit]\nDescription=BOB: the team's daily summary to its masters\n\n"
             f"[Timer]\nOnCalendar=*-*-* {at}:00\nPersistent=true\n\n"
             "[Install]\nWantedBy=timers.target\n")
    return service, timer


def _crontab_read() -> str:
    from bob.cron import _crontab
    return _crontab._read()


def _crontab_write(text: str) -> None:
    from bob.cron import _crontab
    _crontab._write(text)


def _use_crontab() -> bool:
    """BusyBox: no /etc/cron.d, root's crontab (bob/cron/_crontab.py)."""
    from bob.cron._io import use_crontab
    return use_crontab()


def _crontab_path() -> str:
    from bob.cron import _crontab
    return str(_crontab.ROOT_CRONTAB)


def scheduled() -> "tuple[str, str]":
    """Where the daily summary is scheduled: ("systemd"|"cron"|"crontab"|"", where)."""
    if (UNIT_DIR / f"{UNIT}.timer").exists():
        return "systemd", str(UNIT_DIR / f"{UNIT}.timer")
    if CRON_FILE.exists():
        return "cron", str(CRON_FILE)
    try:
        if _CRONTAB_BEGIN in _crontab_read():
            return "crontab", _crontab_path()
    except OSError:
        pass
    return "", ""


def schedule(decl, t) -> "list[str]":
    """After a change of the masters' mail: the daily summary scheduled at
    ``mail-at`` when it is due (``first`` or ``summary``, an address), else
    removed. What was done, said."""
    from bob import team
    want = team.mail_when(decl) in ("first", "summary") and bool(recipients(decl))
    try:
        return _install(team.mail_at(decl), t) if want else _remove(t)
    except OSError as exc:
        return [t("team_mail.schedule_failed", error=exc.strerror or str(exc))]


def _install(at: str, t) -> "list[str]":
    from bob._atomic import atomic_write
    binary, exists = _binary()
    if not exists:
        # A timer calling a missing program would fail every day, unseen.
        return [t("team_mail.binary_missing", path=binary)]
    if _systemd():
        service, timer = _timer_text(at)
        atomic_write(UNIT_DIR / f"{UNIT}.service", service, mode=0o644)
        atomic_write(UNIT_DIR / f"{UNIT}.timer", timer, mode=0o644)
        why = _systemctl("daemon-reload") or _systemctl("enable", "--now", f"{UNIT}.timer")
        if why:
            return [t("team_mail.timer_failed", unit=f"{UNIT}.timer", error=why)]
        return [t("team_mail.timer_set", unit=f"{UNIT}.timer", at=at)]
    hh, mm = at.split(":")
    line = f"{int(mm)} {int(hh)} * * *"
    if CRON_FILE.parent.is_dir():
        atomic_write(CRON_FILE, "# BOB — the team's daily summary (bob --team mail-at / mail-when)\n"
                     "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n"
                     f"{line}  root  {SCHEDULED_MARK} {_command()}\n", mode=0o644)
        return [t("team_mail.cron_set", path=str(CRON_FILE), at=at)]
    if _use_crontab():
        _crontab_put(f"{line}  {SCHEDULED_MARK} {_command()}")
        return [t("team_mail.cron_set", path=_crontab_path(), at=at)]
    return [t("team_mail.no_scheduler")]


def _remove(t) -> "list[str]":
    where, path = scheduled()
    if where == "systemd":
        _systemctl("disable", "--now", f"{UNIT}.timer")
        for suffix in (".timer", ".service"):
            try:
                (UNIT_DIR / f"{UNIT}{suffix}").unlink()
            except FileNotFoundError:
                pass
        _systemctl("daemon-reload")
    elif where == "cron":
        CRON_FILE.unlink()
    elif where == "crontab":
        _crontab_put(None)
    else:
        return []
    return [t("team_mail.unscheduled", path=path)]


def _crontab_put(line: "str | None") -> None:
    """root's crontab (BusyBox): BOB's team-mail block set to *line*, or
    removed; every other line kept."""
    text = _crontab_read()
    kept, inside = [], False
    for row in text.splitlines(keepends=True):
        if row.rstrip("\n") == _CRONTAB_BEGIN:
            inside = True
            continue
        if inside:
            inside = row.rstrip("\n") != _CRONTAB_END
            continue
        kept.append(row)
    text = "".join(kept)
    if line is not None:
        if text and not text.endswith("\n"):
            text += "\n"
        text += f"{_CRONTAB_BEGIN}\n{line}\n{_CRONTAB_END}\n"
    _crontab_write(text)
