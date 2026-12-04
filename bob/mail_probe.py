"""v0.45.0 — a test message from every screen that mails.

Asked by the user (29 November 2026): "une option --test-email partout où
l'envoi de courriel est possible" — ``--manage-cron`` (its address book, the
addresses of a job) and the masters' mail of ``--manage-team``. The checks are
``--test-email``'s: an address, a sendmail binary, then a real hand-over, its
answer said as it is — sendmail accepting is not the mail arriving.

One line comes back, without its glyph: a screen gives it its tone
(``_chrome.done`` / ``refused``), a text menu prints ✔ or ✖. A test sent is
traced as ``--test-email`` traces it (the admin journal, category ``config``);
for a master, the journal names the account, never the address — the team
reads that journal, the addresses are root's alone (bob/team.py, MAIL_CONF).
"""

from __future__ import annotations

import shutil

#: What the test stands for: the reports a cron job mails, or the masters' mail.
PURPOSES = ("cron", "masters")


def _send(to: str, subject: str, html: str, plain: str) -> bool:
    """Hand the message to sendmail (a seam for the tests)."""
    from bob.report_markdown import send_html_email
    return send_html_email(recipient=to, subject=subject, html_content=html,
                           plain_text_fallback=plain)


def send_test(to: str, t, purpose: str, *, account: str = "", offline: bool = False) -> "tuple[bool, str]":
    """Send one test message to *to*; (handed over, what to say)."""
    import html as _html

    from bob.config import _EMAIL_RE
    from bob.team_mail import _host
    if purpose not in PURPOSES:
        raise ValueError(purpose)
    if not _EMAIL_RE.match(to or ""):
        return False, t("team.err.bad_address", address=to)
    if offline:
        return False, t("mail_test.offline")
    if not shutil.which("sendmail"):
        return False, t("mail_test.no_sendmail")
    what = {"cron": t("mail_test.purpose_cron"), "masters": t("mail_test.purpose_masters")}[purpose]
    host = _host()
    body = t("mail_test.body", what=what, host=host)
    try:
        ok = _send(to, t("mail_test.subject", host=host),
                   f"<html><body><p>{_html.escape(body)}</p></body></html>", body)
    except Exception as exc:                # noqa: BLE001 — said, never raised to a screen
        return False, t("mail_test.failed", error=exc)
    if not ok:
        return False, t("mail_test.rejected", to=to)
    trace(purpose, account if purpose == "masters" else to)
    return True, t("mail_test.accepted", to=to)


def trace(purpose: str, value: str) -> None:
    """A test handed over, written to the admin journal — by root when asked
    by the child of a split (v0.46.0, B-055 step 4): the address for a cron
    job's test; for a master's, the account, never an address (the team
    reads that journal)."""
    import re

    from bob import journals
    from bob.config import _EMAIL_RE
    if purpose not in PURPOSES or re.search(r"[\x00-\x1f\x7f]", value or ""):
        raise ValueError(purpose)
    if (purpose == "cron") != bool(_EMAIL_RE.match(value or "")):
        raise ValueError(f"{purpose}: {value!r}")      # a master's address never enters it
    journals.record("config", "config", op="test_email", value=value)


def from_screen(stdscr, t, to: str, purpose: str, *, account: str = "") -> "tuple[bool, str]":
    """``e`` on a screen: the team's perimeter asked on the context row, as
    ``--test-email`` asks it (attribute ``config``), then the test; (handed
    over, what to say — "" when nothing is). ``--offline`` sends nothing."""
    from bob import manage_logs as ml
    from bob import team_mail
    said: "list[str]" = []
    if not ml._team_ok(stdscr, t, "config", "test_email", said):
        return False, " ".join(s.strip() for s in said)
    return send_test(to, t, purpose, account=account, offline=team_mail.OFFLINE)
