"""v0.53.0 (B-055 step 5, block A) — the scheduled audit mails its own report.

Until 0.52.0 the script --install-cron writes sent the mail itself, after the
audit, through a ``python3`` run as root that read the report — a file the
audit had just written. The audit now sends it, at its end, as the account it
runs as (``bob-audit`` when there is one, bob/audit_account.py): the script
only names the addresses (``BOB_NOTIFY_EMAILS``). It also does what B-094
asked of the script: the mail carries this run's report, never an older one —
the audit knows the file it wrote.

As before: a mail only when the audit found something (exit code above 0),
one per address, the subject ``[BOB] <host> - Score <score>`` read from the
report (``≤ 7/10`` kept when the score is a ceiling); a run that wrote no
report sends nothing and says so on its error output (cron mails that to
root).
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

#: The addresses, comma-separated, set by the scheduled audit's script.
NOTIFY_ENV = "BOB_NOTIFY_EMAILS"

_SCORE = re.compile(r"Score\s*:\s*([^\d\n]*)(\d+/10)")


def subject(report_text: str, host: str) -> str:
    """The subject the script used to build, from the report's score line."""
    m = _SCORE.search(report_text)
    score = "N/A"
    if m:
        bound = m.group(1).strip()
        score = (bound + " " if bound else "") + m.group(2)
    return f"[BOB] {host} - Score {score}"


def addresses(environ=None) -> "list[str]":
    raw = (environ if environ is not None else os.environ).get(NOTIFY_ENV, "")
    return [a.strip() for a in raw.split(",") if a.strip()]


def after_audit(report_path: "Path | None", code: int, t, *, environ=None, _send=None,
                _err=None) -> "list[str]":
    """At the audit's end: mail *report_path* to each address when *code* is
    above 0. Returns the addresses it was sent to."""
    to = addresses(environ)
    if not to or code <= 0:
        return []
    err = _err or sys.stderr
    if report_path is None or not Path(report_path).is_file():
        print(t("cron_mail.no_report", code=code), file=err)
        return []
    if _send is None:
        from bob.report_markdown import send_audit_log_as_html_email as _send
    try:
        text = Path(report_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        text = ""
    subj = subject(text, os.uname().nodename)
    sent = []
    for address in to:
        if _send(str(report_path), address, subj):
            sent.append(address)
        else:
            print(t("cron_mail.not_sent", address=address, path=report_path), file=err)
    return sent
