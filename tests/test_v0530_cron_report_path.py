"""v0.53.0 (B-094, then B-055 step 5) — the scheduled audit mails its own report.

The generated script took the newest ``bob_*.log`` of its folder after the
audit (``ls -t | head -1``): a run that wrote no report mailed an older one
under its own exit code, and two runs that overlapped could swap theirs. The
audit now sends the mail itself, at its end (bob/cron/_mail.py), with the
report it wrote — as the account it runs as, ``bob-audit`` when there is one
(B-055 step 5, block A). The script only marks the run as scheduled and names
the addresses.

The script itself runs here (``/bin/sh``) with a stand-in for ``bob``.
"""

from __future__ import annotations

import io
import os
import subprocess

import pytest

from bob.cron import _io, _mail

pytestmark = pytest.mark.skipif(not os.access("/bin/sh", os.X_OK), reason="no /bin/sh to run the script with")

_STUB_BOB = """#!/bin/sh
# stands in for bob: records what it was given, exits 2
printf 'scheduled=%s\\nemails=%s\\nargs=%s\\n' "$BOB_SCHEDULED" "$BOB_NOTIFY_EMAILS" "$*" > "$STUB_SAW"
exit 2
"""


def _run_script(tmp_path, monkeypatch, emails="ops@example.invalid,sec@example.invalid"):
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    (stubs / "bob").write_text(_STUB_BOB)
    (stubs / "bob").chmod(0o755)
    monkeypatch.setattr(_io, "resolve_audit_binary", lambda: (str(stubs / "bob"), True))
    monkeypatch.setattr(_io, "_needs_pythonpath", lambda: False)
    script = _io.build_script_content(emails, tmp_path / "logs")
    (tmp_path / "job.sh").write_text(script)
    saw = tmp_path / "saw"
    done = subprocess.run(["/bin/sh", str(tmp_path / "job.sh")], capture_output=True, text=True, timeout=30,
                          env={"PATH": "/usr/bin:/bin", "STUB_SAW": str(saw)})
    return done, dict(line.split("=", 1) for line in saw.read_text().splitlines())


def test_the_script_marks_the_run_scheduled_and_names_the_addresses(tmp_path, monkeypatch):
    done, saw = _run_script(tmp_path, monkeypatch)
    assert saw["scheduled"] == "1"
    assert saw["emails"] == "ops@example.invalid,sec@example.invalid"
    assert saw["args"] == "--quiet --detailed"
    assert done.returncode == 2          # the audit's own code, the script adds none


def _t(key, **kw):
    return key + " " + " ".join(f"{k}={v}" for k, v in sorted(kw.items()))


def test_the_report_of_this_run_is_mailed_to_each_address(tmp_path):
    report = tmp_path / "bob_20261213_020000.log"
    report.write_text("Score     : ≤ 6/10\n")
    (tmp_path / "bob_20261213_020001.log").write_text("another run\n")    # newer, not ours
    sent = []
    done = _mail.after_audit(report, 2, _t, environ={_mail.NOTIFY_ENV: "a@example.invalid, b@example.invalid"},
                             _send=lambda path, to, subj: sent.append((path, to, subj)) or True)
    assert done == ["a@example.invalid", "b@example.invalid"]
    assert [s[0] for s in sent] == [str(report)] * 2
    assert sent[0][2].endswith(" - Score ≤ 6/10")


def test_a_run_without_a_report_mails_nothing_and_says_so(tmp_path):
    err = io.StringIO()
    sent = []
    done = _mail.after_audit(None, 2, _t, environ={_mail.NOTIFY_ENV: "a@example.invalid"},
                             _send=lambda *a: sent.append(a) or True, _err=err)
    assert done == [] and sent == []
    assert "cron_mail.no_report code=2" in err.getvalue()
    gone = tmp_path / "bob_x.log"
    done = _mail.after_audit(gone, 1, _t, environ={_mail.NOTIFY_ENV: "a@example.invalid"},
                             _send=lambda *a: sent.append(a) or True, _err=err)
    assert done == [] and sent == []


def test_a_clean_audit_or_no_address_mails_nothing(tmp_path):
    report = tmp_path / "bob_x.log"
    report.write_text("Score : 10/10\n")
    sent = []
    send = lambda *a: sent.append(a) or True      # noqa: E731
    assert _mail.after_audit(report, 0, _t, environ={_mail.NOTIFY_ENV: "a@example.invalid"}, _send=send) == []
    assert _mail.after_audit(report, 2, _t, environ={}, _send=send) == []
    assert sent == []


def test_a_mail_the_system_refused_is_said(tmp_path):
    report = tmp_path / "bob_x.log"
    report.write_text("Score : 4/10\n")
    err = io.StringIO()
    done = _mail.after_audit(report, 2, _t, environ={_mail.NOTIFY_ENV: "a@example.invalid"},
                             _send=lambda *a: False, _err=err)
    assert done == []
    assert "cron_mail.not_sent" in err.getvalue() and "a@example.invalid" in err.getvalue()


def test_the_audit_mails_once_its_exit_code_is_known():
    import inspect

    from bob import __main__ as main
    src = inspect.getsource(main._run)
    assert src.index("_cron_mail.after_audit(report.path, _exit, t)") > src.index("_exit = EXIT_OK")
