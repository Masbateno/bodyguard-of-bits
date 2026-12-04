"""v0.46.0 (B-065) — ``--fix --apply -y`` says what it gives up, and the journal of fixes records it.

Decided with the user (4 December 2026): the warning takes the place of the
0.17 banner — after the list, before the first command — and asks nothing, so
a script that passes ``-y`` keeps running; it says what is lost, the risk, how
to avoid it and what ``-y`` does not get round. Each command ``-y`` launches is
written to the journal as run without confirmation, and ``--fix-journal`` and
``--manage-logs`` say so.
"""

from __future__ import annotations

import io
import json
import re
from contextlib import redirect_stdout
from unittest.mock import patch

from bob import _collector as C
from bob import _names
from bob import fix_journal as FJ
from bob import fix_witness as W
from bob import fixes, i18n
from bob import fixlog as L
from tests.test_fixes import make_config, make_engine, make_finding
from tests.test_v0400_fixlog_screens import journald  # noqa: F401 — the system log, played by a list

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _run(monkeypatch, *, yes, child=False, answer="y", columns=100):
    """--fix --apply on one ufw fix: what it printed, and what each journal
    entry was started with."""
    import shutil
    monkeypatch.setattr(fixes, "_in_child", lambda: child)
    monkeypatch.setattr(fixes, "_authenticate", lambda t: None)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(80, 24): __import__("os").terminal_size((columns, 24)))
    started = []
    monkeypatch.setattr(FJ, "start", lambda **kw: started.append(kw) or "id1")
    monkeypatch.setattr(FJ, "finish", lambda *a, **kw: {})
    buf = io.StringIO()
    with patch("bob.fixes._run_fix_command", return_value=("ok", 0, b"")), \
         patch("builtins.input", return_value=answer), redirect_stdout(buf):
        fixes.run_fixes(make_engine(make_finding(cmd="sudo ufw --force delete 1")), make_config(yes=yes), i18n.t)
    return _ANSI.sub("", buf.getvalue()), started


def _flat(text: str) -> str:
    return " ".join(text.split())


# --- the warning -------------------------------------------------------------------------------------

def test_the_warning_says_what_is_lost_the_risk_the_way_out_and_what_stays(monkeypatch):
    out, _ = _run(monkeypatch, yes=True)
    flat = _flat(out)
    said = [_flat(i18n.t("fixes.auto_mode_banner", count=1))]
    said += [_flat(i18n.t(k)) for k in ("fixes.yes_lost", "fixes.yes_risk", "fixes.yes_avoid")]
    for sentence in said:
        assert sentence in flat, sentence
    # before the first command, in this order
    places = [flat.index(sentence) for sentence in said]
    assert places == sorted(places) and places[-1] < flat.index("→ sudo ufw --force delete 1")


def test_without_yes_nothing_of_it_is_said(monkeypatch):
    out, _ = _run(monkeypatch, yes=False)
    assert _flat(i18n.t("fixes.yes_lost")) not in _flat(out)
    assert _flat(i18n.t("fixes.auto_mode_banner", count=1)) not in _flat(out)


def test_in_the_split_the_persons_own_sudo_is_named(monkeypatch):
    flat = _flat(_run(monkeypatch, yes=True, child=True)[0])
    assert _flat(i18n.t("fixes.yes_not_bypassed")) in flat
    assert _flat(i18n.t("fixes.yes_not_bypassed_direct")) not in flat


def test_without_an_account_behind_root_no_sudo_is_named(monkeypatch):
    """A root login or a cron job: the commands run directly, there is no
    sudo of the person's for -y to leave alone."""
    flat = _flat(_run(monkeypatch, yes=True, child=False)[0])
    assert _flat(i18n.t("fixes.yes_not_bypassed_direct")) in flat
    assert "sudo or doas" not in flat


def test_the_lines_fit_a_narrow_terminal(monkeypatch):
    out, _ = _run(monkeypatch, yes=True, columns=60)
    start = out.index(_flat(i18n.t("fixes.auto_mode_banner", count=1)).split()[0] + " ")
    warning = out[out.rindex("\n", 0, start) + 1:].split("→")[0]       # from the ⚠ line to the first command
    lines = [ln for ln in warning.splitlines() if ln.strip()]
    assert len(lines) > 5
    assert max(len(ln) for ln in lines) <= 60, max(lines, key=len)


def test_it_asks_nothing(monkeypatch):
    """-y keeps a script running: input() is never called."""
    import shutil
    monkeypatch.setattr(fixes, "_in_child", lambda: False)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(80, 24): __import__("os").terminal_size((100, 24)))
    monkeypatch.setattr(FJ, "start", lambda **kw: "id1")
    monkeypatch.setattr(FJ, "finish", lambda *a, **kw: {})
    with patch("bob.fixes._run_fix_command", return_value=("ok", 0, b"")), \
         patch("builtins.input") as asked, redirect_stdout(io.StringIO()):
        fixes.run_fixes(make_engine(make_finding(cmd="sudo ufw --force delete 1")), make_config(yes=True), i18n.t)
    asked.assert_not_called()


# --- the journal -------------------------------------------------------------------------------------

def test_a_command_launched_by_yes_is_journaled_as_unasked(monkeypatch):
    _out, started = _run(monkeypatch, yes=True)
    assert [kw["unasked"] for kw in started] == [True]


def test_a_command_answered_y_is_not_journaled_as_unasked(monkeypatch):
    _out, started = _run(monkeypatch, yes=False, answer="y")
    assert [kw["unasked"] for kw in started] == [False]


def test_the_mark_is_written_and_read_back(journald):
    FJ.start(finding="ufw.inactive", message="m", command="sudo ufw --force enable", how="shell", unasked=True)
    FJ.start(finding="ufw.inactive", message="m", command="sudo ufw --force enable", how="shell")
    events = [json.loads(ln) for ln in FJ.path().read_text().splitlines()]
    assert [e.get("unasked") for e in events if e.get("kind") == "run"] == [True, None]
    journal = FJ.load()
    assert [e.unasked for e in journal.entries] == [True, False]
    assert W.verify(journal).overall == "intact"


def test_an_entry_without_the_mark_reads_as_before(journald):
    """Written only when true: an entry of an earlier version and an entry
    answered y are the same line."""
    FJ.start(finding="f", message="m", command="true", how="shell", unasked=False)
    run = [json.loads(ln) for ln in FJ.path().read_text().splitlines()][-1]
    assert run["kind"] == "run" and "unasked" not in run


def test_only_true_reads_as_unasked(journald):
    for value in ("no", 1, "true"):
        FJ._append({"kind": "run", "id": f"hand{value}", "finding": "f", "message": "m",
                    "command": "true", "how": "shell", "unasked": value})
    assert [e.unasked for e in FJ.load().entries] == [False, False, False]


def test_root_takes_only_a_boolean_mark(monkeypatch):
    monkeypatch.setattr(FJ, "start", lambda **kw: "id1")
    base = {"finding": "x", "message": "m", "command": "sudo ufw --force enable", "how": "shell"}
    assert C.answer("fix_journal.start", {**base, "unasked": True}) == ("ok", "id1")
    assert C.answer("fix_journal.start", {**base, "unasked": False}) == ("ok", "id1")
    for bad in ("yes", 1, None, [True]):
        assert C.answer("fix_journal.start", {**base, "unasked": bad})[:2] == ("err", "Refused"), bad


# --- what the journal's readers say ------------------------------------------------------------------

def test_the_list_and_the_detail_say_it(journald):
    FJ.start(finding="ufw.inactive", message="m", command="sudo ufw --force enable", how="shell", unasked=True)
    journal = FJ.load()
    entry, verdict = journal.entries[0], W.verify(journal)
    row = _names.plain(L.entry_row(entry, verdict, i18n.t)[0])
    assert i18n.t("fixlog.unasked_tag") in row
    detail = L.entry_detail(entry, verdict, i18n.t)
    assert detail[2] == (i18n.t("fixlog.detail.unasked"), "warn")     # right after who launched it
    assert detail[1][0] == i18n.t("fixlog.detail.who", who=L.who(entry.who))
    text, _overall = L.text_report(i18n.t)
    assert any(i18n.t("fixlog.unasked_tag") in _names.plain(line) for line, _k in text)


def test_a_confirmed_command_says_nothing_of_it(journald):
    FJ.start(finding="ufw.inactive", message="m", command="sudo ufw --force enable", how="shell")
    journal = FJ.load()
    entry, verdict = journal.entries[0], W.verify(journal)
    assert i18n.t("fixlog.unasked_tag") not in _names.plain(L.entry_row(entry, verdict, i18n.t)[0])
    assert i18n.t("fixlog.detail.unasked") not in [text for text, _k in L.entry_detail(entry, verdict, i18n.t)]
