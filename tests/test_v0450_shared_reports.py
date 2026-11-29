"""v0.45.0 — B-055 step 3: with a team, the ``-d`` reports are the team's.

Decided with the user (28 November 2026): a team declared and its group
``bob`` existing, new reports go to /var/lib/bob/reports (root:bob 2770, each
report 0640); without a team nothing changes. The audit runs as the calling
account: the kernel decides who writes there; outside the group, one's own
folder, said. Root and the group are seams here.
"""

from __future__ import annotations

import os
import stat
from types import SimpleNamespace

import pytest

from bob import i18n, shared_reports as S


@pytest.fixture(autouse=True)
def _english():
    before = i18n.current_lang()
    i18n.init("en")
    yield
    i18n.init(before)


@pytest.fixture
def shared(tmp_path, monkeypatch):
    d = tmp_path / "lib" / "reports"
    monkeypatch.setattr(S, "DIR", d)
    monkeypatch.setattr(S, "_ROOT_UID", os.getuid())
    monkeypatch.setattr(S.os, "geteuid", lambda: 0)
    monkeypatch.setattr(S, "team_gid", lambda: os.getgid())
    return d


def test_without_a_team_nothing_is_made(shared, monkeypatch):
    monkeypatch.setattr(S, "team_gid", lambda: None)
    assert S.ensure() is None and not shared.exists()
    assert S.for_me() == (None, False)


def test_with_a_team_the_folder_is_made_setgid_2770(shared):
    assert S.ensure() == shared
    assert stat.S_IMODE(os.stat(shared).st_mode) == 0o2770


def test_a_folder_widened_by_hand_is_brought_back(shared):
    S.ensure()
    os.chmod(shared, 0o777)
    S.ensure()
    assert stat.S_IMODE(os.stat(shared).st_mode) == 0o2770


def test_a_folder_not_roots_is_left_alone(shared, monkeypatch):
    S.ensure()
    os.chmod(shared, 0o755)
    monkeypatch.setattr(S, "_ROOT_UID", os.getuid() + 1)
    assert S.ensure() is None and stat.S_IMODE(os.stat(shared).st_mode) == 0o755


def test_an_account_that_may_write_gets_the_shared_folder(shared):
    S.ensure()
    assert S.for_me() == (shared, True)


def test_an_account_that_may_not_keeps_its_own_and_is_told(shared, monkeypatch, tmp_path, capsys):
    from bob import manage_logs
    S.ensure()
    monkeypatch.setattr(S.os, "access", lambda p, m: False)
    own = tmp_path / "own"
    cfg = SimpleNamespace(get=lambda k: str(own) if k == "log_dir" else None)
    got = manage_logs.get_or_prompt_log_dir(cfg, SimpleNamespace(output_dir=""), i18n.t)
    assert got == own
    assert "Not in the team's group bob" in capsys.readouterr().out


def test_the_shared_folder_wins_over_a_saved_one_but_not_over_output_dir(shared, tmp_path):
    from bob import manage_logs
    S.ensure()
    cfg = SimpleNamespace(get=lambda k: str(tmp_path / "own") if k == "log_dir" else None)
    assert manage_logs.get_or_prompt_log_dir(cfg, SimpleNamespace(output_dir=""), i18n.t) == shared
    explicit = tmp_path / "explicit"
    assert manage_logs.get_or_prompt_log_dir(cfg, SimpleNamespace(output_dir=str(explicit)), i18n.t) == explicit


def test_a_report_in_the_shared_folder_is_0640_and_keeps_its_group(shared, monkeypatch):
    from bob import report, sysinfo
    S.ensure()
    handed = []
    monkeypatch.setattr(sysinfo, "chown_fd_to_sudo_user", lambda fd, lexical=None: handed.append(fd))
    r = report.AuditReport(shared / "bob_test.log")
    r.close() if hasattr(r, "close") else None
    assert stat.S_IMODE(os.stat(shared / "bob_test.log").st_mode) == 0o640
    assert handed == []                     # not handed to the caller's own group


def test_a_report_elsewhere_is_still_0600_and_handed_over(shared, monkeypatch, tmp_path):
    from bob import report, sysinfo
    handed = []
    monkeypatch.setattr(sysinfo, "chown_fd_to_sudo_user", lambda fd, lexical=None: handed.append(fd))
    r = report.AuditReport(tmp_path / "bob_mine.log")
    r.close() if hasattr(r, "close") else None
    assert stat.S_IMODE(os.stat(tmp_path / "bob_mine.log").st_mode) == 0o600 and handed


def test_a_reports_state_in_the_shared_folder_is_the_teams_too(shared, monkeypatch):
    """Option A, chosen by the user (28 November 2026): the comparison, the
    history line and the score's computation, readable by the team."""
    from bob import compare
    S.ensure()
    handed = []
    monkeypatch.setattr(compare, "chown_to_sudo_user", lambda p: handed.append(p))
    report = shared / "bob_x.log"
    report.write_text("")
    compare.save_report_state(report, compare.AuditBaseline(timestamp="2026-11-28T22:00:00", score=8, alert_count=0, warn_count=0), {"score": 8})
    st = os.stat(compare.state_path(report))
    assert stat.S_IMODE(st.st_mode) == 0o640 and handed == []


def test_a_reports_state_elsewhere_stays_0600_and_handed_over(shared, monkeypatch, tmp_path):
    from bob import compare
    handed = []
    monkeypatch.setattr(compare, "chown_to_sudo_user", lambda p: handed.append(p))
    report = tmp_path / "bob_y.log"
    report.write_text("")
    compare.save_report_state(report, compare.AuditBaseline(timestamp="2026-11-28T22:00:00", score=8, alert_count=0, warn_count=0), {"score": 8})
    assert stat.S_IMODE(os.stat(compare.state_path(report)).st_mode) == 0o600 and handed
