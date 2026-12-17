"""v0.53.0 (B-093) — two reports started in the same second are two files.

A report was named to the second (``bob_YYYYMMDD_HHMMSS.log``) and opened
with O_TRUNC: two detailed audits started in the same second in one folder —
the team's shared folder, or a cron job and a run by hand — opened the same
file, and the second truncated the first while it wrote. Now a report is
created exclusively (O_EXCL) and takes the next free name.
"""

from __future__ import annotations

import datetime as _dt
import errno

import pytest

from bob import manage_logs, report


class _Frozen(_dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls(2026, 12, 13, 18, 30, 5)


@pytest.fixture
def same_second(monkeypatch):
    monkeypatch.setattr(report, "datetime", _Frozen)


def test_two_reports_in_one_second_are_two_files(tmp_path, same_second):
    first = report.AuditReport.open(directory=tmp_path, version="0.53.0")
    first.write_raw("the first audit")
    second = report.AuditReport.open(directory=tmp_path, version="0.53.0")
    second.write_raw("the second audit")
    first.close()
    second.close()
    assert first.path.name == "bob_20261213_183005.log"
    assert second.path.name == "bob_20261213_183005_2.log"
    assert "the first audit" in first.path.read_text()
    assert "the second audit" not in first.path.read_text()


def test_a_name_already_taken_is_left_alone(tmp_path, same_second):
    taken = tmp_path / "bob_20261213_183005.log"
    taken.write_text("someone else's\n")
    r = report.AuditReport.open(directory=tmp_path, version="0.53.0")
    r.close()
    assert taken.read_text() == "someone else's\n"
    assert r.path.name == "bob_20261213_183005_2.log"


def test_the_constructor_never_truncates_an_existing_file(tmp_path):
    there = tmp_path / "bob_x.log"
    there.write_text("kept\n")
    with pytest.raises(FileExistsError):
        report.AuditReport(path=there)
    assert there.read_text() == "kept\n"


def test_a_second_full_of_reports_is_said(tmp_path, same_second, monkeypatch):
    monkeypatch.setattr(report, "_MAX_SAME_SECOND", 2)
    report.AuditReport.open(directory=tmp_path, version="0.53.0").close()
    report.AuditReport.open(directory=tmp_path, version="0.53.0").close()
    with pytest.raises(FileExistsError) as caught:
        report.AuditReport.open(directory=tmp_path, version="0.53.0")
    assert caught.value.errno == errno.EEXIST


def test_the_readers_keep_the_second_report(tmp_path, same_second):
    for _ in range(3):
        report.AuditReport.open(directory=tmp_path, version="0.53.0").close()
    names = [p.name for p in sorted(tmp_path.glob("bob_*.log"))]
    assert names == ["bob_20261213_183005.log", "bob_20261213_183005_2.log", "bob_20261213_183005_3.log"]
    assert manage_logs._parse_log_date(tmp_path / names[1]) == "2026-12-13 18:30"
