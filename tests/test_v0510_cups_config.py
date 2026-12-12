"""v0.51.0 (asked by the user, 12 December 2026) — CUPS in ``bob
--manage-config``: cupsd.conf and cups-files.conf, each new text checked by
``cupsd -t`` on a copy beside the real other file, its warnings counted
(measured with cups 2.4.10, Debian 13: an unknown directive, a boolean, a
LogLevel or a number it cannot read are said, then "is OK", exit 0); the
restart proposed (cups.service cannot reload); the audit's CUPS findings
beside the lines. No host is read: cupsd and systemctl are stood in for."""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import config_files as C
from bob import team

BANNERS = 'cupsdLoadBanners: Unable to open banner directory "/usr/share/cups/banners": No such file or directory'


@pytest.fixture
def cups(tmp_path, monkeypatch):
    server = tmp_path / "cupsd.conf"
    files_ = tmp_path / "cups-files.conf"
    server.write_text("Listen localhost:631\nBrowsing No\n")
    files_.write_text("SystemGroup lpadmin\n")
    monkeypatch.setattr(C, "_CUPSD_CONF", server)
    monkeypatch.setattr(C, "_CUPS_FILES", files_)
    monkeypatch.setattr(C, "_cupsd", lambda: "/usr/sbin/cupsd")
    state = {"argv": [], "answer": (0, "")}

    def run(argv, err_only=False):
        state["argv"].append(list(argv))
        code, said = state["answer"]
        copy = argv[argv.index("-c") + 1] if "-c" in argv else ""
        return code, said.replace("COPY", copy)
    monkeypatch.setattr(C, "_run", run)
    state["server"], state["files"] = server, files_
    return state


def _file(kind):
    return next(f for f in C.files("cups") if f.kind == kind)


def test_both_files_are_listed_printers_conf_never(cups):
    found = C.files("cups")
    assert [(f.path.name, f.role, f.kind, f.state) for f in found] == [
        ("cupsd.conf", "main", "cupsd", "readable"), ("cups-files.conf", "files", "cups_files", "readable")]
    assert [g for g, _fs in C.grouped(found)] == ["cups"]
    assert "edit:cups" in team.EDIT_ATTRIBUTES and C.ATTRIBUTES["cups"] == "edit:cups"


def test_a_clean_text_passes_the_banners_line_is_no_fault(cups):
    cups["answer"] = (0, f'{BANNERS}\n"/etc/cups/cups-files.conf" is OK.\n"COPY" is OK.\n')
    assert C.validate(_file("cupsd"), b"Listen localhost:631\n") == (True, [])


@pytest.mark.parametrize("said", [
    "Unknown directive FooBar on line 3 of COPY.",
    "Unknown boolean value maybe on line 3 of COPY.",
    "Unknown LogLevel loud on line 3 of COPY.",
    "Bad integer value for MaxJobs on line 3 of COPY.",
])
def test_a_warning_with_exit_0_refuses_the_text(cups, said):
    cups["answer"] = (0, f'{said}\n{BANNERS}\n"COPY" is OK.\n')
    ok, lines = C.validate(_file("cupsd"), b"FooBar yes\n")
    assert not ok
    assert lines == [said.replace("COPY", str(cups["server"]))]       # the real file named


def test_errors_with_exit_1_refuse_the_text(cups):
    cups["answer"] = (1, 'Unexpected end-of-file at line 3 while reading location.\n"COPY" contains errors.\n')
    ok, lines = C.validate(_file("cupsd"), b"<Location /x>\n")
    assert not ok and lines[-1] == f'"{cups["server"]}" contains errors.'


def test_each_file_is_checked_beside_the_real_other_one(cups):
    C.validate(_file("cupsd"), b"Browsing No\n")
    C.validate(_file("cups_files"), b"SystemGroup lpadmin\n")
    server, files_ = cups["argv"]
    assert server[:3] == ["/usr/sbin/cupsd", "-t", "-c"] and server[3] != str(cups["server"])
    assert server[4:] == ["-s", str(cups["files"])]
    assert files_[:4] == ["/usr/sbin/cupsd", "-t", "-c", str(cups["server"])]
    assert files_[4] == "-s" and files_[5] != str(cups["files"])


def test_without_cupsd_nothing_is_edited(cups, monkeypatch):
    monkeypatch.setattr(C, "_cupsd", lambda: None)
    assert C.available("cups") == "no_cupsd"
    assert C.validate(_file("cupsd"), b"") == (False, ["no_cupsd"])


def test_cups_is_restarted_never_reloaded(monkeypatch):
    monkeypatch.setattr(C, "_active", lambda unit: unit == "cups.service")
    assert C.reload_command("cups") == (["systemctl", "restart", "cups.service"], "")
    monkeypatch.setattr(C, "_active", lambda unit: False)
    monkeypatch.setattr(C.shutil, "which", lambda name: None)
    assert C.reload_command("cups") == (None, "reload_cups_not_running")


def test_the_audit_s_cups_findings_are_beside_the_lines(monkeypatch):
    from types import SimpleNamespace

    from bob.checks import cups as check
    seen = SimpleNamespace(key="cups.listen_exposed", level=None, message="Listen 0.0.0.0:631", detail="", cmd="")
    monkeypatch.setattr(check.CupsSnapshot, "from_system", classmethod(lambda cls: "snapshot"))
    monkeypatch.setattr(check, "check_cups", lambda snap, t: SimpleNamespace(findings=[seen]))
    assert C.findings("cups", lambda k, **kw: k) == [seen]
    assert "cups.cfg_unreadable" in C.UNREAD_KEYS


def test_a_location_block_s_bounds_are_no_directive():
    assert C._directive("cups", "<Location /admin>") == ""
    assert C._directive("cups", "  Listen 0.0.0.0:631") == "listen"
