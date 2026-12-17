"""v0.53.0 (B-055 step 5, block B) — scheduled audits as hardened systemd timers.

Designed with the user and measured on 14 December 2026 (bob/cron/_timer.py):
a systemd host's new job is a timer and a hardened service; a schedule systemd
cannot say exactly stays in cron, said; no catching up; a cron job moves only
when asked, from its menu in --manage-cron; the team's summary unit is hardened
too; the audit leaves its own unit out of systemd_hardening.

No test asks the host's systemd: conftest points the units at a folder of the
test's own and fails on systemctl; the tests that want a systemd host say so.
"""

from __future__ import annotations

import json
import pickle
from pathlib import Path
from types import SimpleNamespace

import pytest

from bob import _collector as C, i18n
from bob.checks import systemd_hardening as SH
from bob.cron import _io, _parse, _timer


#: Taken at import, before conftest replaces it for every test.
_REAL_OWN_UNIT = SH._own_unit
_REAL_SYSTEMCTL = _timer._systemctl     # before conftest makes it fail the test


def _t(key, **kw):
    return i18n.t(key, **kw)


# ---------------------------------------------------------------------------
# The schedule in systemd's words
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("expr, calendar", [
    ("0 3 * * *", "*-*-* 3:0:00"),
    ("30 22 * * 1,3,5", "Mon,Wed,Fri *-*-* 22:30:00"),
    ("15 4 1,15 * *", "*-*-1,15 4:15:00"),
    ("*/15 * * * *", "*-*-* *:0,15,30,45:00"),
    ("0 0-23/3 * * *", "*-*-* 0,3,6,9,12,15,18,21:0:00"),
    ("5 6 * * 0", "Sun *-*-* 6:5:00"),
    ("5 6 * * 7", "Sun *-*-* 6:5:00"),
    ("0 2 * 1,7 *", "*-1,7-* 2:0:00"),
    ("0 9 * * 1-5", "Mon,Tue,Wed,Thu,Fri *-*-* 9:0:00"),
    ("0 12 */5 * *", "*-*-1,6,11,16,21,26,31 12:0:00"),
    ("1-5 3 * * *", "*-*-* 3:1..5:00"),
])
def test_a_cron_schedule_is_said_in_oncalendar(expr, calendar):
    """Each pair was checked against systemd-analyze calendar (40 next runs)."""
    assert _timer.oncalendar(expr) == calendar


@pytest.mark.parametrize("expr", [
    "0 3 1 * 1",          # cron: the 1st OR a Monday; systemd: both
    "0 3 * * */2",        # a stepped day of the week
    "0 3 * *",            # four fields
    "0 25 * * *",         # out of range
    "a 3 * * *",
])
def test_a_schedule_systemd_cannot_say_is_none(expr):
    assert _timer.oncalendar(expr) is None


# ---------------------------------------------------------------------------
# The units
# ---------------------------------------------------------------------------

def _units(expr="0 3 * * *"):
    return _timer.unit_texts("nightly", "Nightly", "ops@example.org", expr,
                             "/usr/local/bin/bob-nightly", "2026-12-14T10:00:00+01:00 by x")


def test_the_service_carries_every_measured_directive():
    service, _ = _units()
    for line in _timer.HARDENING:
        assert line in service.splitlines(), line
    assert "ExecStart=/usr/local/bin/bob-nightly" in service.splitlines()


@pytest.mark.parametrize("directive", [
    "PrivateTmp", "NoNewPrivileges", "ProtectSystem=strict", "PrivateNetwork", "ProtectProc", "PrivateDevices",
    "ProtectHome", "ProtectKernelModules",
])
def test_what_was_measured_to_break_the_audit_or_the_mail_is_left_out(directive):
    """PrivateTmp: the audit read the unit's /tmp; NoNewPrivileges and
    ProtectSystem=strict: postfix and Exim delivered nothing; ProtectHome:
    the audit run as root, without bob-audit, stopped on a read-only /root;
    ProtectKernelModules: /usr/lib/modules hidden, 9531 files the
    file-capability scan no longer read on a real Fedora 44 (all measured)."""
    service, timer = _units()
    assert directive not in service + timer


def test_the_capabilities_are_the_measured_fourteen():
    """Each measured needed (Mint, Fedora 44, Ubuntu Server 26.04): SMART needs
    SYS_RAWIO, podman as root SYS_ADMIN, iptables-legacy NET_RAW, snap-confine
    (MicroK8s' ctr) SYS_CHROOT, CHOWN, FOWNER and SYS_RESOURCE; CAP_SYSLOG
    changed nothing on any host: left out."""
    service, _ = _units()
    caps = next(x for x in service.splitlines() if x.startswith("CapabilityBoundingSet="))
    assert set(caps.split("=", 1)[1].split()) == {
        "CAP_DAC_READ_SEARCH", "CAP_DAC_OVERRIDE", "CAP_SYS_PTRACE", "CAP_NET_ADMIN",
        "CAP_SETUID", "CAP_SETGID", "CAP_AUDIT_CONTROL", "CAP_SYS_RAWIO", "CAP_SYS_ADMIN",
        "CAP_NET_RAW", "CAP_SYS_CHROOT", "CAP_CHOWN", "CAP_FOWNER", "CAP_SYS_RESOURCE"}
    assert len(caps.split("=", 1)[1].split()) == 14, "each named once"


def test_the_filter_lets_podman_open_its_proc():
    """podman 5.8 calls fsopen (@mount) before anything: without it, killed by
    the filter, a core dump each run and no container examined (Fedora 44)."""
    service, _ = _units()
    assert "SystemCallFilter=@system-service @mount" in service.splitlines()


def test_an_audit_that_found_something_is_a_service_that_succeeded():
    """Exit 1 (warnings) and 2 (alerts) are an audit that ran; 3 stays a failure."""
    service, _ = _units()
    assert "SuccessExitStatus=1 2" in service.splitlines()


def test_a_missed_run_is_not_caught_up():
    """The user's choice: as cron, no Persistent=."""
    _, timer = _units()
    assert "Persistent" not in timer
    assert "OnCalendar=*-*-* 3:0:00" in timer.splitlines()


def test_the_timer_holds_what_manage_cron_lists():
    _, timer = _units("30 22 * * 1,3,5")
    lines = timer.splitlines()
    assert lines[0].startswith("# BOB timer — generated 2026-12-14")
    assert "# name: Nightly" in lines and "# email: ops@example.org" in lines
    assert "# schedule: 30 22 * * 1,3,5" in lines


def test_a_newline_in_the_name_or_addresses_writes_no_line_of_its_own():
    _, timer = _timer.unit_texts("x", "a\n[Timer]\nOnCalendar=minutely", "a@example.org\nOnCalendar=minutely",
                                 "0 3 * * *", "/usr/local/bin/bob-x", "now by x")
    assert [x for x in timer.splitlines() if x.startswith("OnCalendar=")] == ["OnCalendar=*-*-* 3:0:00"]


def test_an_untranslatable_schedule_writes_no_unit():
    with pytest.raises(ValueError):
        _units("0 3 1 * 1")


def test_the_team_summary_unit_is_hardened_and_may_write_its_journal(monkeypatch):
    from bob import team_mail
    monkeypatch.setattr(team_mail, "_command", lambda: "/usr/local/bin/bob --team mail-summary")
    service, _timer_unit = team_mail._timer_text("07:30")
    lines = service.splitlines()
    for line in _timer.HARDENING:
        if not line.startswith("CapabilityBoundingSet="):
            assert line in lines, line
    caps = next(x for x in lines if x.startswith("CapabilityBoundingSet=")).split("=", 1)[1].split()
    assert {"CAP_CHOWN", "CAP_FOWNER", "CAP_LINUX_IMMUTABLE"} <= set(caps)
    assert len(caps) == len(set(caps)), "a capability both sets hold is named once"
    assert "Environment=BOB_SCHEDULED=1" in lines


# ---------------------------------------------------------------------------
# Root writes, reads, changes and removes them
# ---------------------------------------------------------------------------

class _Systemd:
    """A systemd host: systemctl recorded, answering *fail* for one verb."""

    def __init__(self, fail=None):
        self.calls, self.fail = [], fail

    def __call__(self, *args):
        self.calls.append(args)
        return f"{args[0]} refused" if args[0] == self.fail else None


@pytest.fixture
def host(tmp_path, monkeypatch):
    from bob import config
    cron_d, bin_d = tmp_path / "cron.d", tmp_path / "bin"
    cron_d.mkdir()
    bin_d.mkdir()
    monkeypatch.setattr(_parse, "CRON_DIR", cron_d)
    monkeypatch.setattr(_parse, "LEGACY_CRON_PATH", cron_d / "bob")
    monkeypatch.setattr(_parse, "SCRIPT_DIR", bin_d)
    monkeypatch.setattr(_io, "use_crontab", lambda: False)
    monkeypatch.setattr(_io, "_needs_pythonpath", lambda: False)
    monkeypatch.setattr(config.UserConfig, "load",
                        lambda path=None: SimpleNamespace(get=lambda k, d=None: str(tmp_path / "logs") if k == "log_dir" else d,
                                                          set=lambda k, v: None))
    systemd = _Systemd()
    monkeypatch.setattr(_timer, "available", lambda: True)
    monkeypatch.setattr(_timer, "_systemctl", systemd)
    return SimpleNamespace(cron_d=cron_d, bin_d=bin_d, units=_timer.UNIT_DIR, systemd=systemd)


def test_a_new_job_on_a_systemd_host_is_a_timer(host):
    done = _io.install_job("nightly", "ops@example.org", "0 3 * * *", "--profile server --english")
    assert done["timer"] is True and done["kept"] == ""
    assert done["cron"] == str(host.units / "bob-audit-nightly.timer")
    assert (host.units / "bob-audit-nightly.service").is_file()
    assert not list(host.cron_d.iterdir()), "no cron line beside the timer"
    assert ("daemon-reload",) in host.systemd.calls
    assert ("enable", "--now", "bob-audit-nightly.timer") in host.systemd.calls
    assert ("is-enabled", "--quiet", "bob-audit-nightly.timer") in host.systemd.calls


def test_a_schedule_systemd_cannot_say_stays_in_cron_and_is_said(host):
    done = _io.install_job("nightly", "", "0 3 1 * 1", "")
    assert done["timer"] is False and done["kept"] == "untranslatable"
    assert (host.cron_d / "bob-nightly").is_file()
    assert not list(host.units.glob("*.timer"))


def test_without_cron_nor_a_sayable_schedule_nothing_is_left(host, monkeypatch):
    monkeypatch.setattr(_parse, "CRON_DIR", host.cron_d / "absent")
    done = _io.install_job("nightly", "", "0 3 1 * 1", "")
    assert done == {"failed": "", "error": "no_scheduler"}
    assert not (host.bin_d / "bob-nightly").exists(), "no script without a scheduler"


def test_a_timer_systemd_refuses_is_taken_back_with_its_script(host):
    host.systemd.fail = "enable"
    done = _io.install_job("nightly", "", "0 3 * * *", "")
    assert done["error"] == "enable refused"
    assert done["failed"] == str(host.units / "bob-audit-nightly.timer"), "the failure names the timer, not a cron file"
    assert not list(host.units.iterdir()), "both units removed"
    assert not (host.bin_d / "bob-nightly").exists()


def test_systemctl_is_given_time_on_a_busy_host(monkeypatch):
    """A daemon-reload took more than 30 s on a real Ubuntu Server 26.04
    (MicroK8s, 797 units) right after an audit: at 30 s the timer was refused."""
    seen = {}

    def run(cmd, **kw):
        seen.update(kw, cmd=cmd)
        return SimpleNamespace(returncode=0, stderr="")
    monkeypatch.setattr(_timer.subprocess, "run", run)
    assert _REAL_SYSTEMCTL("daemon-reload") is None
    assert seen["cmd"] == ["systemctl", "daemon-reload"]
    assert seen["timeout"] >= 120


def test_a_new_timer_replaces_the_cron_job_of_the_same_name(host, monkeypatch):
    monkeypatch.setattr(_timer, "available", lambda: False)
    _io.install_job("nightly", "", "0 3 * * *", "")
    assert (host.cron_d / "bob-nightly").is_file()
    monkeypatch.setattr(_timer, "available", lambda: True)
    done = _io.install_job("nightly", "", "0 4 * * *", "")
    assert done["timer"] is True
    assert not (host.cron_d / "bob-nightly").exists(), "never two: the audit would run twice"


def test_the_location_of_a_timer_job_is_its_timer(host):
    _io.install_job("nightly", "", "0 3 * * *", "")
    assert _io.cron_job_location("nightly") == (host.units / "bob-audit-nightly.timer", True)


def test_a_timer_is_listed_with_its_name_addresses_and_schedule(host):
    _io.install_job("Nightly run", "ops@example.org", "30 22 * * 1,3,5", "")
    [entry] = _parse.list_installed_crons()
    assert (entry.timer, entry.name, entry.email, entry.schedule_expr) == (
        True, "Nightly run", "ops@example.org", "30 22 * * 1,3,5")
    assert entry.script_path == host.bin_d / "bob-nightly-run"
    assert entry.key == str(host.units / "bob-audit-nightly-run.timer")


def test_a_unit_not_written_by_bob_is_not_listed(host):
    (host.units / "bob-audit-other.timer").write_text("[Timer]\nOnCalendar=daily\n")
    # one that even carries the schedule line, but not BOB's header
    (host.units / "bob-audit-mimic.timer").write_text("# schedule: 0 3 * * *\n[Timer]\nOnCalendar=daily\n")
    assert _parse.list_installed_crons() == []


def test_a_timer_s_schedule_changes_its_oncalendar(host):
    _io.install_job("nightly", "", "0 3 * * *", "")
    [entry] = _parse.list_installed_crons()
    assert _io.set_schedule(entry.key, "15 4 * * 0") == ""
    text = (host.units / "bob-audit-nightly.timer").read_text()
    assert "OnCalendar=Sun *-*-* 4:15:00" in text.splitlines()
    assert "# schedule: 15 4 * * 0" in text.splitlines()
    assert ("restart", "bob-audit-nightly.timer") in host.systemd.calls


def test_a_schedule_a_timer_cannot_say_is_refused_and_nothing_changes(host):
    _io.install_job("nightly", "", "0 3 * * *", "")
    before = (host.units / "bob-audit-nightly.timer").read_text()
    [entry] = _parse.list_installed_crons()
    assert "no OnCalendar" in _io.set_schedule(entry.key, "0 3 1 * 1")
    assert (host.units / "bob-audit-nightly.timer").read_text() == before


def test_a_timer_s_addresses_change_in_the_timer_and_the_script(host):
    _io.install_job("nightly", "a@example.org", "0 3 * * *", "")
    [entry] = _parse.list_installed_crons()
    assert _io.set_email(entry.key, "b@example.org") == ("", 1)
    assert "# email: b@example.org" in (host.units / "bob-audit-nightly.timer").read_text().splitlines()
    assert "NOTIFY_EMAILS=b@example.org" in (host.bin_d / "bob-nightly").read_text().splitlines()


def test_a_timer_job_removed_takes_its_units_and_script(host):
    _io.install_job("nightly", "", "0 3 * * *", "")
    [entry] = _parse.list_installed_crons()
    assert _io.remove_job(entry.key) == ""
    assert not list(host.units.iterdir()) and not (host.bin_d / "bob-nightly").exists()
    assert ("disable", "--now", "bob-audit-nightly.timer") in host.systemd.calls


# ---------------------------------------------------------------------------
# Moving a cron job, when asked
# ---------------------------------------------------------------------------

def _cron_job(host, monkeypatch, expr="0 3 * * *"):
    monkeypatch.setattr(_timer, "available", lambda: False)
    _io.install_job("nightly", "ops@example.org", expr, "")
    monkeypatch.setattr(_timer, "available", lambda: True)
    [entry] = _parse.list_installed_crons()
    return entry


def test_a_cron_job_moves_to_a_timer_and_its_cron_line_goes_last(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    assert _io.to_timer(entry.key) == ""
    assert not (host.cron_d / "bob-nightly").exists()
    [moved] = _parse.list_installed_crons()
    assert (moved.timer, moved.email, moved.schedule_expr) == (True, "ops@example.org", "0 3 * * *")
    assert (host.bin_d / "bob-nightly").is_file(), "the same script"


def test_a_move_systemd_refuses_leaves_the_cron_job_as_it_was(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    before = (host.cron_d / "bob-nightly").read_text()
    host.systemd.fail = "is-enabled"
    assert "refused" in _io.to_timer(entry.key)
    assert (host.cron_d / "bob-nightly").read_text() == before
    assert not list(host.units.iterdir())


def _cron_line_stays(monkeypatch):
    def refuse(entry):
        raise PermissionError(13, "Permission denied", str(entry.cron_path))
    monkeypatch.setattr(_io, "remove_cron_job", refuse)


def test_a_cron_line_that_cannot_go_takes_the_timer_back(host, monkeypatch):
    """Outside review (14 December 2026): the timer was enabled, the cron line
    stayed, and both ran the audit. Now the timer is taken back."""
    from bob import journals as J
    entry = _cron_job(host, monkeypatch)
    before = (host.cron_d / "bob-nightly").read_text()
    _cron_line_stays(monkeypatch)
    why = _io.to_timer(entry.key)
    assert "the timer was taken back, the cron job stays as it was" in why
    assert ("disable", "--now", "bob-audit-nightly.timer") in host.systemd.calls
    assert not list(host.units.iterdir()), "no timer beside the cron line"
    assert (host.cron_d / "bob-nightly").read_text() == before
    assert not [e for e in J.load("cron").events if e.kind == "cron_to_timer"]


def test_a_timer_that_cannot_be_taken_back_says_both_run(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    _cron_line_stays(monkeypatch)
    host.systemd.fail = "disable"
    why = _io.to_timer(entry.key)
    assert "both are active and each runs the audit" in why
    assert str(host.cron_d / "bob-nightly") in why and "bob-audit-nightly.timer" in why


@pytest.mark.parametrize("case", ["no_systemd", "untranslatable", "legacy", "timer_already"])
def test_a_job_that_cannot_move_is_refused(host, monkeypatch, case):
    entry = _cron_job(host, monkeypatch, "0 3 1 * 1" if case == "untranslatable" else "0 3 * * *")
    if case == "no_systemd":
        monkeypatch.setattr(_timer, "available", lambda: False)
    if case == "legacy":
        (host.cron_d / "bob-nightly").rename(host.cron_d / "bob")
        [entry] = _parse.list_installed_crons()
    if case == "timer_already":
        assert _io.to_timer(entry.key) == ""
        [entry] = _parse.list_installed_crons()
    assert _io.to_timer(entry.key) != ""
    assert _timer.movable(entry) is False


def test_the_move_is_a_root_operation_of_the_cron_split(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    monkeypatch.setattr(C, "_SCOPES", {"cron"})
    up = json.loads(json.dumps({"op": "cron.to_timer", "kwargs": {"key": entry.key}}))
    reply = pickle.loads(pickle.dumps(C.answer(up["op"], up["kwargs"])))
    assert reply == ("ok", "")
    assert C._SCREENS["cron.to_timer"].scope == "cron"


def test_the_move_is_traced_in_the_cron_journal(host, monkeypatch):
    from bob import journals as J
    entry = _cron_job(host, monkeypatch)
    _io.to_timer(entry.key)
    [event] = [e for e in J.load("cron").events if e.kind == "cron_to_timer"]
    assert event.data["timer"].endswith("bob-audit-nightly.timer")
    assert J._EVENT_KEYS["cron_to_timer"] == "journals.ev.cron_to_timer"


def test_the_list_says_which_scheduler_runs_each_job(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    assert _timer.tag(entry, _t) == "  [cron]"
    _io.to_timer(entry.key)
    [moved] = _parse.list_installed_crons()
    assert _timer.tag(moved, _t) == "  [systemd timer]"
    monkeypatch.setattr(_timer, "available", lambda: False)
    assert _timer.tag(entry, _t) == "", "no systemd: cron is the only scheduler, not said"


def test_the_move_is_shown_before_it_is_asked(host, monkeypatch):
    entry = _cron_job(host, monkeypatch)
    text = _timer.move_text(entry, _t)
    for part in ("bob-audit-nightly.service", "bob-audit-nightly.timer", "OnCalendar=*-*-* 3:0:00",
                 "systemctl enable --now bob-audit-nightly.timer", str(host.cron_d / "bob-nightly")):
        assert part in text, part


def test_the_plain_menu_offers_the_move_and_asks_first(host, monkeypatch, capsys):
    from bob.cron import _manage
    entry = _cron_job(host, monkeypatch)
    moved = []
    monkeypatch.setattr(_manage, "to_timer", lambda key: moved.append(key) or "")
    monkeypatch.setattr(_manage, "safe_input", lambda prompt="": "n")
    _manage._move_to_timer_plain(entry, _t)
    assert moved == [], "refused: nothing moved"
    monkeypatch.setattr(_manage, "safe_input", lambda prompt="": "y")
    _manage._move_to_timer_plain(entry, _t)
    assert moved == [entry.key]
    out = capsys.readouterr().out
    assert "systemctl enable --now" in out and "now runs from the systemd timer bob-audit-nightly.timer" in out


def test_the_plain_job_menu_lists_the_move_only_when_it_can_happen(host, monkeypatch, capsys):
    from bob.cron import _manage
    entry = _cron_job(host, monkeypatch)
    keys = iter(["1", None, None])

    def rl(prompt=""):
        try:
            value = next(keys)
        except StopIteration:
            raise AssertionError("asked once too often") from None
        return value
    monkeypatch.setattr(_manage, "_rl", rl)
    monkeypatch.setattr(_manage, "list_installed_crons", lambda: [entry])
    _manage._run_manage_cron_plain(SimpleNamespace(no_color=True, lang="en"), _t)
    assert "3. Move it to a hardened systemd timer" in capsys.readouterr().out


def test_the_curses_move_asks_then_moves(host, monkeypatch):
    from bob.tui import _chrome, cron
    entry = _cron_job(host, monkeypatch)
    moved, said = [], []
    monkeypatch.setattr(_chrome, "draw_header", lambda *a, **k: None)
    monkeypatch.setattr("curses.has_colors", lambda: False)
    monkeypatch.setattr(cron, "_curses_status_flash", lambda scr, t, text: said.append(text))
    monkeypatch.setattr(cron, "to_timer", lambda key: moved.append(key) or "")
    screen = SimpleNamespace(erase=lambda: None, getmaxyx=lambda: (40, 100), addstr=lambda *a: None,
                             refresh=lambda: None)
    monkeypatch.setattr(_chrome, "ask_confirm", lambda *a: False)
    assert cron._curses_move_to_timer(screen, entry, _t) is False and moved == []
    monkeypatch.setattr(_chrome, "ask_confirm", lambda *a: True)
    assert cron._curses_move_to_timer(screen, entry, _t) is True
    assert moved == [entry.key] and "bob-audit-nightly.timer" in said[-1]


def test_a_systemd_host_without_cron_d_may_install(monkeypatch, tmp_path):
    from bob.cron import _install
    monkeypatch.setattr(_install, "CRON_DIR", tmp_path / "absent")
    monkeypatch.setattr(_install, "use_crontab", lambda: False)
    monkeypatch.setattr(_timer, "available", lambda: True)
    monkeypatch.setattr(_install, "_run_install_cron_plain", lambda *a: 7)
    monkeypatch.setattr("sys.stdout", SimpleNamespace(isatty=lambda: False, write=lambda s: None, flush=lambda: None))
    assert _install.run_install_cron(None, SimpleNamespace(), _t) == 7


@pytest.mark.parametrize("done, said", [
    ({"cron": "/etc/systemd/system/bob-audit-x.timer", "timer": True, "kept": ""}, ["Timer written"]),
    ({"cron": "/etc/cron.d/bob-x", "timer": False, "kept": "untranslatable"}, ["Cron", "Kept in cron"]),
    ({"cron": "/t", "timer": True, "kept": "", "left": "/etc/cron.d/bob-x", "left_error": "EPERM"},
     ["Timer written", "would run twice"]),
])
def test_the_wizards_say_what_was_written(done, said):
    from bob.cron._install import written_lines
    lines = written_lines(done, _t)
    assert len(lines) == len(said)
    for line, part in zip(lines, said):
        assert part.lower() in line.lower(), (line, part)


# ---------------------------------------------------------------------------
# The audit does not count its own unit
# ---------------------------------------------------------------------------

def _hardening_host(monkeypatch, own):
    rows = [{"unit": "ssh.service", "exposure": 9.6, "predicate": "UNSAFE"},
            {"unit": "bob-audit-nightly.service", "exposure": 3.8, "predicate": "OK"},
            {"unit": "cron.service", "exposure": 9.6, "predicate": "UNSAFE"}]
    monkeypatch.setattr(SH, "_command_exists", lambda name: True)
    monkeypatch.setattr(SH, "_running_services", lambda: {r["unit"] for r in rows})
    monkeypatch.setattr(SH, "_run", lambda *a: json.dumps(rows))
    monkeypatch.setattr(SH, "_own_unit", lambda: own)
    return SH.ServiceHardeningSnapshot.from_system()


def test_the_audit_leaves_its_own_unit_out_and_says_so(monkeypatch):
    snap = _hardening_host(monkeypatch, "bob-audit-nightly.service")
    assert snap.total == 2 and "bob-audit-nightly.service" not in {u for u, _, _ in snap.units}
    result = SH.check_service_hardening(snap, _t)
    own = [f for f in result.findings if f.key == "systemd_hardening.own_unit"]
    assert len(own) == 1 and "bob-audit-nightly.service" in own[0].message


def test_from_a_shell_every_service_is_counted(monkeypatch):
    snap = _hardening_host(monkeypatch, "")
    assert snap.total == 3 and snap.own == ""
    assert "systemd_hardening.own_unit" not in {f.key for f in SH.check_service_hardening(snap, _t).findings}


@pytest.mark.parametrize("cgroup, unit", [
    ("0::/system.slice/bob-audit-nightly.service\n", "bob-audit-nightly.service"),
    ("0::/system.slice/run-p3511-i119586.service\n", "run-p3511-i119586.service"),
    ("0::/user.slice/user-1000.slice/session-4.scope\n", ""),
    ("12:pids:/\n1:name=systemd:/system.slice/x.service\n0::/\n", "x.service"),
    ("0::/system.slice/x.service/sub\n", "x.service"),
    ("", ""),
])
def test_the_own_unit_is_read_from_proc_self_cgroup(monkeypatch, cgroup, unit):
    real = Path.read_text

    def fake(self, *a, **k):
        if str(self) == "/proc/self/cgroup":
            return cgroup
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", fake)
    assert _REAL_OWN_UNIT() == unit
