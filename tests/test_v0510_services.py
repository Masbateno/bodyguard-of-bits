"""v0.51.0 (B-076) — ``bob --manage-services``, F8: the services seen, and
started, stopped, restarted, reloaded, enabled at boot or not.

Decided with the user (12 December 2026): F8 and its own option; start, stop,
restart, reload and enable/disable (never mask); before a stop of ssh or the
network, a timer that starts it again unless the stop is kept; a firewall, a
display manager, journald, D-Bus, logind: what may follow, asked apart; the
installed services by default (asked the same day), a key for the services
one enables or runs, another for every unit; systemd only (OpenRC said).

Nothing here reads the host: systemctl, the package tools, the file system,
sudo and the terminal are seams. The fake screens RAISE when their keys run
out — never a default key.
"""

from __future__ import annotations

import shlex
import sys

import pytest

from bob import i18n
from bob import service_control as S
from bob.cli import parse_args
from bob.tui import services as screen
from bob.tui import switch
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _Screen, keys

LIST_FILES = """\
apt-daily.service                    static          -
cron.service                         enabled         enabled
debug-shell.service                  disabled        disabled
getty@.service                       enabled         enabled
hwclock.service                      masked          enabled
ssh.service                          enabled         enabled
sshd.service                         alias           -
systemd-journald.service             static          -
ufw.service                          enabled         enabled
"""
LIST_UNITS = """\
auditd.service           not-found inactive dead    auditd.service
cron.service             loaded    active   running Regular background program processing daemon
getty@tty1.service       loaded    active   running Getty on tty1
ssh.service              loaded    active   running OpenBSD Secure Shell server
systemd-journald.service loaded    active   running Journal Service
● broken.service         loaded    failed   failed  A service that failed
ufw.service              loaded    active   exited  Uncomplicated firewall
"""
FRAGMENTS = {
    "apt-daily.service": "/usr/lib/systemd/system/apt-daily.service",
    "cron.service": "/usr/lib/systemd/system/cron.service",
    "debug-shell.service": "/usr/lib/systemd/system/debug-shell.service",
    "hwclock.service": "/usr/lib/systemd/system/hwclock.service",
    "ssh.service": "/usr/lib/systemd/system/ssh.service",
    "sshd.service": "/usr/lib/systemd/system/ssh.service",
    "systemd-journald.service": "/usr/lib/systemd/system/systemd-journald.service",
    "getty@tty1.service": "/usr/lib/systemd/system/getty@.service",
    "broken.service": "/etc/systemd/system/broken.service",
    "ufw.service": "/usr/lib/systemd/system/ufw.service",
}
PACKAGES = {
    "/usr/lib/systemd/system/apt-daily.service": "apt",
    "/usr/lib/systemd/system/cron.service": "cron",
    "/usr/lib/systemd/system/debug-shell.service": "systemd",
    "/usr/lib/systemd/system/ssh.service": "openssh-server",
    "/usr/lib/systemd/system/systemd-journald.service": "systemd",
    "/usr/lib/systemd/system/getty@.service": "systemd",
    "/usr/lib/systemd/system/ufw.service": "ufw",
}

SSH = {"Id": "ssh.service", "Names": "ssh.service sshd.service", "Description": "OpenBSD Secure Shell server",
       "LoadState": "loaded", "ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
       "UnitFilePreset": "enabled", "FragmentPath": "/usr/lib/systemd/system/ssh.service", "TriggeredBy": "",
       "CanStart": "yes", "CanStop": "yes", "CanReload": "yes", "RefuseManualStart": "no",
       "RefuseManualStop": "no", "ActiveEnterTimestamp": "Sat 2026-12-12 09:00:00 UTC", "ExecStop": ""}


def show_text(d: dict) -> str:
    return "\n".join(f"{k}={v}" for k, v in d.items()) + "\n"


class Host:
    """systemctl, dpkg-query and the unit files, as data; each command recorded."""

    def __init__(self, units=None):
        self.units = units if units is not None else {"ssh.service": dict(SSH)}
        self.calls: "list[list[str]]" = []

    def run(self, argv, timeout=30):
        self.calls.append(list(argv))
        if argv[:2] == ["systemctl", "list-unit-files"]:
            return 0, LIST_FILES
        if argv[:2] == ["systemctl", "list-units"]:
            return 0, LIST_UNITS
        if argv[:2] == ["systemctl", "show"] and "Id,FragmentPath,SourcePath,LoadState" in argv:
            names = [a for a in argv[2:] if a.endswith(".service")]
            blocks = []
            for n in names:
                masked = n == "hwclock.service"
                blocks.append(f"Id={n}\nLoadState={'masked' if masked else 'loaded'}\n"
                              f"FragmentPath={FRAGMENTS.get(n, '')}\nSourcePath=\n")
            return 0, "\n".join(blocks)
        if argv[:2] == ["systemctl", "show"]:
            unit = argv[2]
            if unit.endswith(".timer"):
                return 0, "ActiveState=inactive\n"
            return (0, show_text(self.units[unit])) if unit in self.units else (1, "")
        if argv[:2] == ["dpkg-query", "-S"]:
            lines = [f"{PACKAGES[p]}: {p}" for p in argv[2:] if p in PACKAGES]
            lines += [f"dpkg-query: no path found matching pattern {p}" for p in argv[2:] if p not in PACKAGES]
            return (0 if len(lines) == len(argv) - 2 else 1), "\n".join(lines)
        return 127, "unexpected: " + " ".join(argv)


def dpkg(name):
    return "/usr/bin/dpkg-query" if name == "dpkg-query" else None


def no_dev_null(path):
    return "/dev/null" if path.endswith("hwclock.service") else path


# ── the list ─────────────────────────────────────────────────────────────────

def test_the_unit_files_and_the_loaded_units_are_read_from_their_plain_listings():
    files = S.parse_unit_files(LIST_FILES)
    assert files["ssh.service"] == "enabled" and files["getty@.service"] == "enabled"
    units = S.parse_units(LIST_UNITS)
    # The ● of a failed unit (without --plain) is skipped, the description kept whole.
    assert units["broken.service"] == ("loaded", "failed", "failed", "A service that failed")
    assert units["cron.service"][3] == "Regular background program processing daemon"


def test_listing_asks_systemctl_plainly_and_reports_its_failure():
    host = Host()
    units, error = S.listing(host.run)
    assert error == "" and [u.name for u in units][:3] == ["apt-daily.service", "auditd.service", "broken.service"]
    assert ["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"] in host.calls
    assert S.listing(lambda argv, timeout=30: (1, "Failed to connect to bus\n"))[1] == "Failed to connect to bus"


def test_the_services_view_keeps_what_one_enables_or_runs_never_a_template_nor_a_missing_unit():
    units, _ = S.listing(Host().run)
    shown = {u.name for u in S.visible(units, "services")}
    assert {"cron.service", "debug-shell.service", "hwclock.service", "ssh.service", "broken.service",
            "systemd-journald.service", "getty@tty1.service", "ufw.service"} == shown
    assert "getty@.service" not in shown and "auditd.service" not in shown and "apt-daily.service" not in shown
    assert len(S.visible(units, "all")) == len(units)


def test_the_installed_view_is_a_package_other_than_systemd_or_a_file_laid_by_hand():
    units, _ = S.listing(Host().run)
    host = Host()
    packages, tool = S.installed(units, host.run, dpkg, no_dev_null, lambda p: False)
    assert tool == "dpkg-query"
    # systemd's own (journald, debug-shell, getty's instance) and a unit its package masks are left out.
    assert packages == {"apt-daily.service": "apt", "cron.service": "cron", "ssh.service": "openssh-server",
                        "sshd.service": "openssh-server", "ufw.service": "ufw", "broken.service": ""}
    shown = [u.name for u in S.visible(units, "installed", packages)]
    assert "systemd-journald.service" not in shown and "hwclock.service" not in shown and "broken.service" in shown
    # A template is never asked: systemctl show refuses the whole call for one (measured).
    asked = next(c for c in host.calls if "Id,FragmentPath,SourcePath,LoadState" in c)
    assert "getty@.service" not in asked


def test_without_a_package_tool_the_installed_ones_are_said_unread():
    units, _ = S.listing(Host().run)
    assert S.installed(units, Host().run, lambda n: None) == ({}, "")


def test_a_unit_its_admin_masked_keeps_its_package_file():
    def run(argv, timeout=30):
        return 0, "Id=ssh.service\nLoadState=masked\nFragmentPath=/etc/systemd/system/ssh.service\nSourcePath=\n"

    def real(p):
        return "/dev/null" if p.startswith("/etc/") else p
    got = S.unit_files(["ssh.service"], run, real, lambda p: p == "/usr/lib/systemd/system/ssh.service")
    assert got == {"ssh.service": "/usr/lib/systemd/system/ssh.service"}


def test_a_generated_unit_is_owned_through_the_script_it_was_made_from_and_run_never_counts():
    text = ("Id=foo.service\nLoadState=loaded\nFragmentPath=/run/systemd/generator.late/foo.service\n"
            "SourcePath=/etc/init.d/foo\n\nId=bar.service\nLoadState=loaded\n"
            "FragmentPath=/run/systemd/transient/bar.service\nSourcePath=\n")
    got = S.unit_files(["foo.service", "bar.service"], lambda a, timeout=30: (0, text), lambda p: p,
                       lambda p: False)
    assert got == {"foo.service": "/etc/init.d/foo"}


def test_dpkg_is_asked_the_other_spelling_of_a_merged_usr_path():
    # Measured on Debian 12: dpkg knows /bin/bash, not /usr/bin/bash.
    calls = []

    def run(argv, timeout=30):
        calls.append(argv)
        if "/lib/systemd/system/cron.service" in argv:
            return 0, "cron: /lib/systemd/system/cron.service"
        return 1, "dpkg-query: no path found matching pattern /usr/lib/systemd/system/cron.service"
    owned, tool = S.owners(["/usr/lib/systemd/system/cron.service"], run, dpkg)
    assert owned == {"/usr/lib/systemd/system/cron.service": "cron"} and len(calls) == 2


def test_rpm_and_pacman_are_read_by_path():
    rpm_out = "/usr/lib/systemd/system/sshd.service\topenssh-server\n/usr/sbin/sshd\topenssh-server\n" \
              "file /etc/systemd/system/mine.service is not owned by any package\n"
    owned, tool = S.owners(["/usr/lib/systemd/system/sshd.service", "/etc/systemd/system/mine.service"],
                           lambda a, timeout=30: (1, rpm_out), lambda n: "/usr/bin/rpm" if n == "rpm" else None)
    assert tool == "rpm" and owned == {"/usr/lib/systemd/system/sshd.service": "openssh-server",
                                       "/etc/systemd/system/mine.service": ""}
    pac_out = "error: No package owns /etc/systemd/system/mine.service\n" \
              "/usr/lib/systemd/system/sshd.service is owned by openssh 10.2p1-1\n"
    owned, tool = S.owners(["/usr/lib/systemd/system/sshd.service", "/etc/systemd/system/mine.service"],
                           lambda a, timeout=30: (1, pac_out), lambda n: "/usr/bin/pacman" if n == "pacman" else None)
    assert tool == "pacman" and owned["/usr/lib/systemd/system/sshd.service"] == "openssh"
    assert owned["/etc/systemd/system/mine.service"] == ""


def test_systemd_s_own_packages():
    assert all(S.systemd_package(n) for n in ("systemd", "systemd-resolved", "systemd-udev", "udev", "systemd:amd64"))
    assert not any(S.systemd_package(n) for n in ("openssh-server", "systemdgenie", "cron"))


# ── one service ──────────────────────────────────────────────────────────────

def test_what_the_sheet_offers_follows_what_systemd_says():
    assert S.offered(SSH, "ssh.service") == ["stop", "restart", "reload", "disable"]
    stopped = dict(SSH, ActiveState="inactive", SubState="dead", UnitFileState="disabled")
    assert S.offered(stopped, "ssh.service") == ["start", "enable"]
    assert S.offered(dict(SSH, CanReload="no"), "ssh.service") == ["stop", "restart", "disable"]
    assert S.offered(dict(SSH, RefuseManualStop="yes"), "ssh.service") == ["reload", "disable"]
    # static: nothing to enable (systemctl enable says why, and ends 0: measured).
    assert S.offered(dict(stopped, UnitFileState="static"), "x.service") == ["start"]
    assert S.offered(dict(SSH, LoadState="masked", UnitFileState="masked"), "ssh.service") == []
    assert S.offered(dict(SSH), "getty@.service") == [] and S.offered({}, "ssh.service") == []


def test_ssh_and_the_network_arm_the_timer_before_a_stop_and_others_are_asked_apart():
    assert S.kind(SSH, "ssh.service") == "access" and S.armed("access", "stop")
    assert S.kind({"Names": "sshd.service"}, "sshd.service") == "access"
    assert S.kind({}, "NetworkManager.service") == "access"
    assert not S.armed("access", "restart") and S.warned("access", "restart")
    assert S.kind({}, "ufw.service") == "firewall" and S.warned("firewall", "stop") and not S.armed("firewall", "stop")
    assert S.kind({}, "lightdm.service") == "display" and S.warned("display", "restart")
    assert S.kind({}, "systemd-journald.service") == "core" and S.warned("core", "stop")
    assert S.kind({}, "cron.service") == "" and not S.warned("", "stop")


def test_the_unit_s_stop_command_is_read_as_systemd_holds_it():
    d = {"ExecStop": "{ path=/usr/lib/ufw/ufw-init ; argv[]=/usr/lib/ufw/ufw-init stop ; ignore_errors=no }"}
    assert S.exec_stop(d) == "/usr/lib/ufw/ufw-init stop" and S.exec_stop({}) == ""


# ── the commands ─────────────────────────────────────────────────────────────

def test_a_command_is_data_its_words_from_argv_and_root_takes_back_only_those_forms():
    stop = S.Command("stop", "ssh.service")
    assert stop.argv() == ["systemctl", "stop", "ssh.service"] and S.Command.from_argv(stop.argv()) == stop
    arm = S.Command("arm", "ssh.service", token="0123456789abcdef", when="--on-startup=1234s",
                    systemctl="/usr/bin/systemctl")
    assert arm.argv()[-3:] == ["/usr/bin/systemctl", "start", "ssh.service"]
    assert S.Command.from_argv(arm.argv()) == arm
    keep = S.Command("keep", token="0123456789abcdef")
    assert keep.argv() == ["systemctl", "stop", "bob-service-undo-0123456789abcdef.timer"]
    assert S.Command.from_argv(keep.argv()) == keep


@pytest.mark.parametrize("argv", [
    ["systemctl", "mask", "ssh.service"],              # masking: never proposed
    ["systemctl", "stop", "-H.service"],               # an option
    ["systemctl", "stop", "*.service"],                # a pattern
    ["systemctl", "stop", "getty@.service"],           # a template
    ["systemctl", "stop", "ssh.socket"],               # not a service
    ["systemctl", "stop", "ssh.service", "cron.service"],
    ["sudo", "systemctl", "stop", "ssh.service"],
    ["systemctl", "stop", "bob-service-undo-XYZ.timer"],
    ["systemd-run", "--quiet", "--unit=bob-service-undo-0123456789abcdef", "--on-startup=12s",
     "--timer-property=AccuracySec=1s", "--description=BOB: started again unless the stop is kept",
     "/tmp/systemctl", "start", "ssh.service"],        # not systemctl
    ["systemd-run", "--quiet", "--unit=bob-service-undo-0123456789abcdef", "--on-calendar=daily",
     "--timer-property=AccuracySec=1s", "--description=BOB: started again unless the stop is kept",
     "/usr/bin/systemctl", "start", "ssh.service"],    # another deadline
    ["systemd-run", "--quiet", "--unit=bob-service-undo-0123456789abcdef", "--on-startup=12s",
     "--timer-property=AccuracySec=1s", "--description=anything", "/usr/bin/systemctl", "start", "ssh.service"],
    "systemctl stop ssh.service",
])
def test_root_refuses_any_other_command(argv):
    assert S.Command.from_argv(argv) is None


def test_the_effect_is_read_again_a_code_0_proves_nothing():
    stop = S.Command("stop", "ssh.service")
    assert S.effect(stop, dict(SSH, ActiveState="inactive")) == "done"
    assert S.effect(stop, SSH) == "not_done"
    assert S.effect(S.Command("start", "ssh.service"), SSH) == "done"
    # A restart shows in a new start time.
    assert S.effect(S.Command("restart", "ssh.service"), SSH, before=SSH) == "not_done"
    assert S.effect(S.Command("restart", "ssh.service"), dict(SSH, ActiveEnterTimestamp="later"), before=SSH) == "done"
    # systemctl enable on a static unit ends 0 and enables nothing (measured on Debian 13).
    assert S.effect(S.Command("enable", "x.service"), {"UnitFileState": "static"}) == "not_done"
    assert S.effect(S.Command("disable", "ssh.service"), {"UnitFileState": "disabled"}) == "done"
    assert S.effect(S.Command("reload", "ssh.service"), SSH) == "unmeasured"


def test_root_writes_what_ran_with_the_effect_it_reads_itself(monkeypatch):
    written = []
    monkeypatch.setattr("bob.journals.record", lambda cat, kind, say=None, **data: written.append((cat, kind, data)))
    monkeypatch.setattr(S, "_run", Host({"ssh.service": dict(SSH, ActiveState="inactive")}).run)
    assert S.ran(["systemctl", "stop", "ssh.service"], 0, t=i18n.t) == "done"
    assert written == [("services", "service", {"op": "stop", "unit": "ssh.service", "token": "",
                                                "value": "systemctl stop ssh.service", "rc": 0, "effect": "done"})]
    with pytest.raises(ValueError):
        S.ran(["systemctl", "mask", "ssh.service"], 0, t=i18n.t)
    with pytest.raises(ValueError):
        S.ran(["systemctl", "stop", "ssh.service"], "0", t=i18n.t)


def test_the_team_s_perimeter_is_asked_under_services(monkeypatch):
    asked = []
    monkeypatch.setattr("bob.team.gate", lambda attr, action, t, ask=None, say=None: asked.append((attr, action)) or True)
    assert S.asked("stop", "ssh.service", t=i18n.t)
    assert asked == [("services", "service")]
    with pytest.raises(ValueError):
        S.asked("mask", "ssh.service", t=i18n.t)
    from bob import team
    assert "services" in team.ATTRIBUTES


def test_root_serves_these_two_dialogs_and_checks_their_words():
    from bob import _collector
    ops = _collector.registry()
    ran, asked = ops["service_control.ran"], ops["service_control.asked"]
    assert ran.dialog and asked.dialog
    assert ran.kwargs["command"](["systemctl", "stop", "ssh.service"])
    assert not ran.kwargs["command"](["systemctl", "stop", "-H.service"])
    assert asked.kwargs["unit"]("ssh.service") and not asked.kwargs["unit"]("--now")
    assert not asked.kwargs["verb"]("mask")


def test_the_journal_says_a_service_command():
    from bob import journals as J
    i18n.init("en")
    text = J.event_text(J.Event(number=1, at="2026-12-12T10:00:00+01:00", who=None, kind="service",
                                data={"op": "stop", "unit": "ufw.service", "value": "systemctl stop ufw.service",
                                      "rc": 0, "effect": "done"}), i18n.t)
    from bob import _names
    assert _names.plain(text) == "service stopped — ufw.service (code 0; done, read by root)"
    assert J.CATEGORIES["services"] == "admin"


# ── the screens ──────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    monkeypatch.setattr(S, "catalogue", lambda: {})
    yield
    i18n.init(before)


@pytest.fixture
def host(monkeypatch):
    """systemd on the host, dpkg-query, sudo; every command run recorded."""
    h = Host({"ssh.service": dict(SSH), "ufw.service": dict(SSH, Id="ufw.service", Names="ufw.service",
                                                            SubState="exited", CanReload="no",
                                                            ExecStop="{ argv[]=/usr/lib/ufw/ufw-init stop ; }"),
              "cron.service": dict(SSH, Id="cron.service", Names="cron.service", CanReload="no")})
    monkeypatch.setattr(S, "manager", lambda: "systemd")
    monkeypatch.setattr(S, "runs", lambda which: which == "systemd")
    monkeypatch.setattr(S, "_run", h.run)
    monkeypatch.setattr("shutil.which", lambda n, *a, **k: "/usr/bin/" + n if n in ("dpkg-query", "systemctl") else None)
    monkeypatch.setattr(S, "_realpath", no_dev_null)
    monkeypatch.setattr(S, "_lexists", lambda p: False)
    monkeypatch.setattr(screen, "OFFER_RUN", True)
    monkeypatch.setattr("bob.team.run_prefix", lambda: ["sudo"])
    monkeypatch.setattr(S, "rollback_seconds", lambda: 120)
    monkeypatch.setattr("bob.config_rollback._manager_started", lambda: None)   # --on-active=120s
    h.ran = []
    h.journal = []

    def step(stdscr, argv):
        h.ran.append(list(argv))
        if argv[-2:] == ["stop", "ssh.service"]:
            h.units["ssh.service"]["ActiveState"] = "inactive"
        if argv[-2:] == ["start", "ssh.service"]:
            h.units["ssh.service"]["ActiveState"] = "active"
        if argv[-2:] == ["stop", "ufw.service"]:
            h.units["ufw.service"]["ActiveState"] = "inactive"
        return 0, ""
    monkeypatch.setattr(screen, "_run_step", step)
    monkeypatch.setattr(S, "ran", lambda command, code, t, say=None: h.journal.append((list(command), code)) or "done")
    monkeypatch.setattr(S, "asked", lambda verb, unit, t, ask=None, say=None: True)
    return h


def drive(*items):
    """The systemd list, opened from F8's menu (v0.52.0): Enter on its first
    entry, the keys given, then Esc back to the menu before a final q. The
    menu's first frame is left out."""
    items = list(items)
    if items and items[-1] == "q":
        items[-1:] = [ESC, "q"]
    scr = _Screen(keys(ENTER, *items))
    assert screen.run(scr, None, i18n.t) == 0
    scr.frames = scr.frames[1:-1] if items[-1:] == ["q"] else scr.frames[1:]
    return scr


def frame_with(scr, text):
    return next((f for f in scr.frames if text in f), None)


def row_of(scr, name):
    for f in scr.frames:
        for line in f.splitlines():
            if name in line and line.strip()[:1].isdigit():
                return int(line.split()[0])
    raise AssertionError(name)


def test_the_list_opens_on_the_installed_services_and_v_goes_round_the_views(host):
    """Asked by the user (12 December 2026): one key only goes from one view
    to the next — installed, enabled/running, all units, installed again."""
    scr = drive("v", "v", "v", "q")
    first = scr.frames[0]
    assert "Installed: a package other than systemd owns" in first
    assert "ssh.service" in first and "cron.service" in first and "systemd-journald.service" not in first
    services = scr.frames[1]
    assert "Enabled, disabled, masked" in services and "systemd-journald.service" in services
    assert "getty@.service" not in services
    every = scr.frames[2]
    assert "Every unit systemd knows" in every and "getty@.service" in every
    assert scr.frames[3].splitlines()[0] == first.splitlines()[0]        # back on the installed ones
    assert "Installed: a package other than systemd owns" in scr.frames[3]
    # v0.52.0 — the list sits under F8's menu: Esc goes back to it; the
    # screens' keys (F2-F8) are the menu's.
    assert "Esc back" in first and "F2-F8" not in first


def test_the_title_names_the_view_shown_and_v_the_view_it_leads_to(host):
    """Asked by the user (12 December 2026): which view is shown, at a
    glance; the key on the banner names the view it calls — one key only."""
    scr = drive("v", "v", "q")
    installed, services, every = scr.frames[0], scr.frames[1], scr.frames[2]
    assert "Services  ›  systemd  ›  Installed" in installed.splitlines()[0]
    assert "v view: enabled/running" in installed
    assert "Services  ›  systemd  ›  Enabled, disabled, running" in services.splitlines()[0]
    assert "v view: all units" in services
    assert "Services  ›  systemd  ›  All units" in every.splitlines()[0]
    assert "v view: installed" in every
    for frame in (installed, services, every):
        assert frame.count("view:") == 1                                   # one switch on the banner


def test_s_and_a_switch_nothing_any_more(host):
    """The former two keys are gone: they are not announced, they do nothing."""
    scr = drive("s", "a", "q")
    assert all("Services  ›  systemd  ›  Installed" in f.splitlines()[0] for f in scr.frames)
    assert " s " not in scr.frames[0].splitlines()[-1] and " a " not in scr.frames[0].splitlines()[-1]


def test_v_names_its_next_view_without_a_package_tool_too():
    from bob.tui import services as V
    assert [V.next_view(v, "dpkg") for v in V.CYCLE] == ["services", "all", "installed"]
    assert [V.next_view(v, "") for v in V.CYCLE_NOPKG] == ["all", "services"]
    assert V.next_view("installed", "") == "services"


def test_without_a_package_tool_the_list_says_so_and_v_goes_between_two_views(host, monkeypatch):
    monkeypatch.setattr("shutil.which", lambda n, *a, **k: None)
    scr = drive("v", "v", "q")
    first = scr.frames[0]
    assert "could not be read" in first and "Enabled, disabled, masked" in first
    assert "view: installed" not in first and "v view: all units" in first
    assert "Every unit systemd knows" in scr.frames[1] and "v view: enabled/running" in scr.frames[1]
    assert "Enabled, disabled, masked" in scr.frames[2]


# ── my selection (asked by the user, 12 December 2026: "a view one
#    customises, where one selects the services one cares most about") ──

def test_star_adds_the_row_to_the_selection_written_at_once(host):
    scr = drive("*", "q")
    assert "* add to my selection" in scr.frames[0]
    assert S.SELECTION.read_text() == "apt-daily.service\n"
    assert oct(S.SELECTION.stat().st_mode & 0o777) == "0o600"
    after = scr.frames[1]
    assert "apt-daily.service added to your selection" in after
    assert any("★ apt-daily.service" in line for line in after.splitlines())
    assert "* remove from my selection" in after
    assert "Services  ›  systemd  ›  Installed" in after.splitlines()[0]          # the view does not move


def test_the_selection_opens_first_and_v_goes_round_four_views(host):
    S.SELECTION.write_text("ssh.service\ngone.service\n")
    scr = drive("v", "v", "v", "v", "q")
    mine = scr.frames[0]
    assert "Services  ›  systemd  ›  My selection" in mine.splitlines()[0]
    assert "v view: installed" in mine and "— 1 of them absent here" in mine
    rows = [line for line in mine.splitlines() if line.strip()[:1].isdigit() and ".service" in line]
    assert len(rows) == 2 and "★ gone.service" in rows[0] and "absent here" in rows[0]
    assert "★ ssh.service" in rows[1] and "running" in rows[1]
    assert "Services  ›  systemd  ›  Installed" in scr.frames[1].splitlines()[0]
    assert any("★ ssh.service" in line for line in scr.frames[1].splitlines())
    assert "Services  ›  systemd  ›  Enabled, disabled, running" in scr.frames[2].splitlines()[0]
    assert "Services  ›  systemd  ›  All units" in scr.frames[3].splitlines()[0] and "v view: my selection" in scr.frames[3]
    assert "Services  ›  systemd  ›  My selection" in scr.frames[4].splitlines()[0]


def test_star_in_the_selection_removes_and_the_empty_view_says_how(host):
    S.SELECTION.write_text("ssh.service\n")
    scr = drive("*", "v", "q")
    emptied = scr.frames[1]
    assert "ssh.service removed from your selection" in emptied and "Your selection is empty" in emptied
    assert "* add to" not in emptied and "* remove" not in emptied     # no row: * is not offered
    assert "v view: installed" in emptied
    assert S.SELECTION.read_text() == ""
    assert "Services  ›  systemd  ›  Installed" in scr.frames[2].splitlines()[0]
    assert "view: my selection" not in scr.frames[2]                   # an empty selection leaves the round


def test_an_unreadable_selection_is_said_left_alone_and_star_not_offered(host):
    S.SELECTION.write_bytes(b"\xff\xfe not text")
    scr = drive("*", "q")
    assert "could not be read" in scr.frames[0] and "* add to" not in scr.frames[0]
    assert "Services  ›  systemd  ›  Installed" in scr.frames[0].splitlines()[0]
    assert S.SELECTION.read_bytes() == b"\xff\xfe not text"


def test_lines_that_are_not_unit_names_are_said_and_kept(host):
    S.SELECTION.write_text("# what I watch\nssh.service\n--now.service\n")
    scr = drive("v", "*", "q")                    # v keeps the cursor on ssh.service: * removes it
    assert "2 line(s) of" in scr.frames[0] and "kept as they are" in scr.frames[0]
    assert "ssh.service removed from your selection" in scr.frames[2]
    assert S.SELECTION.read_text() == "# what I watch\n--now.service\n"


def test_a_selection_not_written_is_said_and_left_as_it_was(host, monkeypatch):
    def refused(selection, path=None):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(S, "save_selection", refused)
    scr = drive("*", "q")
    assert "Selection not saved" in scr.frames[1] and "Permission denied" in scr.frames[1]
    assert "* add to my selection" in scr.frames[1]
    assert not any("★" in line for line in scr.frames[1].splitlines())


def test_the_selection_s_engine():
    sel = S.load_selection()
    assert sel.names == [] and sel.kept == [] and sel.error == ""
    sel = S.toggled(S.toggled(sel, "ssh.service"), "cron.service")
    S.save_selection(sel)
    again = S.load_selection()
    assert again.names == ["ssh.service", "cron.service"]
    assert S.toggled(again, "ssh.service").names == ["cron.service"]
    S.SELECTION.write_text("ssh.service\nssh.service\n  cron.service  \n\n")
    assert S.load_selection().names == ["ssh.service", "cron.service"]
    units = [S.Unit("ssh.service", "enabled", "loaded", "active", "running")]
    shown = S.visible(units, "mine", {}, ["zz.service", "ssh.service"])
    assert [u.name for u in shown] == ["ssh.service", "zz.service"]
    assert shown[0] is units[0] and shown[1].absent


def test_without_a_terminal_the_selection_is_printed_first(host):
    S.SELECTION.write_text("cron.service\n")
    lines = screen.text_report(i18n.t)
    assert lines[1].startswith("My selection:")
    assert any("★ cron.service" in line for line in lines) and not any("ssh.service" in line for line in lines)


def _to(scr_keys_name):
    """The keys that bring the cursor from the first row onto *name*'s row
    of the installed view (sorted by name)."""
    order = ["apt-daily.service", "broken.service", "cron.service", "ssh.service", "sshd.service", "ufw.service"]
    return [DOWN] * order.index(scr_keys_name)


def test_a_sheet_shows_only_the_keys_of_what_can_be_done(host):
    scr = drive(*_to("ssh.service"), ENTER, ESC, "q")
    sheet = frame_with(scr, "OpenBSD Secure Shell server")
    assert "Package:" in sheet and "openssh-server" in sheet and "Also named:" in sheet
    assert "Spc stop" in sheet and "r restart" in sheet and "c reload" in sheet and "b disable at boot" in sheet
    assert "Spc start" not in sheet and "b enable at boot" not in sheet
    assert "through your sudo" in sheet


# ── the sheet: systemctl status's head, then a menu of buttons (asked by
#    the user, 12 December 2026) ──

def test_the_sheet_heads_as_systemctl_status_then_one_button_a_verb(host):
    scr = drive(*_to("ssh.service"), ENTER, ESC, "q")
    sheet = frame_with(scr, "● ssh.service - ")
    lines = [line.rstrip() for line in sheet.splitlines()]
    assert any(line.strip().startswith("Loaded: loaded (") and "; enabled" in line for line in lines)
    assert any(line.strip().startswith("Active: active (running)") for line in lines)
    buttons = [line for line in lines if line.strip().startswith("[ ")]
    assert [b.split("]")[0].strip("[ ").strip() for b in buttons] == [
        "Start", "Stop", "Restart", "Reload configuration", "Enable at boot", "Disable at boot"]
    assert buttons[0].endswith("already running") and buttons[1].endswith("Spc")
    assert buttons[4].endswith("already enabled") and buttons[5].endswith("b")
    assert "⏎ press" in sheet


def test_down_then_enter_presses_the_next_button_that_can_act(host):
    scr = drive(*_to("cron.service"), ENTER, DOWN, ENTER, "y", ESC, "q")
    assert frame_with(scr, "Run sudo systemctl restart cron.service?")
    assert host.ran == [["sudo", "systemctl", "restart", "cron.service"]]


def test_the_witnesses_wear_systemd_s_colours():
    t = i18n.t
    kinds = lambda d: [kind for _text, kind in screen.status_lines(t, "x.service", d)][:3]  # noqa: E731
    assert kinds({"ActiveState": "active", "SubState": "running", "UnitFileState": "enabled",
                  "LoadState": "loaded"}) == ["ok", "ok", "ok"]
    assert kinds({"ActiveState": "inactive", "UnitFileState": "disabled", "LoadState": "loaded"}) == [
        "body", "warn", "body"]
    assert kinds({"ActiveState": "failed", "UnitFileState": "masked", "LoadState": "masked"}) == [
        "alert", "alert", "alert"]


def test_without_sudo_or_doas_the_sheet_runs_nothing_and_says_why(host, monkeypatch):
    monkeypatch.setattr(screen, "OFFER_RUN", False)
    scr = drive(*_to("ssh.service"), ENTER, " ", ESC, "q")
    sheet = frame_with(scr, "OpenBSD Secure Shell server")
    assert "Neither sudo nor doas" in sheet and "Spc" not in sheet and "⏎ press" not in sheet
    assert any(line.strip().startswith("[ Stop") and line.rstrip().endswith("neither sudo nor doas")
               for line in sheet.splitlines())
    assert host.ran == []


def test_stopping_ssh_arms_the_timer_first_then_y_keeps_the_stop(host):
    scr = drive(*_to("ssh.service"), ENTER, " ", "x", "y", "y", ESC, "q")
    page = frame_with(scr, "May cut your access")
    assert page and "sudo systemd-run --quiet --unit=bob-service-undo-" in page
    arm, stop, keep = host.ran
    assert arm[:2] == ["sudo", "systemd-run"] and "--on-active=120s" in arm and arm[-2:] == ["start", "ssh.service"]
    assert stop == ["sudo", "systemctl", "stop", "ssh.service"]
    assert keep[:3] == ["sudo", "systemctl", "stop"] and keep[3] == arm[3][len("--unit="):] + ".timer"
    # Each one written by root, as run (without sudo).
    assert [c for c, _code in host.journal] == [a[1:] for a in host.ran]
    assert frame_with(scr, "Keep the stop?") and frame_with(scr, "y keep the stop")
    assert frame_with(scr, "stays stopped")


def test_n_starts_it_again_now_and_stops_the_timer(host):
    drive(*_to("ssh.service"), ENTER, " ", "x", "y", "n", ESC, "q")
    assert host.ran[2] == ["sudo", "systemctl", "start", "ssh.service"]
    assert host.ran[3][:3] == ["sudo", "systemctl", "stop"] and host.ran[3][3].endswith(".timer")
    assert host.units["ssh.service"]["ActiveState"] == "active"


def test_esc_leaves_the_timer_to_start_it_again(host):
    scr = drive(*_to("ssh.service"), ENTER, " ", "x", "y", ESC, ESC, "q")
    assert len(host.ran) == 2 and frame_with(scr, "starts again at")


def test_an_answer_later_than_the_delay_said_is_asked_again_with_the_command_written_anew(host, monkeypatch):
    clock = iter([0.0, 30.0, 100.0, 101.0])
    monkeypatch.setattr(screen, "_clock", lambda: next(clock))
    scr = drive(*_to("ssh.service"), ENTER, " ", "x", "y", "y", "y", ESC, "q")
    assert frame_with(scr, "Answered late, the timer's command is written again")
    assert len([a for a in host.ran if a[1] == "systemd-run"]) == 1


def test_a_firewall_says_what_was_measured_and_its_own_stop_command_then_x_and_y(host):
    scr = drive(*_to("ufw.service"), ENTER, " ", "x", "y", ESC, "q")
    page = frame_with(scr, "A firewall: stopping it may take its rules away")
    assert page and "ufw 0.36.2 (Debian 13)" in page and "/usr/lib/ufw/ufw-init stop" in page
    assert host.ran == [["sudo", "systemctl", "stop", "ufw.service"]]
    assert frame_with(scr, "ufw.service: stop — done")


def test_an_ordinary_service_is_asked_once_its_command_in_the_question(host):
    scr = drive(*_to("cron.service"), ENTER, "r", "y", ESC, "q")
    assert frame_with(scr, "Run sudo systemctl restart cron.service?")
    assert host.ran == [["sudo", "systemctl", "restart", "cron.service"]]


def test_another_key_than_y_runs_nothing(host):
    drive(*_to("ssh.service"), ENTER, " ", "x", "n", ESC, "q")
    drive(*_to("cron.service"), ENTER, "r", "q", ESC, "q")
    assert host.ran == []


# ── the same actions from the list (asked by the user, 12 December 2026:
#    "available on every screen") ──

def test_every_view_acts_on_the_row_under_the_cursor_as_its_sheet_does(host):
    scr = drive(*_to("cron.service"), "r", "y", "q")
    assert "Spc stop" in scr.frames[2] and "r restart" in scr.frames[2] and "b disable at boot" in scr.frames[2]
    assert "c reload" not in scr.frames[2]                              # cron cannot reload: not offered
    assert frame_with(scr, "Run sudo systemctl restart cron.service?")
    assert host.ran == [["sudo", "systemctl", "restart", "cron.service"]]
    host.ran.clear()
    S.SELECTION.write_text("cron.service\n")                          # the selection's view, its first row
    drive("b", "y", "q")
    assert host.ran == [["sudo", "systemctl", "disable", "cron.service"]]
    host.ran.clear()
    scr = drive("v", "v", "v", "r", "y", "q")      # v keeps the cursor on cron.service, up to every unit
    assert "Services  ›  systemd  ›  All units" in scr.frames[3].splitlines()[0] and "r restart" in scr.frames[3]
    assert host.ran == [["sudo", "systemctl", "restart", "cron.service"]]


def test_stopping_ssh_from_the_list_arms_the_timer_and_the_row_offers_start_after(host):
    scr = drive(*_to("ssh.service"), " ", "x", "y", "y", "q")
    assert frame_with(scr, "May cut your access")
    arm, stop, keep = host.ran
    assert arm[:2] == ["sudo", "systemd-run"] and stop == ["sudo", "systemctl", "stop", "ssh.service"]
    assert keep[:3] == ["sudo", "systemctl", "stop"] and keep[3].endswith(".timer")
    back = scr.frames[-1]
    assert "Services  ›  systemd  ›  Installed" in back.splitlines()[0]
    assert "Spc start" in back and "Spc stop" not in back              # read again after the command
    assert any("ssh.service" in line and "stopped" in line for line in back.splitlines())


def test_without_sudo_or_doas_the_list_offers_no_command(host, monkeypatch):
    monkeypatch.setattr(screen, "OFFER_RUN", False)
    scr = drive(*_to("cron.service"), "r", " ", "q")
    assert "Spc" not in scr.frames[-1].splitlines()[-2] and "r restart" not in scr.frames[-1]
    assert host.ran == []


def test_an_absent_service_of_the_selection_offers_no_command(host):
    S.SELECTION.write_text("gone.service\n")
    scr = drive(" ", "q")
    assert "absent here" in scr.frames[0] and "Spc" not in scr.frames[0] and "r restart" not in scr.frames[0]
    assert host.ran == []


# ── no black screen when nothing will be asked (asked by the user, 12
#    December 2026: "a short black screen when a service starts") ──

_QUIETLY = switch._quietly


class _Line:
    """Just what _quietly draws on: its last line."""

    def __init__(self):
        self.said = ""

    def getmaxyx(self):
        return 24, 80

    def move(self, y, x):
        pass

    def clrtoeol(self):
        pass

    def addnstr(self, y, x, text, n):
        self.said = text[:n]

    def refresh(self):
        pass


@pytest.fixture
def quiet(monkeypatch):
    """sudo's answer to the probe, every command run quietly, every one left
    to the terminal."""
    q = type("Q", (), {})()
    q.probe, q.ran, q.terminal, q.fed = 0, [], [], []

    def run(argv, stdin=None):
        q.ran.append(list(argv))
        q.fed.append(stdin)
        return (q.probe, "sudo: a password is required") if argv[1:] in (["-n", "-v"], ["-n", "true"]) else (0, "")
    monkeypatch.setattr(switch, "_quietly", _QUIETLY)                  # the real one, conftest's undone
    monkeypatch.setattr(switch, "_quiet_run", run)
    monkeypatch.setattr(switch, "_as_root", lambda stdscr, argv, **kw: q.terminal.append(list(argv)) or (0, ""))
    monkeypatch.setattr("os.geteuid", lambda: 1000)
    return q


def test_a_sudo_that_will_ask_nothing_runs_on_bob_s_screen(quiet):
    line = _Line()
    assert screen._run_step(line, ["sudo", "systemctl", "start", "cron.service"]) == (0, "")
    assert quiet.ran == [["sudo", "-n", "-v"], ["sudo", "-n", "systemctl", "start", "cron.service"]]
    assert quiet.terminal == [] and line.said == "… sudo -n systemctl start cron.service"


def test_what_a_quiet_command_reads_is_given_to_it(quiet):
    switch.run_command(_Line(), ["sudo", "chpasswd", "-e"], stdin=b"dana:*\n")
    assert quiet.ran[-1] == ["sudo", "-n", "chpasswd", "-e"] and quiet.fed[-1] == b"dana:*\n"


def test_a_sudo_that_would_ask_its_password_gets_the_terminal(quiet):
    quiet.probe = 1
    screen._run_step(_Line(), ["sudo", "systemctl", "start", "cron.service"])
    assert quiet.ran == [["sudo", "-n", "-v"]]
    assert quiet.terminal == [["sudo", "systemctl", "start", "cron.service"]]


def test_doas_is_asked_its_own_way(quiet):
    screen._run_step(_Line(), ["doas", "systemctl", "stop", "cron.service"])
    assert quiet.ran == [["doas", "-n", "true"], ["doas", "-n", "systemctl", "stop", "cron.service"]]
    quiet.probe, quiet.ran = 1, []
    screen._run_step(_Line(), ["doas", "systemctl", "stop", "cron.service"])
    assert quiet.ran == [["doas", "-n", "true"]] and quiet.terminal == [["doas", "systemctl", "stop", "cron.service"]]


def test_root_runs_it_on_bob_s_screen_and_nobody_else_without_a_prefix(quiet, monkeypatch):
    screen._run_step(_Line(), ["systemctl", "start", "cron.service"])
    assert quiet.ran == [] and quiet.terminal == [["systemctl", "start", "cron.service"]]
    monkeypatch.setattr("os.geteuid", lambda: 0)
    screen._run_step(_Line(), ["systemctl", "start", "cron.service"])
    assert quiet.ran == [["systemctl", "start", "cron.service"]] and len(quiet.terminal) == 1


#: The real ones, taken before tests/conftest.py stands in for them.
_QUIET_RUN = switch._quiet_run


def test_a_quiet_command_reads_nothing_and_its_last_line_is_kept():
    """A key typed while it runs is BOB's, never the command's: its input is
    /dev/null, whatever BOB's own is (pytest's is /dev/null already: a pipe
    with a key in it stands for the terminal here)."""
    import os
    r, w = os.pipe()
    os.write(w, b"y\n")
    os.close(w)
    saved = os.dup(0)
    os.dup2(r, 0)
    try:
        code, last = _QUIET_RUN(["sh", "-c", "if read x; then echo read $x >&2; else echo nothing read >&2; fi; exit 3"])
    finally:
        os.dup2(saved, 0)
        os.close(saved)
        os.close(r)
    assert (code, last) == (3, "nothing read")
    assert _QUIET_RUN(["sh", "-c", "echo on stdout"]) == (0, "on stdout")
    assert _QUIET_RUN(["sh", "-c", "read x; echo got $x >&2"], b"NAME:*\n") == (0, "got NAME:*")   # chpasswd -e


def test_the_longest_guarded_question_fits_eighty_columns_in_both_languages():
    from bob.tui import _chrome
    arm = S.Command("arm", "NetworkManager.service", token="0123456789abcdef", when="--on-startup=1234567s",
                    systemctl="/usr/bin/systemctl")
    steps = [arm, S.Command("stop", "NetworkManager.service")]
    for lang in ("en", "fr"):
        i18n.init(lang)
        q = i18n.t("services_tui.confirm_again") + " " + i18n.t(
            "services_tui.confirm", command=" && ".join(shlex.join(["doas"] + s.argv()) for s in steps))
        assert _chrome.fits("  " + _chrome.confirm_text(i18n.t, q), 80, 24), lang


# ── F8, the menu, the command line ──────────────────────────────────────────

def test_the_seventh_entry_is_on_f8_and_its_option_opens_it():
    assert switch.TARGETS[-1] == "services" and switch._FKEY["services"] == "F8"
    from bob.tui import _keys
    assert ("KEY_F8", "services") in _keys.SWITCH_KEYS
    from bob.cli import BOB_TUI_SCREENS
    assert BOB_TUI_SCREENS == switch.TARGETS
    assert parse_args(["--manage-services"]).manage_services
    assert parse_args(["--bob-tui=services"]).bob_tui_start == "services"


def test_without_a_terminal_the_list_is_printed(host):
    lines = screen.text_report(i18n.t)
    assert "Installed: a package other than systemd owns" in lines[1]
    assert any("ssh.service" in line for line in lines) and "bob --manage-services" in lines[-1]
