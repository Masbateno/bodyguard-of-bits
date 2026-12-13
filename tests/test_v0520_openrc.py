"""0.52.0 — OpenRC in --manage-services, F8's second entry beside systemd.

Decided with the user (13 December 2026): OpenRC in a sub-menu of F8, as
systemd; before a stop of ssh or the network, a net by start-stop-daemon; b
adds a script to ``default`` and takes it out of every runlevel it is in, a
script of sysinit or boot warned first. The outputs below are OpenRC 0.63.2's
and apk's on Alpine 3.24, as measured the same day (bob/service_control.py,
section *OpenRC*); the commands' words are BOB's own.
"""

from __future__ import annotations

import shlex

import pytest

from bob import i18n
from bob import service_control as S
from bob.tui import services as screen
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Screen, keys
from tests.test_v0510_services import _english  # noqa: F401 — the screens' fixture

SERVICELIST = """\
 acpid                                                             [  started  ]
 bootmisc                                                          [  started  ]
 crond                                                             [  started  ]
 hostname                                                          [  started  ]
 localmount                                                        [  started  ]
 networking                                                        [  started  ]
 ntpd                                                              [  crashed  ]
 samba                                                             [  stopped  ]
 sshd                                                              [  started  ]
"""
SHOW = """\
                acpid |      default
             bootmisc | boot
                crond |      default
             hostname | boot
           localmount |
           networking | boot
                 ntpd |      default
                samba |
                 sshd |      default
"""
DESCRIBE = {
    "sshd": " * OpenBSD Secure Shell server\n * checkconfig: Verify configuration file\n"
            " * reload: Reload configuration\n * cgroup_cleanup: Kill all processes in the cgroup\n",
    "crond": " * No description for crond\n * healthcheck: no description\n * reload: no description\n",
    "networking": " * Configures network interfaces\n",
    "acpid": " * ACPI daemon\n",
}
OWNERS = {
    "/etc/init.d/acpid": "busybox-openrc-1.37.0-r31",
    "/etc/init.d/bootmisc": "openrc-0.63.2-r0",
    "/etc/init.d/crond": "busybox-openrc-1.37.0-r31",
    "/etc/init.d/hostname": "openrc-0.63.2-r0",
    "/etc/init.d/localmount": "openrc-0.63.2-r0",
    "/etc/init.d/networking": "openrc-0.63.2-r0",
    "/etc/init.d/ntpd": "busybox-openrc-1.37.0-r31",
    "/etc/init.d/samba": "samba-server-openrc-4.22.4-r0",
    "/etc/init.d/sshd": "openssh-server-common-openrc-10.3_p1-r1",
}
TOKEN = "0123456789abcdef"


class RcHost:
    """rc-status, rc-update, rc-service and apk, as data; each command recorded."""

    def __init__(self):
        self.states = {}
        for line in SERVICELIST.splitlines():
            words = line.split()
            self.states[words[0]] = words[2]
        self.levels = {line.split("|")[0].strip(): line.split("|")[1].split() for line in SHOW.splitlines()}
        self.calls: "list[list[str]]" = []

    def show(self) -> str:
        return "".join(f"{n:>21} | {' '.join(levels)}\n" for n, levels in sorted(self.levels.items()))

    def run(self, argv, timeout=30):
        self.calls.append(list(argv))
        if argv == ["rc-status", "--servicelist"]:
            return 0, "".join(f" {n:<65} [  {s}  ]\n" for n, s in sorted(self.states.items()))
        if argv == ["rc-update", "show", "-v"]:
            return 0, self.show()
        if argv[:1] == ["rc-service"] and len(argv) == 3:
            name, what = argv[1], argv[2]
            if name not in self.states:
                return 1, f" * rc-service: service `{name}' does not exist\n"
            if what == "describe":
                return 0, DESCRIBE.get(name, f" * No description for {name}\n")
            if what == "status":
                state = self.states[name]
                return {"started": 0, "stopped": 3, "crashed": 32}[state], f" * status: {state}\n"
        if argv[:3] == ["apk", "info", "--who-owns"]:
            lines = [f"{p} is owned by {OWNERS[p]}" if p in OWNERS else f"ERROR: {p}: Could not find owner package"
                     for p in argv[3:]]
            return (0 if all(p in OWNERS for p in argv[3:]) else 1), "\n".join(lines)
        return 127, "unexpected: " + " ".join(argv)


@pytest.fixture
def rc(monkeypatch):
    h = RcHost()
    monkeypatch.setattr(S, "manager", lambda: "openrc")
    monkeypatch.setattr(S, "runs", lambda which: which == "openrc")
    monkeypatch.setattr(S, "_run", h.run)
    monkeypatch.setattr("shutil.which", lambda n, *a, **k: "/sbin/" + n if n in ("apk", "rc-service") else None)
    monkeypatch.setattr(screen, "OFFER_RUN", True)
    monkeypatch.setattr("bob.team.run_prefix", lambda: ["doas"])
    monkeypatch.setattr(S, "rollback_seconds", lambda: 120)
    monkeypatch.setattr(S, "rc_service_path", lambda: "/sbin/rc-service")
    monkeypatch.setattr(S.secrets, "token_hex", lambda n: TOKEN)
    h.ran = []
    h.journal = []
    # The net's pidfile and the processes' command lines: as the test says.
    h.files = {}

    def read_file(path):
        if path not in h.files:
            raise FileNotFoundError(path)
        return h.files[path]
    monkeypatch.setattr(S, "_read_file", read_file)

    def step(stdscr, argv):
        h.ran.append(list(argv))
        words = argv[1:]
        if words[:1] == ["rc-service"] and words[2] in ("start", "stop"):
            h.states[words[1]] = "started" if words[2] == "start" else "stopped"
        if words[:1] == ["start-stop-daemon"]:
            h.files[S.undo_pidfile(TOKEN)] = b"4395\n"
            h.files["/proc/4395/cmdline"] = b"\0".join(w.encode() for w in ["/bin/sh"] + words[8:]) + b"\0"
        if words[:3] == ["kill", "-s", "TERM"]:
            h.files.pop("/proc/" + words[3][1:] + "/cmdline", None)
        if words[:2] == ["rc-update", "add"]:
            h.levels[words[2]] = [words[3]]
        if words[:2] == ["rc-update", "del"]:
            h.levels[words[2]] = [r for r in h.levels[words[2]] if r not in words[3:]]
        return 0, ""
    monkeypatch.setattr(screen, "_run_step", step)
    monkeypatch.setattr(S, "ran", lambda command, code, t, say=None: h.journal.append((list(command), code)) or "done")
    monkeypatch.setattr(S, "asked", lambda verb, unit, t, ask=None, say=None: True)
    return h


def drive(*items):
    """F8's menu, 2 (OpenRC), the keys given, then Esc back and q. The frames
    of the list only."""
    items = list(items)
    if items[-1:] == ["q"]:
        items[-1:] = [ESC, "q"]
    scr = _Screen(keys("2", *items))
    assert screen.run(scr, None, i18n.t) == 0
    scr.frames = scr.frames[1:-1] if items[-1:] == ["q"] else scr.frames[1:]
    return scr


def _to(name):
    """From the first row of the installed view onto *name*'s row."""
    order = ["acpid", "crond", "ntpd", "samba", "sshd"]
    return [DOWN] * order.index(name)


# ── reading ──────────────────────────────────────────────────────────────────

def test_the_servicelist_and_the_runlevels_are_read_as_openrc_says_them():
    assert S.parse_servicelist(SERVICELIST)["ntpd"] == "crashed"
    assert S.parse_servicelist("Runlevel: default\n sshd  [  started  ]\n") == {"sshd": "started"}
    levels = S.parse_runlevels(SHOW)
    assert levels["networking"] == ["boot"] and levels["localmount"] == [] and levels["sshd"] == ["default"]


def test_the_listing_maps_openrc_states_and_runlevels(rc):
    units, error = S.rc_listing()
    assert error == ""
    by = {u.name: u for u in units}
    assert (by["sshd"].active, by["sshd"].sub, by["sshd"].runlevels) == ("active", "started", "default")
    assert by["ntpd"].active == "failed" and by["samba"].active == "inactive"
    assert by["localmount"].file_state == "disabled" and by["crond"].file_state == "enabled"
    assert all(u.manager == "openrc" for u in units)


def test_apk_says_the_package_without_its_version(rc):
    owned, tool = S.owners(["/etc/init.d/sshd", "/etc/init.d/samba", "/etc/init.d/bench"])
    assert tool == "apk"
    assert owned == {"/etc/init.d/bench": "", "/etc/init.d/samba": "samba-server-openrc",
                     "/etc/init.d/sshd": "openssh-server-common-openrc"}


def test_openrc_s_own_scripts_are_not_installed_ones(rc):
    units, _ = S.rc_listing()
    packages, tool = S.rc_installed(units)
    assert tool == "apk"
    assert sorted(packages) == ["acpid", "crond", "ntpd", "samba", "sshd"]
    assert "networking" not in packages and "hostname" not in packages


def test_the_views_under_openrc(rc):
    units, _ = S.rc_listing()
    in_a_runlevel = [u.name for u in S.visible(units, "services")]
    assert "localmount" in in_a_runlevel          # running, in no runlevel
    assert "samba" not in in_a_runlevel           # stopped, in no runlevel
    assert len(S.visible(units, "all")) == len(units)
    rc.states["crond"] = "stopped"                # stopped, in the default runlevel: still listed
    units, _ = S.rc_listing()
    assert "crond" in [u.name for u in S.visible(units, "services")]


def test_the_sheet_reads_describe_status_and_runlevels(rc):
    d = S.rc_details("sshd")
    assert d["Description"] == "OpenBSD Secure Shell server" and d["CanReload"] == "yes"
    assert (d["ActiveState"], d["SubState"], d["Runlevels"]) == ("active", "started", "default")
    assert S.rc_details("acpid")["CanReload"] == "no"
    assert S.rc_details("crond")["Description"] == ""
    assert S.rc_details("nosuch") == {}
    assert S.offered(S.rc_details("sshd"), "sshd") == ["stop", "restart", "reload", "disable"]
    assert S.offered(S.rc_details("samba"), "samba") == ["start", "enable"]


@pytest.mark.parametrize("isdir, which, expected", [
    (True, True, True), (False, True, False), (True, False, False)])
def test_openrc_manages_the_host_only_when_it_ran_this_boot(monkeypatch, isdir, which, expected):
    monkeypatch.setattr(S.os.path, "isdir", lambda p: isdir and p == "/run/openrc")
    monkeypatch.setattr(S.shutil, "which", lambda n: "/sbin/rc-service" if which and n == "rc-service" else None)
    assert S.runs("openrc") is expected


# ── the commands ─────────────────────────────────────────────────────────────

def _rc(verb, unit="sshd", **kw):
    return S.Command(verb, unit, manager="openrc", **kw)


@pytest.mark.parametrize("command, words", [
    (_rc("start"), "rc-service sshd start"),
    (_rc("reload"), "rc-service sshd reload"),
    (_rc("enable", "acpid"), "rc-update add acpid default"),
    (_rc("disable", "networking", runlevels=("boot",)), "rc-update del networking boot"),
    (_rc("arm", token=TOKEN, seconds=120, rc_service="/sbin/rc-service"),
     "start-stop-daemon --start --background --make-pidfile --pidfile /run/bob-service-undo-0123456789abcdef.pid "
     "--exec /bin/sh -- -c 'sleep 120; exec /sbin/rc-service sshd start' bob-service-undo-0123456789abcdef"),
    (S.Command("keep", manager="openrc", pid=4395), "kill -s TERM -4395"),
])
def test_each_openrc_command_is_read_back_as_itself(command, words):
    assert shlex.join(command.argv()) == words
    assert command.runnable() and S.Command.from_argv(command.argv()) == command


@pytest.mark.parametrize("argv", [
    ["rc-service", "-x", "start"],
    ["rc-service", "sshd", "zap"],
    ["rc-update", "add", "sshd", "boot"],
    ["rc-update", "del", "sshd"],
    ["kill", "-s", "TERM", "-1"],
    ["kill", "-s", "KILL", "-4395"],
    ["kill", "-s", "TERM", "4395"],
    _rc("arm", token=TOKEN, seconds=5, rc_service="/sbin/rc-service").argv(),
    _rc("arm", token=TOKEN, seconds=120, rc_service="/tmp/rc-service").argv(),
])
def test_what_bob_does_not_propose_is_refused(argv):
    assert S.Command.from_argv(argv) is None


def test_keeping_the_stop_checks_the_net_s_token_first(rc):
    """start-stop-daemon --stop --pidfile signals the pid in the file even when
    it is not the net (measured): BOB reads the command line first."""
    arm = _rc("arm", token=TOKEN, seconds=120, rc_service="/sbin/rc-service")
    rc.files[S.undo_pidfile(TOKEN)] = b"4395\n"
    rc.files["/proc/4395/cmdline"] = b"/usr/sbin/crond\0-f\0"          # the pid is crond's now
    assert S.keep_command(arm) is None
    rc.files["/proc/4395/cmdline"] = b"/bin/sh\0-c\0sleep 120; exec /sbin/rc-service sshd start\0" \
                                     b"bob-service-undo-0123456789abcdef\0"
    assert S.keep_command(arm) == S.Command("keep", manager="openrc", pid=4395)
    assert S.timer_effect(arm) == "done"
    assert S.timer_effect(S.Command("keep", manager="openrc", pid=4395)) == "not_done"   # the net still runs
    del rc.files["/proc/4395/cmdline"]
    assert S.timer_effect(S.Command("keep", manager="openrc", pid=4395)) == "done"
    assert S.timer_effect(arm) == "not_done"


def test_a_script_of_sysinit_or_boot_is_early_and_warned(rc):
    d = S.rc_details("hostname")
    assert S.kind(d, "hostname") == "early"
    assert S.warned("early", "stop") and S.warned("early", "disable") and not S.warned("early", "restart")
    assert S.kind(S.rc_details("networking"), "networking") == "access"      # ssh and the network first
    assert S.kind(S.rc_details("crond"), "crond") == ""


# ── the screens ──────────────────────────────────────────────────────────────

def test_f8_s_menu_names_both_managers_and_which_manages_this_host(rc):
    scr = _Screen(keys("q"))
    assert screen.run(scr, None, i18n.t) == 0
    menu = scr.frames[0]
    assert "1  systemd — not on this host" in menu
    assert "2  OpenRC — manages this host's services" in menu
    assert "1-2 by number" in menu and "q quit" in menu


def test_an_absent_manager_says_so_and_lists_nothing(rc):
    scr = _Screen(keys(ENTER, ESC, "q"))
    assert screen.run(scr, None, i18n.t) == 0
    said = scr.frames[1]
    assert "systemd does not manage this host's services" in said and "Esc back" in said
    assert not any(c[:1] == ["systemctl"] for c in rc.calls)


def test_the_openrc_list_names_its_runlevels(rc):
    scr = drive("q")
    first = scr.frames[0]
    assert "Services  ›  OpenRC  ›  Installed" in first.splitlines()[0]
    assert "5 services shown of the 9 OpenRC knows" in first
    assert "Installed: a package other than OpenRC's own owns their script" in first
    rows = {line.split()[2]: line for line in first.splitlines() if line.strip()[:1].isdigit()}
    assert "default" in rows["sshd"] and "in no runlevel" in rows["samba"] and "✖" in rows["ntpd"]
    assert "not at boot" not in first     # a script in no runlevel may start at boot, needed by another


def test_the_openrc_sheet_heads_as_rc_service_says(rc):
    scr = drive(*_to("sshd"), ENTER, ESC, "q")
    sheet = next(f for f in scr.frames if "OpenBSD Secure Shell server" in f)
    assert "Script:      /etc/init.d/sshd" in sheet and "Runlevels:   default" in sheet
    assert "Status:      started" in sheet
    assert "Package:" in sheet and "openssh-server-common-openrc" in sheet
    assert "through your doas" in sheet
    assert "Also named" not in sheet and "sshd.service" not in sheet


def test_stopping_crond_runs_rc_service_through_doas(rc):
    drive(*_to("crond"), " ", "y", "q")
    assert rc.ran == [["doas", "rc-service", "crond", "stop"]]
    assert rc.journal == [(["rc-service", "crond", "stop"], 0)]


def test_disabling_takes_the_script_out_of_every_runlevel_it_is_in(rc, monkeypatch):
    rc.levels["crond"] = ["boot", "default"]
    scr = drive(*_to("crond"), "b", "x", "y", "q")
    page = next(f for f in scr.frames if "rc-update del crond" in f)
    assert "doas rc-update del crond boot default" in page
    assert "Started early (the sysinit or boot runlevel)" in page
    assert rc.ran == [["doas", "rc-update", "del", "crond", "boot", "default"]]


def test_enabling_adds_to_the_default_runlevel(rc):
    drive(*_to("samba"), "b", "y", "q")
    assert rc.ran == [["doas", "rc-update", "add", "samba", "default"]]


def test_stopping_sshd_arms_the_net_and_y_keeps_the_stop(rc):
    scr = drive(*_to("sshd"), " ", "x", "y", "y", "q")
    page = next(f for f in scr.frames if "A net is armed first (start-stop-daemon" in f)
    assert "doas start-stop-daemon --start --background" in page
    arm, stop, keep = rc.ran
    assert arm[:2] == ["doas", "start-stop-daemon"] and arm[-1] == "bob-service-undo-0123456789abcdef"
    assert stop == ["doas", "rc-service", "sshd", "stop"]
    assert keep == ["doas", "kill", "-s", "TERM", "-4395"]
    asked = next(f for f in scr.frames if "Keep the stop?" in f)
    assert "the net starts sshd again" in asked and "process group 4395" in asked


def test_a_net_already_gone_is_said_and_nothing_is_killed(rc, monkeypatch):
    real = rc.run

    def gone_after_stop(argv, timeout=30):
        rc.files.pop("/proc/4395/cmdline", None)        # the net ran meanwhile
        return real(argv, timeout)
    monkeypatch.setattr(S, "_run", gone_after_stop)
    scr = drive(*_to("sshd"), " ", "x", "y", "y", "q")
    assert not any(r[1:2] == ["kill"] for r in rc.ran)
    assert any("The net is no longer running" in f for f in scr.frames)


def test_without_a_terminal_openrc_s_list_is_printed(rc):
    lines = screen.text_report(i18n.t)
    assert lines[0] == "5 services shown of the 9 OpenRC knows"
    assert any("sshd" in line and "default" in line for line in lines)


def test_a_state_bob_has_no_word_for_is_said_in_the_manager_s_own():
    """0.51.0 drew ``[services_tui.boot.linked]``: t answers a missing key
    with it in brackets, never the bare key the screen compared with."""
    i18n.init("en")
    assert screen.boot_text(i18n.t, "linked") == "linked"
    assert screen.boot_text(i18n.t, "enabled") == "at boot"
    assert screen.state_text(i18n.t, "maintenance") == "maintenance"
    assert screen.state_text(i18n.t, "active") == "running"
    assert screen.text(i18n.t, "openrc", "view_name.installed") == "Installed"
    assert screen.text(i18n.t, "openrc", "view_name.all") == "All scripts"


def test_v_names_openrc_s_views_in_its_own_words(rc):
    scr = drive("v", "v", "q")
    assert "v view: in a runlevel/running" in scr.frames[0]
    assert "Services  ›  OpenRC  ›  In a runlevel, running" in scr.frames[1] and "v view: all scripts" in scr.frames[1]
    assert "Services  ›  OpenRC  ›  All scripts" in scr.frames[2]
    assert "enabled/running" not in scr.frames[0] and "all units" not in scr.frames[1]


def _failing(rc, monkeypatch, which):
    """The fake host's commands, *which* (its first word after doas) ending 1."""
    real = screen._run_step

    def step(stdscr, argv):
        if argv[1:2] == [which]:
            rc.ran.append(list(argv))
            return 1, "refused"
        return real(stdscr, argv)
    monkeypatch.setattr(screen, "_run_step", step)


def test_a_net_that_cannot_be_armed_stops_nothing(rc, monkeypatch):
    _failing(rc, monkeypatch, "start-stop-daemon")
    scr = drive(*_to("sshd"), " ", "x", "y", "q")
    assert [r[1] for r in rc.ran] == ["start-stop-daemon"]
    assert rc.states["sshd"] == "started"
    assert any("The net could not be armed" in f and "sshd was not stopped" in f for f in scr.frames)


def test_a_stop_that_fails_says_the_net_stays_armed(rc, monkeypatch):
    _failing(rc, monkeypatch, "rc-service")
    scr = drive(*_to("sshd"), " ", "x", "y", "q")
    assert [r[1] for r in rc.ran] == ["start-stop-daemon", "rc-service"]
    assert any("ended with code 1" in f and "sshd starts again at" in f and "unless its net is stopped" in f
               for f in scr.frames)
