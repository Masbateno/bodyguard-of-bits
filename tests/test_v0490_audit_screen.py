"""v0.49.0 (B-063) — ``--bob-tui``'s sixth entry (F7): an audit run, read,
and the fixes chosen from it applied.

Decided with the user (5 December 2026): the terminal handed over (the
command line's own audit, its exact command shown and confirmed first), the
report read in --manage-logs's preview, the fixes chosen on the screen and
applied through ``--fix --apply --fix-only`` (an audit made afresh, each
command still asked, never ``-y``), the profile, sections and
``--exhaustive`` chosen before.

Nothing runs here: the terminal, sudo and the preview are seams; the report
folder is the test's own. The fake screens RAISE when their keys run out —
never a default key.
"""

from __future__ import annotations

import io
import sys
import types
from pathlib import Path

import pytest

from bob import compare, fixes, i18n
from bob.cli import CLIError, parse_args
from bob.tui import audit as screen
from bob.tui import switch
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _Screen, keys

UP = 1001


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    before = i18n.current_lang()
    i18n.init("en")
    from bob import config
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "config")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    # v0.54.0 — the picker reads the person's profiles: the test's own folder.
    monkeypatch.setattr("bob.profiles._USER_PROFILES_DIR", tmp_path / "profiles")
    yield
    i18n.init(before)


@pytest.fixture
def folder(monkeypatch, tmp_path):
    """The reports' folder: the test's own, the only one the screen sees."""
    d = tmp_path / "reports"
    d.mkdir()
    monkeypatch.setattr(screen, "report_dirs", lambda: [d])
    return d


def report(folder, name, fixes_kept=None):
    path = folder / name
    path.write_text("BOB report\n")
    if fixes_kept is not None:
        compare.state_path(path).write_text(__import__("json").dumps({"fixes": fixes_kept}))
    return path


FIXES = [
    {"key": "firewall.inactive", "message": "The firewall is off", "cmd": "ufw --force enable", "kind": "auto"},
    {"key": "ssh.root_login", "message": "root may log in over SSH", "cmd": "sed -i … sshd_config", "kind": "auto"},
    {"key": "disk.smart", "message": "SMART says the disk fails", "cmd": "smartctl -a /dev/sda", "kind": "diag"},
    {"key": "backup.none", "message": "No backup", "cmd": "", "kind": "manual"},
]


@pytest.fixture
def terminal(monkeypatch, folder):
    """sudo on the host, the terminal recorded; *writes* names the report the
    command leaves in the folder, as the audit does."""
    monkeypatch.setattr(screen, "OFFER_RUN", True)
    monkeypatch.setattr("bob.team.run_prefix", lambda: ["sudo"])
    state = {"ran": [], "code": 1, "writes": "bob_2026-12-05_20-00-00.log", "opened": []}

    def handover(stdscr, argv, t, runner=None, wait=None):
        state["ran"].append(list(argv))
        if state["writes"]:
            report(folder, state["writes"], FIXES)
        return state["code"]
    monkeypatch.setattr(screen, "handover", handover)
    monkeypatch.setattr("bob.manage_logs._curses_preview_log",
                        lambda stdscr, path, t, peers=None: state["opened"].append(path.name) or path)
    return state


def run(*items):
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, i18n.t) == 0
    return scr


# --- the command line: --fix-only --------------------------------------------------------------

def test_fix_only_takes_finding_keys_once_each():
    config = parse_args(["--fix", "--apply", "--fix-only=ssh.root_login,firewall.inactive,ssh.root_login"])
    assert config.fix_only == ["ssh.root_login", "firewall.inactive"]


@pytest.mark.parametrize("argv, said", [
    (["--fix-only=ssh.root_login"], "--fix-only requires --fix"),
    (["--fix", "--fix-only="], "requires a comma-separated list"),
    (["--fix", "--fix-only=ssh.root_login,rm -rf"], "takes finding keys"),
])
def test_fix_only_refuses_what_it_cannot_use(argv, said):
    with pytest.raises(CLIError) as err:
        parse_args(argv)
    assert said in str(err.value)


def _finding(key, message, cmd="/bin/true", cmd_type="fix"):
    from bob.scoring import Finding, FindingLevel
    return Finding(level=FindingLevel.ALERT, message=message, key=key, nature="action", cmd=cmd, cmd_type=cmd_type)


def _dry_run(findings, only):
    from bob import output
    output.init(no_color=True)
    engine = types.SimpleNamespace(findings=findings)
    config = types.SimpleNamespace(yes=False, apply=False, fix=True, quiet=False, fix_only=only)
    buf, old = io.StringIO(), sys.stdout
    sys.stdout = buf
    try:
        fixes.run_fixes(engine, config, i18n.t)
    finally:
        sys.stdout = old
    return buf.getvalue()


def test_fix_only_keeps_the_chosen_findings_and_says_one_no_longer_found():
    found = [_finding("ssh.root_login", "root may log in", "/bin/true"),
             _finding("firewall.inactive", "the firewall is off", "/bin/false")]
    out = _dry_run(found, ["ssh.root_login", "backup.none"])
    assert "root may log in" in out and "the firewall is off" not in out
    assert "Not in this audit (fixed since, or no longer measured): backup.none." in out


def test_fix_only_never_falls_back_on_another_fix():
    """External review (5 December 2026): a key absent, or only the start of
    another, applies nothing else — the keys are matched whole."""
    found = [_finding("ssh.root_login", "root may log in"), _finding("firewall.inactive", "the firewall is off")]
    out = _dry_run(found, ["backup.none"])
    assert "root may log in" not in out and "the firewall is off" not in out
    assert "Not in this audit (fixed since, or no longer measured): backup.none." in out
    out = _dry_run(found, ["ssh.root"])
    assert "root may log in" not in out


def test_without_fix_only_every_fix_is_offered():
    found = [_finding("ssh.root_login", "root may log in"), _finding("firewall.inactive", "the firewall is off")]
    out = _dry_run(found, [])
    assert "root may log in" in out and "the firewall is off" in out and "Not in this audit" not in out


# --- the report's state: its fixes -------------------------------------------------------------

def test_the_state_keeps_each_fix_with_its_key_and_kind():
    # v0.49.0 (B-060): what --fix --apply does not run is kept as BOB can run
    # it — a read, a change in steps (&&), or not run (its reason said).
    found = [_finding("ssh.root_login", "root may log in", "/bin/true"),
             _finding("disk.smart", "the disk fails", "smartctl -a /dev/sda", cmd_type="check"),
             _finding("updates.lists", "lists stale", "sudo apt update && sudo apt list --upgradable"),
             _finding("firewall.off", "firewall off", "sudo ufw allow 22/tcp && sudo ufw --force enable"),
             _finding("perms.pipe", "a pipe", "cat /etc/x | grep y"),
             _finding("backup.none", "no backup", cmd="")]
    kept = fixes.fix_state(found, types.SimpleNamespace(check_only=None))
    assert [(k["key"], k["kind"]) for k in kept] == [
        ("ssh.root_login", "auto"), ("disk.smart", "read"), ("updates.lists", "steps"),
        ("firewall.off", "diag"), ("perms.pipe", "diag"), ("backup.none", "manual")]
    assert kept[0] == {"key": "ssh.root_login", "message": "root may log in", "cmd": "/bin/true", "kind": "auto"}


def test_two_findings_alike_keep_each_its_own_key_and_kind():
    """External review n° 2 (6 December 2026) — the keys of the fixes --fix
    --apply does not run were found again by (message, command): two findings
    saying the same, with the same command, took the last one's key and kind."""
    found = [_finding("disk.smart_sda", "a disk fails", "stat /a && stat /b", cmd_type="check"),
             _finding("disk.smart_sdb", "a disk fails", "stat /a && stat /b"),
             _finding("backup.none", "no backup", cmd=""),
             _finding("backup.offsite", "no backup", cmd="")]
    kept = fixes.fix_state(found, types.SimpleNamespace(check_only=None))
    assert [(k["key"], k["kind"]) for k in kept] == [
        ("disk.smart_sda", "read"), ("disk.smart_sdb", "steps"), ("backup.none", "manual"), ("backup.offsite", "manual")]


def test_the_state_written_beside_a_report_is_read_back(tmp_path):
    path = tmp_path / "bob_x.log"
    path.write_text("x")
    baseline = compare.AuditBaseline(timestamp="2026-12-05T19:00:00Z", score=7, alert_count=1, warn_count=2)
    compare.save_report_state(path, baseline, {"score": 7}, None, FIXES)
    assert compare.load_report_fixes(path) == FIXES


def test_a_state_without_fixes_or_with_bad_ones_is_said_so(tmp_path):
    old = report(tmp_path, "bob_old.log", None)
    assert compare.load_report_fixes(old) is None                     # no state at all
    bad = report(tmp_path, "bob_bad.log", [{"key": 1, "message": "m", "cmd": "", "kind": "auto"},
                                           {"key": "a.b", "message": "m", "cmd": "", "kind": "rm"},
                                           FIXES[0]])
    assert compare.load_report_fixes(bad) == [FIXES[0]]


# --- the menu ----------------------------------------------------------------------------------

def test_bash_completion_offers_every_screen_and_fix_only():
    # Found by the whole suite (5 December 2026): --fix-only was not completed,
    # and --bob-tui= offered five screens, audit missing.
    import re
    from bob.cli import BOB_TUI_SCREENS
    text = (Path(fixes.__file__).parent / "data" / "bob.bash-completion").read_text()
    offered = re.search(r'compgen -W "([^"]*)" -- "\$\{cur#--bob-tui=\}"', text).group(1).split()
    assert set(offered) == set(BOB_TUI_SCREENS)
    assert " --fix-only= " in text


def test_the_sixth_entry_is_on_f7_and_bob_tui_opens_on_it():
    # v0.51.0 (B-076) — the services came after it, on F8: the audit does not move.
    assert switch.TARGETS[5] == "audit" and switch._FKEY["audit"] == "F7"
    assert ("KEY_F7", "audit") in screen._keys.SWITCH_KEYS
    assert parse_args(["--bob-tui=audit"]).bob_tui_start == "audit"
    assert switch.refusal("audit", types.SimpleNamespace(get=lambda k: None), i18n.t) is None


# --- the landing screen ------------------------------------------------------------------------

def test_the_landing_screen_says_what_the_next_audit_is_asked(folder):
    scr = run("q")
    shown = scr.frames[0]
    assert "Profile: none given — BOB's choice" in shown and "Sections: all" in shown
    assert "Exhaustive (--exhaustive): no" in shown and "▶ Run the audit" in shown
    assert "No report yet" in shown
    assert "Neither sudo nor doas on this host" in shown            # the suite offers none


def test_without_sudo_or_doas_the_audit_is_refused_and_nothing_runs(folder, monkeypatch):
    ran = []
    monkeypatch.setattr(screen, "handover", lambda *a, **k: ran.append(a) or 0)
    scr = run(ENTER, "q")                                        # the cursor starts on "Run the audit"
    assert ran == [] and "Neither sudo nor doas" in scr.frames[-1]


def test_the_command_is_shown_whole_then_runs_on_x_and_y(terminal):
    scr = run(ENTER, "x", "y", "q")
    assert terminal["ran"] == [["sudo", "bob", "-d", "--english"]]
    page = next(f for f in scr.frames if "The command, before it runs" in f)
    assert "    sudo bob -d --english" in page and "sudo asks here for the password" in page
    assert terminal["opened"] == ["bob_2026-12-05_20-00-00.log"]       # read in the preview
    assert "The audit ended with code 1 (warnings): bob_2026-12-05_20-00-00.log." in scr.frames[-1]


def test_no_at_the_question_runs_nothing(terminal):
    run(ENTER, "x", "n", "q")
    assert terminal["ran"] == [] and terminal["opened"] == []


def test_a_report_there_before_is_not_taken_for_the_audit_s(terminal, folder):
    report(folder, "bob_2026-12-04_08-00-00.log")
    terminal["writes"] = ""                                          # the audit wrote none (Ctrl+C)
    terminal["code"] = 130
    scr = run(ENTER, "x", "y", "q")
    assert terminal["opened"] == []
    assert "ended with code 130 (code 130) and wrote no report BOB can see" in scr.frames[-1]


def test_the_choices_go_into_the_command(terminal):
    # profile: the choice screen (2: the first of BOB's profiles, container);
    # sections: untick all, tick the first two; exhaustive: Enter turns it on;
    # the audit's language: Enter turns the screen's English into French.
    first_two = screen.sections()[:2]
    scr = run(UP, UP, UP, UP, ENTER, "2",
              DOWN, ENTER, " ", DOWN, " ", DOWN, " ", ENTER, ESC,
              DOWN, ENTER,
              DOWN, ENTER,
              DOWN, ENTER, "x", "y", "q")
    assert any("kept for the audits after, as --profile is" in f for f in scr.frames)
    assert any("Audit language (--english / --french): French" in f for f in scr.frames)
    assert terminal["ran"] == [["sudo", "bob", "-d", "--profile=container",
                                "--check=" + ",".join(first_two), "--exhaustive", "--french"]]


def test_the_audit_s_language_is_the_screen_s_until_one_is_chosen(terminal):
    # Asked by the user (5 December 2026): the audit run in French or English.
    scr = run("q")
    assert "Audit language (--english / --french): English" in scr.frames[0]
    run(UP, ENTER, ENTER, DOWN, ENTER, "x", "y", "q")               # English → French → English
    assert terminal["ran"][-1][-1] == "--english"
    i18n.init("fr")
    try:
        run(ENTER, "x", "y", "q")
    finally:
        i18n.init("en")
    assert terminal["ran"][-1][-1] == "--french"                    # none chosen: the screen's


def test_the_command_is_wrapped_never_cut(terminal):
    # Measured on the Mint (5 December 2026): at 100 columns --french stopped at "--fren".
    first_ten = screen.sections()[:14]
    keys_ = [UP, UP, UP, ENTER, " "] + [x for _ in range(14) for x in (DOWN, " ")] + [ENTER, ESC]
    scr = run(*keys_, DOWN, DOWN, DOWN, ENTER, ESC, "q")
    page = next(f for f in scr.frames if "The command, before it runs" in f)
    assert len("sudo bob -d --check=" + ",".join(first_ten) + " --english") > 150
    assert page.rstrip().count("--english") == 1 and "--english" in page


def test_no_section_ticked_is_refused(folder):
    scr = run(UP, UP, UP, ENTER, " ", ENTER, ESC, "q")              # the all-row unticks every box
    assert any("No section ticked" in f for f in scr.frames)
    assert "Sections: all" in scr.frames[-1]


# --- the fixes ---------------------------------------------------------------------------------

def test_the_landing_screen_counts_the_last_report_s_fixes(folder):
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    shown = run("q").frames[0]
    assert "Last report: bob_2026-12-05_19-00-00.log" in shown
    assert "Its fixes: 2 to apply, 0 to read, 2 outside auto — Enter to choose" in shown


def test_a_report_without_its_fixes_kept_says_so(folder):
    report(folder, "bob_2026-12-05_19-00-00.log", None)
    shown = run("q").frames[0]
    assert "not kept with this report (written before 0.49.0" in shown


@pytest.mark.parametrize("kept, said", [
    (None, "Its fixes: not kept with this report"),
    ([], "Its fixes: none in this report."),
])
def test_a_fixes_row_that_opens_nothing_is_not_reached_by_the_cursor(terminal, folder, kept, said):
    # Asked by the user (5 December 2026): the cursor went down onto "Its
    # fixes: not kept…", a row Enter does nothing useful on — misleading.
    report(folder, "bob_2026-12-05_19-00-00.log", kept)
    scr = run(DOWN, DOWN, DOWN, ENTER, "q")                          # the preview is a stub
    assert said in scr.frames[0] and "Enter to choose" not in scr.frames[0]
    assert terminal["opened"] == ["bob_2026-12-05_19-00-00.log"]     # the cursor stopped on the report
    assert not any("The fixes of" in f for f in scr.frames)


def test_without_a_report_the_cursor_stays_on_what_acts(terminal):
    scr = run(DOWN, DOWN, ENTER, "x", "n", "q")                      # down twice: still on Run
    assert any("The command, before it runs" in f for f in scr.frames)
    assert terminal["ran"] == [] and terminal["opened"] == []


def test_the_marked_fixes_are_applied_out_of_a_fresh_audit_each_asked(terminal, folder):
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    scr = run(DOWN, DOWN, ENTER, " ", DOWN, " ", "x", "x", "y", "q")
    fixes_screen = next(f for f in scr.frames if "The fixes of bob_2026-12-05_19-00-00.log" in f)
    assert "2 outside BOB's automatic action" in fixes_screen and \
        "smartctl" not in fixes_screen.split("to set right yourself:")[0]
    assert any(" ✔ 1  The firewall is off" in f and " ✔ 2  root may log in over SSH" in f for f in scr.frames)
    argv = terminal["ran"][0]
    assert argv == ["sudo", "bob", "-d", "--fix", "--apply", "--fix-only=firewall.inactive,ssh.root_login",
                    "--english"]
    assert "-y" not in argv and "--yes" not in argv
    page = next(f for f in scr.frames if "The command, before it runs" in f)
    assert "An audit made afresh first" in page and "each asked one by one" in page


def test_without_a_mark_x_applies_the_fix_under_the_cursor(terminal, folder):
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    run(DOWN, DOWN, ENTER, DOWN, "x", "x", "y", "q")
    assert terminal["ran"][0][5] == "--fix-only=ssh.root_login"


def test_the_fixes_it_does_not_run_cannot_be_marked(terminal, folder):
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    run(DOWN, DOWN, ENTER, DOWN, DOWN, DOWN, "a", "x", "x", "y", "q")
    assert terminal["ran"][0][5] == "--fix-only=firewall.inactive,ssh.root_login"


def test_the_head_of_the_fixes_is_wrapped_never_cut(terminal, folder):
    # Measured on the Mint (5 December 2026): at 100 columns the head stopped
    # at "x applique les marqu"; only the lines under the list were wrapped.
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    scr = run(DOWN, DOWN, ENTER, ESC, "q")
    fixes_screen = next(f for f in scr.frames if "The fixes of bob_2026-12-05_19-00-00.log" in f)
    assert "each command asked again." in fixes_screen


def test_a_fix_too_long_for_its_row_is_said_whole_under_the_list(terminal, folder):
    long = "The firewall is off " + "and its rules say nothing more " * 6 + "END-OF-MESSAGE"
    report(folder, "bob_2026-12-05_19-00-00.log", [dict(FIXES[0], message=long), FIXES[1]])
    scr = run(DOWN, DOWN, ENTER, ESC, "q")
    fixes_screen = next(f for f in scr.frames if "The fixes of bob_2026-12-05_19-00-00.log" in f)
    assert "END-OF-MESSAGE" in fixes_screen


def test_on_a_small_terminal_the_cursor_s_command_stays_in_sight(terminal, folder):
    """External review (5 December 2026), measured at 80×24: with 30 fixes, the
    whole text and the command of the fix under the cursor were drawn below
    the list — out of sight once it scrolled."""
    many = [{"key": f"s.k{i}", "message": f"Fix number {i} " + "and a message that cannot fit on one row " * 2,
             "cmd": f"sysctl -w net.test.k{i}=1", "kind": "auto"} for i in range(30)]
    report(folder, "bob_2026-12-05_19-00-00.log", many)

    class Small(_Screen):
        def getmaxyx(self):
            return 24, 80
    scr = Small(keys(DOWN, DOWN, ENTER, *([DOWN] * 29), ESC, "q"))
    assert screen.run(scr, None, i18n.t) == 0
    last = scr.frames[-2]                                              # the cursor on the 30th
    assert "sysctl -w net.test.k29=1" in last and "Fix number 29" in last
    first = next(f for f in scr.frames if "The fixes of" in f)
    assert "sysctl -w net.test.k0=1" in first


def test_with_no_fix_it_runs_no_key_to_mark_or_run_is_announced_nor_acts(terminal, folder):
    # The Mint again: with none to run, the footer still offered Space, a and x.
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES[2:])
    scr = run(DOWN, DOWN, ENTER, " ", "a", "x", ESC, "q")
    fixes_screen = next(f for f in scr.frames if "The fixes of bob_2026-12-05_19-00-00.log" in f)
    assert "No automatic fix." in fixes_screen and "2 outside BOB's automatic action" in fixes_screen
    # v0.59.0 (B-124) — each by-hand finding is marked ⚠ (the measured state to fix).
    assert fixes_screen.split("to set right yourself:")[1].count("⚠") >= 2
    assert "Space marks" not in fixes_screen
    footer = fixes_screen.rstrip().splitlines()[-2:]
    assert not any("mark" in line or "run" in line or " all" in line for line in footer), footer
    assert terminal["ran"] == []


# --- the terminal handed over ------------------------------------------------------------------

def test_the_terminal_is_handed_over_whole_and_enter_comes_back(monkeypatch):
    calls, said = [], []

    def runner(argv, **kw):
        calls.append((argv, kw))
        return types.SimpleNamespace(returncode=2)
    monkeypatch.setattr(_Curses, "def_prog_mode", staticmethod(lambda: None), raising=False)
    monkeypatch.setattr(_Curses, "endwin", staticmethod(lambda: None), raising=False)
    monkeypatch.setattr(_Curses, "reset_prog_mode", staticmethod(lambda: None), raising=False)
    monkeypatch.setattr(switch, "_paused", lambda argv, text=None: said.append(argv))
    code = screen.handover(_Screen([]), ["sudo", "bob", "-d"], i18n.t, runner=runner, wait=said.append)
    assert code == 2 and calls[0][0] == ["sudo", "bob", "-d"]
    assert "stderr" not in calls[0][1] and "stdout" not in calls[0][1]   # shown, never captured
    assert said == [["sudo", "bob", "-d"], "— Code 2. Enter: back to BOB —"]


# --- lot 3 (B-124): the pont, from the audit screen to the assisted edit -----------------------

from bob import config_files as CF                       # noqa: E402
from bob.tui import config as cfg_screen                 # noqa: E402


def _editables(*ckeys):
    return [CF.EditableFinding(k, f"label {k}", (CF.EditTarget("ssh", "sshd", "permitrootlogin"),))
            for k in ckeys]


def test_edits_screen_opens_the_file_of_the_finding_under_the_cursor(folder, monkeypatch):
    last = report(folder, "r.log")
    monkeypatch.setattr(CF, "editable_findings",
                        lambda rep: _editables("ssh.permit_root_login", "samba.smb1_enabled"))
    fake_file = object()
    monkeypatch.setattr(CF, "edit_file", lambda tgt: fake_file)
    opened = []
    monkeypatch.setattr(cfg_screen, "_file",
                        lambda stdscr, curses, t, hc, f, start=None: opened.append((f, start)) or "")
    scr = _Screen(keys(DOWN, ENTER, ESC))                # down to the 2nd finding, open it, Esc back
    screen._edits(scr, _Curses, i18n.t, False, last)
    # v0.59.0 (B-124 lot 4) — the file opens on the directive the finding names.
    assert opened == [(fake_file, "permitrootlogin")]
    assert any("label ssh.permit_root_login" in f and "label samba.smb1_enabled" in f for f in scr.frames)
    # v0.59.0 (B-124) — each row is framed as a finding to set right: ⚠ + the
    # header saying it is the measured state, not a setting to adopt.
    assert any("⚠ label ssh.permit_root_login" in f for f in scr.frames)
    assert any("not a recommended setting" in f for f in scr.frames)


def test_edits_screen_with_nothing_editable_is_a_read_only_page(folder, monkeypatch):
    last = report(folder, "r.log")
    monkeypatch.setattr(CF, "editable_findings", lambda rep: [])
    scr = _Screen(keys(ESC))                             # only Esc: no key to act is announced
    screen._edits(scr, _Curses, i18n.t, False, last)
    assert any("no assisted edit" in f or "no managed-file directive" in f for f in scr.frames)


def test_edits_screen_says_when_the_file_is_not_on_the_host(folder, monkeypatch):
    last = report(folder, "r.log")
    monkeypatch.setattr(CF, "editable_findings", lambda rep: _editables("ssh.permit_root_login"))
    monkeypatch.setattr(CF, "edit_file", lambda tgt: None)
    opened = []
    monkeypatch.setattr(cfg_screen, "_file", lambda *a, **k: opened.append(a) or "")
    scr = _Screen(keys(ENTER, ESC))                      # Enter on a finding whose file is absent
    screen._edits(scr, _Curses, i18n.t, False, last)
    assert opened == []
    assert any("not on this host" in f for f in scr.frames)


def test_the_landing_offers_the_edits_row_and_opens_it(folder, monkeypatch):
    report(folder, "bob_2026-12-05_19-00-00.log", FIXES)
    monkeypatch.setattr(CF, "editable_findings", lambda rep: _editables("ssh.permit_root_login"))
    monkeypatch.setattr(CF, "edit_file", lambda tgt: object())
    opened = []
    monkeypatch.setattr(cfg_screen, "_file", lambda *a, **k: opened.append(True) or "")
    # run(4) → report(5) → fixes(6) → edits(7); Enter opens it, Enter opens the file, Esc back, q quits.
    scr = run(DOWN, DOWN, DOWN, ENTER, ENTER, ESC, "q")
    assert any("Its findings to edit: 1" in f for f in scr.frames)
    assert any("Set a finding of bob_2026-12-05_19-00-00.log right" in f for f in scr.frames)
    assert opened == [True]
