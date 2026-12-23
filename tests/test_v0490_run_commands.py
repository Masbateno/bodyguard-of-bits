"""v0.49.0 (B-060, decided by the user, 5 December 2026) — BOB runs the
commands it proposes, after a confirmation; not running one is the exception,
its reason said.

- ``fixes.plan``: a command as steps run without a shell, split at ``&&``
  alone; anything a shell would read (another operator, a brace, ``$``, ``~``,
  a pattern), an editor, or a command that can cut the access is not run, and
  why is said;
- ``--fix --apply --fix-only=KEY``: a change made of such steps runs one step
  after the other, each asked and journaled, a step not applied stopping the
  ones after it — never under ``-y``;
- on --bob-tui's audit screen (F7): the reads — commands BOB classes as diagnostics —
  run with x on the terminal, through the person's own sudo or doas, each step
  shown first, stopping at the first that fails.
"""

from __future__ import annotations

import sys
import types
from types import SimpleNamespace as N

import pytest

from bob import fixes, i18n
from tests.test_v0490_audit_screen import (DOWN, ENTER, ESC, _Curses, _english, folder, report,  # noqa: F401
                                           run, terminal)


# --- plan ---------------------------------------------------------------------------------------

def test_steps_are_split_at_and_and_alone_their_quoting_kept():
    assert fixes.plan("sudo apt update && sudo apt list --upgradable") == (
        [["sudo", "apt", "update"], ["sudo", "apt", "list", "--upgradable"]], "")
    assert fixes.plan("stat -c '%U %a %n' /etc/a && stat /etc/b") == (
        [["stat", "-c", "%U %a %n", "/etc/a"], ["stat", "/etc/b"]], "")
    assert fixes.plan("smartctl -a /dev/sda") == ([["smartctl", "-a", "/dev/sda"]], "")


@pytest.mark.parametrize("cmd, why", [
    ("cat /etc/x | grep y", "shell"),
    ("a; b", "shell"),
    ("a > /tmp/f", "shell"),
    ("a 2>/dev/null", "shell"),
    ("a || b", "shell"),
    ("test -f x || { sudo mkdir -p /etc/d && echo y; }", "shell"),
    ("a &&", "shell"),
    ("", "shell"),
    ("chmod 600 ~/.netrc", "expansion"),
    ("ls /etc/*.conf", "expansion"),
    ("ls $HOME", "expansion"),
    ("ls `id`", "expansion"),
    ("sudo ufw allow 22/tcp && sudo ufw --force enable", "access"),
    ("sudo gpasswd -d anna docker && sudo gpasswd -d ben docker", "access"),
    ("sudo iptables -P INPUT DROP", "access"),
    ("sudo nano /etc/ssh/sshd_config", "interactive"),
    ("ls 'unterminated", "quoting"),
    ('ls "a$HOME"', "expansion"),
    ("chmod 600 /etc/x/[ab].conf", "expansion"),
    ("touch /tmp/a{b,c}", "expansion"),
    ("touch /tmp/a{1..3}", "expansion"),
    ("env PATH=~/bin id", "expansion"),
    ("ls x # a comment", "shell"),
    # External review n° 2 (6 December 2026): a first word bash reads itself —
    # a builtin ("test", "[" and "echo" are bash's own, not the files on PATH),
    # an assignment, a reserved word.
    ("test -f /etc/x", "shell"),
    ("[ -f /etc/x ]", "shell"),
    ("echo a", "shell"),
    ("LANG=C stat /etc/x", "shell"),
    ("stat /a && time stat /b", "shell"),
    ("df -h /\nlsblk -f", "shell"),                       # read by shlex as one command
    ("df -h / \\\nlsblk -f", "shell"),                    # a line joined by a backslash
])
def test_what_a_shell_would_read_is_not_run_and_why_is_said(cmd, why):
    assert fixes.plan(cmd) == ([], why)


# Mint bench, 5 December 2026: the Samba fix was refused "a shell would expand
# part of it" — its $ and * stood in single quotes, where no shell expands.
SAMBA = ("sudo sed -i -E '/^[[:space:]]*([Mm][Aa][Pp] [Tt][Oo] [Gg][Uu][Ee][Ss][Tt])[[:space:]]*=/d' "
         "/etc/samba/smb.conf && sudo sed -i '/^\\[global\\]/a map to guest = never' /etc/samba/smb.conf")


@pytest.mark.parametrize("cmd, steps", [
    (SAMBA, [["sudo", "sed", "-i", "-E",
              "/^[[:space:]]*([Mm][Aa][Pp] [Tt][Oo] [Gg][Uu][Ee][Ss][Tt])[[:space:]]*=/d", "/etc/samba/smb.conf"],
             ["sudo", "sed", "-i", "/^\\[global\\]/a map to guest = never", "/etc/samba/smb.conf"]]),
    ("stat '$HOME' '*' '~'", [["stat", "$HOME", "*", "~"]]),
    ("stat \\* \\$x", [["stat", "*", "$x"]]),
    ("stat a#b c", [["stat", "a#b", "c"]]),                   # shlex read "#" as a comment: "stat a"
    ("ls [ -f /etc/x ]", [["ls", "[", "-f", "/etc/x", "]"]]),   # a lone "[" is no pattern
    ("stat 'a\nb'", [["stat", "a\nb"]]),                   # a line break in quotes is a character
    ("env LANG=C stat /etc/x", [["env", "LANG=C", "stat", "/etc/x"]]),   # an assignment past the first word
])
def test_what_quotes_keep_is_run_as_it_is_written(cmd, steps):
    assert fixes.plan(cmd) == (steps, "")


# --- --fix --apply --fix-only: a change in steps ---------------------------------------------------

def _apply(monkeypatch, capsys, cmd, results, answers, yes=False):
    ran = []
    outcome = iter(results)

    def run_cmd(argv, timeout):
        ran.append(argv)
        return next(outcome)
    monkeypatch.setattr(fixes, "_run_fix_command", run_cmd)
    monkeypatch.setattr(fixes, "_in_child", lambda: False)
    replies = iter(answers)
    monkeypatch.setattr(fixes, "safe_input", lambda prompt="": next(replies))
    f = N(nature="action", cmd=cmd, cmd_type="fix", fix_action=None, message="Lists stale", section="updates",
          key="updates.lists")
    fixes.run_fixes(N(findings=[f]), N(yes=yes, apply=True, check_only=None, fix_only=["updates.lists"]), i18n.t)
    return capsys.readouterr().out, ran


def test_a_change_in_steps_runs_one_step_after_the_other_each_asked(monkeypatch, capsys):
    out, ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable",
                      [("ok", 0, b""), ("ok", 0, b"")], ["y", "y"])
    assert ran == [["sudo", "apt", "update"], ["sudo", "apt", "list", "--upgradable"]]
    assert "Lists stale — step 1 of 2" in out and "Lists stale — step 2 of 2" in out


def test_one_fix_in_steps_is_counted_once_its_steps_said(monkeypatch, capsys):
    """Mint bench, 5 December 2026 — "2 automatic fix(es) available" over one
    fix in two steps, then "0 of 2 fix(es) applied"."""
    out, _ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable",
                       [("ok", 0, b""), ("ok", 0, b"")], ["y", "y"])
    assert "1 automatic fix(es) available" in out
    assert "1 of them in 2 steps, each asked" in out
    assert "2 of 2 command(s) applied." in out and "fix(es) applied" not in out


def test_a_step_that_fails_stops_the_ones_after_it(monkeypatch, capsys):
    out, ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable",
                      [("failed", 100, b"no network")], ["y"])
    assert ran == [["sudo", "apt", "update"]]
    assert "Not run: the step before it was not applied." in out


def test_a_step_declined_stops_the_ones_after_it(monkeypatch, capsys):
    out, ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable", [], ["n"])
    assert ran == [] and "Not run: the step before it was not applied." in out


def test_a_step_waits_for_its_own_step_before_not_another_fix_s(monkeypatch, capsys):
    """External review n° 2 (6 December 2026), then measured — a step ran when
    the command applied last read as the one before it: two fixes starting
    with the same step, the first one's applied, the second one's declined —
    and the second fix's next step ran."""
    ran = []
    outcome = iter([("ok", 0, b"")] * 4)
    monkeypatch.setattr(fixes, "_run_fix_command", lambda argv, timeout: ran.append(argv) or next(outcome))
    monkeypatch.setattr(fixes, "_in_child", lambda: False)
    replies = iter(["y", "n", "n", "y"])
    monkeypatch.setattr(fixes, "safe_input", lambda prompt="": next(replies))
    first = N(nature="action", cmd="sudo apt update && sudo apt list --upgradable", cmd_type="fix", fix_action=None,
              message="Lists stale", section="updates", key="updates.lists")
    second = N(nature="action", cmd="sudo apt update && sudo apt-get check", cmd_type="fix", fix_action=None,
               message="Packages broken", section="updates", key="updates.broken")
    fixes.run_fixes(N(findings=[first, second]),
                    N(yes=False, apply=True, check_only=None, fix_only=["updates.lists", "updates.broken"]), i18n.t)
    out = capsys.readouterr().out
    assert ran == [["sudo", "apt", "update"]]
    assert out.count("Not run: the step before it was not applied.") == 1


def test_the_same_step_twice_in_one_fix_runs_after_its_own(monkeypatch, capsys):
    out, ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt update && sudo apt list",
                      [("ok", 0, b"")], ["y", "n"])
    assert ran == [["sudo", "apt", "update"]] and "Not run: the step before it was not applied." in out


def test_under_yes_a_change_in_steps_is_not_run(monkeypatch, capsys):
    out, ran = _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable", [], [], yes=True)
    assert ran == [] and "step 1 of 2" not in out


def test_each_step_is_journaled_as_its_own_command(monkeypatch, capsys):
    started = []
    from bob import fix_journal
    real = fix_journal.start
    monkeypatch.setattr(fix_journal, "start", lambda **kw: started.append(kw["command"]) or real(**kw))
    _apply(monkeypatch, capsys, "sudo apt update && sudo apt list --upgradable",
           [("ok", 0, b""), ("ok", 0, b"")], ["y", "y"])
    assert started == ["sudo apt update", "sudo apt list --upgradable"]


# --- the audit screen: the reads -------------------------------------------------------------------

READS = [
    {"key": "suid.unexpected", "message": "An unexpected SUID file", "cmd": "stat /usr/bin/a && stat /usr/bin/b",
     "kind": "read"},
    {"key": "updates.lists", "message": "Package lists stale", "cmd": "sudo apt update && sudo apt list --upgradable",
     "kind": "steps"},
    {"key": "firewall.inactive", "message": "The firewall is off",
     "cmd": "sudo ufw allow 22/tcp && sudo ufw --force enable", "kind": "diag"},
]


@pytest.fixture
def steps_run(monkeypatch, terminal):
    """The steps the read's runner starts, each with its exit code."""
    state = {"codes": [], "ran": [], "runner": None}

    def handover(stdscr, argv, t, runner=None, wait=None):
        terminal["ran"].append(list(argv))
        if runner is not None:
            return runner(argv, check=False).returncode
        return 0
    monkeypatch.setattr("bob.tui.audit.handover", handover)

    def fake_run(argv, **kw):
        state["ran"].append(list(argv))
        return types.SimpleNamespace(returncode=state["codes"].pop(0) if state["codes"] else 0)
    monkeypatch.setattr("subprocess.run", fake_run)
    monkeypatch.setattr("bob.tui.audit._say", lambda text: None)
    return state


def test_a_read_runs_its_steps_through_sudo_shown_first_then_x_and_y(terminal, folder, steps_run):
    report(folder, "bob_2026-12-05_19-00-00.log", READS)
    scr = run(DOWN, DOWN, ENTER, DOWN, "x", "x", "y", ESC, "q")
    page = next(f for f in scr.frames if "The command, before it runs" in f)
    assert "    sudo stat /usr/bin/a" in page and "    sudo stat /usr/bin/b" in page
    assert steps_run["ran"] == [["sudo", "stat", "/usr/bin/a"], ["sudo", "stat", "/usr/bin/b"]]
    assert any("The read ended with code 0." in f for f in scr.frames)


def test_a_read_stops_at_the_first_step_that_fails(terminal, folder, steps_run):
    report(folder, "bob_2026-12-05_19-00-00.log", READS)
    steps_run["codes"] = [1]
    scr = run(DOWN, DOWN, ENTER, DOWN, "x", "x", "y", ESC, "q")
    assert steps_run["ran"] == [["sudo", "stat", "/usr/bin/a"]]
    assert any("The read stopped with code 1." in f for f in scr.frames)


def test_a_read_is_not_marked_and_a_change_in_steps_is(terminal, folder, steps_run):
    report(folder, "bob_2026-12-05_19-00-00.log", READS)
    scr = run(DOWN, DOWN, ENTER, DOWN, " ", ESC, "q")
    assert any("A read is not marked: x runs it on its own." in f for f in scr.frames)
    fixes_screen = next(f for f in scr.frames if "The fixes of" in f)
    assert "Package lists stale (in 2 steps, each asked)" in fixes_screen
    run(DOWN, DOWN, ENTER, " ", "x", "x", "y", "q")
    assert terminal["ran"][-1][5] == "--fix-only=updates.lists"


def test_what_bob_does_not_run_says_why(terminal, folder, steps_run):
    report(folder, "bob_2026-12-05_19-00-00.log", READS)
    scr = run(DOWN, DOWN, ENTER, ESC, "q")
    fixes_screen = " ".join(next(f for f in scr.frames if "The fixes of" in f).split())
    assert "The firewall is off (BOB does not run it: it can cut the access to this host" in fixes_screen
    assert "Its fixes: 1 to apply, 1 to read, 1 outside auto" in " ".join(scr.frames[0].split())


def test_a_step_is_shown_quoted_as_it_runs(terminal, folder, steps_run):
    """Mint bench, 5 December 2026 — "sudo stat /usr/local/bin/bob bench suid"
    read as three arguments; BOB passes one, and says so."""
    spaced = [dict(READS[0], cmd="stat '/usr/local/bin/bob bench suid' && stat /usr/bin/b")]
    report(folder, "bob_2026-12-05_19-00-00.log", spaced)
    scr = run(DOWN, DOWN, ENTER, "x", "x", "y", ESC, "q")
    page = next(f for f in scr.frames if "The command, before it runs" in f)
    assert "    sudo stat '/usr/local/bin/bob bench suid'" in page
    assert steps_run["ran"][0] == ["sudo", "stat", "/usr/local/bin/bob bench suid"]


def test_as_root_a_read_runs_without_sudo(terminal, folder, steps_run, monkeypatch):
    monkeypatch.setattr("bob.team.run_prefix", lambda: [])
    report(folder, "bob_2026-12-05_19-00-00.log", READS)
    run(DOWN, DOWN, ENTER, DOWN, "x", "x", "y", ESC, "q")
    assert steps_run["ran"] == [["stat", "/usr/bin/a"], ["stat", "/usr/bin/b"]]


def test_a_command_with_its_own_sudo_options_is_run_as_written():
    from bob.tui import audit
    assert audit._privileged(["sudo", "-u", "anna", "stat", "/x"], ["doas"]) == ["sudo", "-u", "anna", "stat", "/x"]
    assert audit._privileged(["sudo", "stat", "/x"], ["doas"]) == ["doas", "stat", "/x"]
    assert audit._privileged(["stat", "/x"], ["sudo"]) == ["sudo", "stat", "/x"]
    # External review (5 December 2026): the other forms of sudo and doas.
    assert audit._privileged(["sudo", "-n", "stat", "/x"], ["doas"]) == ["sudo", "-n", "stat", "/x"]
    assert audit._privileged(["doas", "-u", "anna", "stat", "/x"], []) == ["doas", "-u", "anna", "stat", "/x"]
    assert audit._privileged(["/usr/bin/sudo", "stat", "/x"], ["doas"]) == ["doas", "stat", "/x"]
    assert audit._privileged(["sudo"], []) == ["sudo"]                     # never an empty command


assert sys.version_info >= (3, 10)
