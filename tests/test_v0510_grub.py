"""v0.51.0 (asked by the user, 12 December 2026: GRUB in bob --manage-config,
"Réglages + mot de passe") — /etc/default/grub read as sh reads it (never
run), the kernel's command line beside /proc/cmdline, the superuser's
password made by grub-mkpasswd-pbkdf2 into BOB's own script, and grub.cfg
made again only when proposed and confirmed.

No host is read: the files, /etc/grub.d, /proc/cmdline and grub.cfg are the
test's own; grub-mkconfig, grub-mkpasswd-pbkdf2 and grub-script-check are
stood in for. The measurements behind the rules: GRUB 2.12 on Debian 13,
12 December 2026 (grub-mkpasswd-pbkdf2 exits 0 when the two passwords
differ; 00_header's menuentry_id_option is no menu entry; a non-executable
script of /etc/grub.d is skipped)."""

from __future__ import annotations

import os
import subprocess

import pytest

from bob import config_files as C
from bob import grub_knowledge as G
from bob.checks import grub as checks_grub
from bob.tui import grub_config as GC
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC

#: config_files' own, before the screen's fixture stands in for them.
_RELOAD = C.reload_command
_VALIDATE = C.validate
_RUN_RELOAD = C.run_reload

DEFAULT = """# GRUB settings
GRUB_DEFAULT=0
GRUB_TIMEOUT=5
GRUB_DISTRIBUTOR=`lsb_release -i -s 2> /dev/null || echo Debian`
GRUB_CMDLINE_LINUX_DEFAULT="quiet"
GRUB_CMDLINE_LINUX="init_on_alloc=1 nokaslr"
if [ -e /etc/bob-test-flag ]; then
  GRUB_SAVEDEFAULT=true
fi
"""

PROC = "BOOT_IMAGE=/vmlinuz-6.1 root=/dev/sda1 ro quiet init_on_alloc=1 audit=0\n"
DIGEST = "grub.pbkdf2.sha512.10000.ABCDEF01.23456789"


def _script(path, text, mode=0o755):
    path.write_text(text)
    path.chmod(mode)


@pytest.fixture(autouse=True)
def grub(monkeypatch, tmp_path):
    etc = tmp_path / "etc"
    default_d, grub_d = etc / "default" / "grub.d", etc / "grub.d"
    default_d.mkdir(parents=True)
    grub_d.mkdir(parents=True)
    default = etc / "default" / "grub"
    default.write_text(DEFAULT)
    (default_d / "50-cloud.cfg").write_text("GRUB_TIMEOUT_STYLE=hidden\n")
    (default_d / "README").write_text("not a .cfg\n")
    _script(grub_d / "00_header", "#!/bin/sh\nmenuentry_id_option=\"--id\"\necho set default\n")
    _script(grub_d / "10_linux", "#!/bin/sh\necho \"menuentry '$title' $menuentry_id_option {\"\n")
    _script(grub_d / "30_uefi-firmware", "#!/bin/sh\necho \"menuentry '$LABEL' --unrestricted {\"\n")
    _script(grub_d / "35_off", "#!/bin/sh\necho \"menuentry 'off' {\"\n", 0o644)
    _script(grub_d / "40_custom", "#!/bin/sh\nexec tail -n +3 $0\n# custom entries\n")
    proc = tmp_path / "cmdline"
    proc.write_text(PROC)
    mkconfig = tmp_path / "grub-mkconfig"
    mkconfig.write_text('#!/bin/sh\nfor x in ${sysconfdir}/default/grub.d/*.cfg ; do . "$x"; done\n')
    monkeypatch.setattr(G, "DEFAULT", default)
    monkeypatch.setattr(G, "DEFAULT_D", default_d)
    monkeypatch.setattr(G, "GRUB_D", grub_d)
    monkeypatch.setattr(G, "SCRIPT", grub_d / "01_bob_password")
    monkeypatch.setattr(G, "PROC_CMDLINE", proc)
    monkeypatch.setattr(G, "mkconfig", lambda: str(mkconfig))
    monkeypatch.setattr(G, "mkpasswd", lambda: "/usr/bin/grub-mkpasswd-pbkdf2")
    monkeypatch.setattr(G, "script_check", lambda: "/usr/bin/grub-script-check")
    monkeypatch.setattr(G, "active_cfg", lambda: None)
    monkeypatch.setattr(GC, "_account", lambda: "tester")
    monkeypatch.setattr(checks_grub.GrubSnapshot, "from_system", classmethod(lambda cls: cls()))
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    monkeypatch.setattr(C, "_CREATED", set())
    state = {"default": default, "default_d": default_d, "grub_d": grub_d, "mkconfig": mkconfig,
             "runs": [], "checked": [], "answer": (0, ""), "reloads": []}

    def c_run(argv, *, err_only=False, **kw):
        state["runs"].append((list(argv), kw))
        if argv[0].endswith("grub-script-check"):
            with open(argv[1], encoding="utf-8") as fh:
                state["checked"].append(fh.read())
        return state["answer"]
    monkeypatch.setattr(C, "_run", c_run)
    monkeypatch.setattr(C, "reload_command", lambda tool: (["update-grub"], ""))

    def reload(tool, command, say=None):
        state["reloads"].append(command)
        return 0, ""
    monkeypatch.setattr(C, "run_reload", reload)
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def typed(monkeypatch, *answers):
    """The text prompt answers these, in order (then raises: never a default);
    each call's keywords kept."""
    queue = list(answers)
    calls = []

    def ask(stdscr, t, actions, prompt, default="", **kw):
        calls.append((prompt, kw))
        return queue.pop(0)
    monkeypatch.setattr("bob.manage_logs._context_input", ask)
    return calls


# --------------------------------------------------------------------------
# /etc/default/grub read as sh reads it
# --------------------------------------------------------------------------

def test_a_line_inside_a_block_is_conditional_a_command_never_plain():
    lines = {ln.name: ln for ln in G.read(DEFAULT)}
    assert lines["GRUB_TIMEOUT"] == G.Line("", 3, "GRUB_TIMEOUT", "5", True, False)
    assert lines["GRUB_SAVEDEFAULT"].conditional and lines["GRUB_SAVEDEFAULT"].plain
    assert not lines["GRUB_DISTRIBUTOR"].plain and lines["GRUB_DISTRIBUTOR"].value.startswith("`lsb_release")
    assert lines["GRUB_CMDLINE_LINUX"].value == "init_on_alloc=1 nokaslr"


@pytest.mark.parametrize("rest, value, plain", [
    ('"$(cat /x)"', '"$(cat /x)"', False), ("$OTHER", "$OTHER", False), ("a b", "a b", False),
    ("`hostname`", "`hostname`", False),
    ("'$literal'", "$literal", True), ('""', "", True), ("5 # five", "5", True)])
def test_a_value_sh_would_compute_is_shown_as_written(rest, value, plain):
    (ln,) = G.read(f"GRUB_X={rest}\n")
    assert (ln.value, ln.plain) == (value, plain)


def test_a_block_opened_and_closed_on_one_line_leaves_the_rest_unconditional():
    text = 'if [ -e /x ]; then GRUB_TIMEOUT=1; fi\nGRUB_DEFAULT=2\n'
    assert [(ln.name, ln.conditional) for ln in G.read(text)] == [("GRUB_DEFAULT", False)]


def test_the_shell_lines_bob_does_not_run_are_counted():
    assert [n for n, _s in G.commands(DEFAULT)] == [7, 9]


def test_grub_d_read_after_the_main_file_where_grub_mkconfig_reads_it(grub):
    b = G.boot()
    assert b.reads_d is True and b.files == [str(grub["default"]), str(grub["default_d"] / "50-cloud.cfg")]
    assert [ln.value for ln in G.lines_of("GRUB_TIMEOUT_STYLE", b)] == ["hidden"]
    assert G.after(str(grub["default"]), "GRUB_TIMEOUT_STYLE", b)[0].path.endswith("50-cloud.cfg")


def test_grub_d_said_not_read_where_grub_mkconfig_does_not_source_it(grub):
    grub["mkconfig"].write_text("#!/bin/sh\n. ${sysconfdir}/default/grub\n")
    b = G.boot()
    assert b.reads_d is False and b.files == [str(grub["default"])]
    assert b.ignored == [str(grub["default_d"] / "50-cloud.cfg")]
    assert any("does not read /etc/default/grub.d" in text for text, _k in GC.boot_lines(t, b))


# --------------------------------------------------------------------------
# A value checked, written; the shell's lines left to e
# --------------------------------------------------------------------------

@pytest.mark.parametrize("key, value, why", [
    ("timeout", "", "empty"), ("default", "$(reboot)", "characters"), ("default", "a`b`", "characters"),
    ("default", 'x"y', "characters"), ("default", "a\nb", "characters"), ("timeout", "-2", "not_an_int"),
    ("timeout", "five", "not_an_int"), ("savedefault", "yes", "not_bool"), ("timeout_style", "fast", "not_a_choice"),
    ("cmdline_linux", "quiet;reboot", "not_params"), ("timeout", "-1", None), ("cmdline_linux", "", None),
    ("default", "saved", None), ("terminal", "serial", None)])
def test_a_value_is_checked_before_it_is_written(key, value, why):
    assert G.check_value(G.lookup(key), value) == why


def test_the_last_plain_line_is_changed_or_one_added_or_all_taken_out():
    text = "GRUB_DEFAULT=0\nGRUB_DEFAULT=1\n\n"
    assert G.generate("default", text, "saved") == 'GRUB_DEFAULT=0\nGRUB_DEFAULT="saved"\n\n'
    assert G.generate("timeout", text, "10") == "GRUB_DEFAULT=0\nGRUB_DEFAULT=1\nGRUB_TIMEOUT=10\n"
    assert G.generate("default", text, None) == "\n"
    with pytest.raises(ValueError):
        G.generate("timeout", text, "ten")


def test_a_setting_whose_last_line_is_the_shell_s_is_not_changed_by_bob():
    assert G.shell_bound("GRUB_SAVEDEFAULT", DEFAULT, False).number == 8
    with pytest.raises(ValueError):
        G.generate("savedefault", DEFAULT, "false")
    assert G.shell_bound("GRUB_TIMEOUT", DEFAULT, False) is None


def test_a_setting_with_a_shell_line_anywhere_is_not_taken_out_by_bob():
    text = "if [ -e /x ]; then\n  GRUB_TIMEOUT=0\nfi\nGRUB_TIMEOUT=5\n"
    assert G.shell_bound("GRUB_TIMEOUT", text, False) is None          # the last line wins: changed
    assert G.generate("timeout", text, "7").endswith("fi\nGRUB_TIMEOUT=7\n")
    assert G.shell_bound("GRUB_TIMEOUT", text, True).number == 2       # an empty if … fi: refused
    with pytest.raises(ValueError):
        G.generate("timeout", text, None)


def test_the_parameters_that_turn_a_protection_off():
    assert G.weakening("quiet nokaslr audit=0 init=/bin/sh audit=1".split()) == ["nokaslr", "audit=0", "init=/bin/sh"]
    p = next(p for p in G.params() if p.name == G.name_of("lockdown=none"))
    assert G.with_param("quiet lockdown=none", p, "lockdown=integrity") == "quiet lockdown=integrity"
    assert G.with_param("quiet lockdown=none", p, None) == "quiet"


# --------------------------------------------------------------------------
# The superuser
# --------------------------------------------------------------------------

def test_bob_s_script_prints_the_superuser_into_grub_cfg():
    text = G.script_text("admin", DIGEST)
    assert text.splitlines()[:2] == ["#!/bin/sh", "exec tail -n +3 $0"]
    assert G.body(text).endswith(f'set superusers="admin"\npassword_pbkdf2 admin {DIGEST}\n')
    assert G.superuser_of(text) == G.Superuser(("admin",), ("admin",))
    assert G.superuser_of(G.script_text()) == G.Superuser()
    for user, digest in (("ad min", DIGEST), ("admin", "plain-password"), ("admin", None)):
        with pytest.raises(ValueError):
            G.script_text(user, digest)


def test_the_password_goes_on_standard_input_twice_its_digest_read_from_the_words():
    calls = []

    def ok(argv, **kw):
        calls.append((argv, kw["input"]))
        return subprocess.CompletedProcess(argv, 0, f"Enter password: \nPBKDF2 hash of your password is {DIGEST}\n", "")
    assert G.hash_password("s3cret", run=ok) == DIGEST
    assert calls == [(["/usr/bin/grub-mkpasswd-pbkdf2"], "s3cret\ns3cret\n")]


def test_a_digest_not_given_is_an_error_even_on_exit_0():
    def differ(argv, **kw):
        return subprocess.CompletedProcess(argv, 0, "Enter password: \nReenter password: \n",
                                           "error: passwords don't match.\n")
    with pytest.raises(ValueError, match="passwords don't match"):
        G.hash_password("s3cret", run=differ)
    with pytest.raises(ValueError):
        G.hash_password("two\nlines", run=differ)


def test_the_scripts_that_write_entries_and_whether_they_ask_the_password(grub):
    assert G.entry_scripts() == [G.EntryScript("10_linux", False), G.EntryScript("30_uefi-firmware", True)]


# --------------------------------------------------------------------------
# config_files: the files, their checks, grub.cfg's making
# --------------------------------------------------------------------------

def test_the_files_listed_the_distribution_s_scripts_never(grub):
    got = [(f.role, f.kind, f.path.name, f.state) for f in C.files("grub")]
    assert got == [("main", "grub_default", "grub", "readable"), ("grub_d", "grub_default", "50-cloud.cfg", "readable"),
                   ("custom", "grub_script", "40_custom", "readable"), ("bob", "grub_script", "01_bob_password", "absent")]


def test_a_settings_file_is_checked_by_sh(grub):
    f = next(f for f in C.files("grub") if f.role == "main")
    assert _VALIDATE(f, b"GRUB_TIMEOUT=1\n") == (True, [])
    assert [argv[:2] for argv, _kw in grub["runs"]] == [["sh", "-n"]]


def test_a_script_is_checked_by_sh_then_what_it_prints_by_grub_script_check(grub):
    f = next(f for f in C.files("grub") if f.role == "bob")
    assert _VALIDATE(f, G.script_text("admin", DIGEST).encode())[0]
    assert [argv[0] for argv, _kw in grub["runs"]] == ["sh", "/usr/bin/grub-script-check"]
    assert grub["checked"] == [G.body(G.script_text("admin", DIGEST))]
    grub["answer"] = (1, "error: syntax error.")
    assert _VALIDATE(f, G.script_text("admin", DIGEST).encode())[0] is False


def test_the_script_without_a_superuser_is_read_by_sh_alone(grub):
    # grub-script-check refuses comments only ("contains no commands", exit 1).
    f = next(f for f in C.files("grub") if f.role == "bob")
    assert _VALIDATE(f, G.script_text().encode()) == (True, [])
    assert [argv[0] for argv, _kw in grub["runs"]] == ["sh"]


def test_grub_cfg_made_by_update_grub_or_by_grub_mkconfig_on_the_audit_s_grub_cfg(monkeypatch):
    real_exists = os.path.exists
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/sbin/update-grub" if name == "update-grub" else None)
    assert _RELOAD("grub") == (["update-grub"], "")
    monkeypatch.setattr(C.shutil, "which", lambda name: None)
    monkeypatch.setattr(C.os.path, "exists", lambda p: False if p == "/usr/sbin/update-grub" else real_exists(p))
    monkeypatch.setattr(G, "mkconfig", lambda: "/usr/sbin/grub2-mkconfig")
    monkeypatch.setattr(G, "active_cfg", lambda: "/boot/grub2/grub.cfg")
    assert _RELOAD("grub") == (["grub2-mkconfig", "-o", "/boot/grub2/grub.cfg"], "")
    monkeypatch.setattr(G, "active_cfg", lambda: None)
    assert _RELOAD("grub") == (None, "reload_grub_no_cfg")


def test_grub_cfg_s_making_is_given_time_os_prober_looks_at_every_disk(grub, monkeypatch):
    monkeypatch.setattr(C, "_in_child", lambda: False)
    monkeypatch.setattr("bob.journals.record", lambda *a, **k: None)
    assert _RUN_RELOAD("grub", ["update-grub"]) == (0, "")
    assert grub["runs"][-1] == (["update-grub"], {"timeout": 300})
    _RUN_RELOAD("kernel", ["sysctl", "--system"])
    assert grub["runs"][-1] == (["sysctl", "--system"], {})


# --------------------------------------------------------------------------
# The screens
# --------------------------------------------------------------------------

def test_grub_is_the_seventh_tool_and_opens_a_menu():
    scr = run("7", ESC, "q")
    assert "7  🥾 GRUB (/etc/default/grub, superuser)" in scr.frames[0]
    menu = flat(scr)[1]
    assert "2 ⚙ Settings — 9 settings of /etc/default/grub" in menu
    assert "3 🐧 Kernel command line — 11 hardening parameters" in menu and "4 🔑 Superuser password" in menu


def test_each_setting_with_the_line_that_gives_it(grub):
    scr = run("7", "2", ESC, ESC, "q")
    rows = next(f for f in flat(scr) if "Each setting of BOB's base" in f)
    assert "GRUB_TIMEOUT in the files 5 ←" in rows and "GRUB_TIMEOUT_STYLE in the files hidden ←" in rows
    laid = " ".join(" ".join(text.split()) for text, _k in GC.settings_rows(t, G.boot())[0])
    assert f"GRUB_TIMEOUT in the files 5 ← {grub['default']}:3" in laid
    assert f"GRUB_TIMEOUT_STYLE in the files hidden ← {grub['default_d']}/50-cloud.cfg:1" in laid
    assert "GRUB_SAVEDEFAULT in the files true (only when its condition holds)" in rows
    assert "GRUB_TERMINAL in the files absent: GRUB's own default" in rows
    assert "2 shell line(s) BOB does not run" in rows


def test_a_setting_s_panel_says_which_line_wins(grub):
    (grub["default_d"] / "60-more.cfg").write_text("GRUB_TIMEOUT=2\n")
    scr = run("7", "2", DOWN, ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "GRUB's manual" in f)
    assert f"without effect: {grub['default_d']}/60-more.cfg:1 sets it after" in panel
    assert "the last to set it: gives the value" in panel


def test_the_assisted_edit_writes_then_proposes_grub_cfg_s_making(grub, monkeypatch):
    typed(monkeypatch, "10")
    # a: the form; GRUB_TIMEOUT is its second field: 10, w, y, then y to make grub.cfg.
    scr = run("7", "2", "a", DOWN, ENTER, "w", "y", "y", ESC, ESC, "q")
    assert grub["default"].read_text() == DEFAULT.replace("GRUB_TIMEOUT=5", "GRUB_TIMEOUT=10")
    assert seen(scr, "Make grub.cfg again now: update-grub?") and not seen(scr, "Reload now")
    assert grub["reloads"] == [["update-grub"]]
    assert seen(scr, "Read after this file, so their lines win:") and seen(scr, "50-cloud.cfg.")


def test_the_screen_says_the_change_takes_effect_only_after_a_reboot(grub, monkeypatch):
    # v0.56.0 (B-113): update-grub remakes grub.cfg now, but the running kernel
    # keeps its boot menu and command line until the next boot — propose_reload
    # surfaces config_files.reboot_note so every screen says so uniformly.
    typed(monkeypatch, "10")
    scr = run("7", "2", "a", DOWN, ENTER, "w", "y", "y", ESC, ESC, "q")
    assert grub["reloads"] == [["update-grub"]]
    assert seen(scr, "reboot for this to take effect")


def test_a_line_inside_a_block_is_left_to_e(grub, monkeypatch):
    # GRUB_SAVEDEFAULT is the fourth field; its only line is inside if … fi.
    scr = run("7", "2", "a", DOWN, DOWN, DOWN, ENTER, "d", ESC, ESC, ESC, "q")
    assert seen(scr, "GRUB_SAVEDEFAULT is set by the shell, or inside a block, at")
    assert grub["default"].read_text() == DEFAULT


def test_the_command_line_beside_the_running_kernel_s(grub):
    scr = run("7", "3", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "The kernel's command line as the files write it" in f)
    assert "The files turn a protection off: nokaslr" in page
    assert "The running kernel was booted with a protection off: audit=0" in page
    assert "init_on_alloc in the files init_on_alloc=1 (LINUX) · running kernel init_on_alloc=1" in page
    assert "audit in the files — · running kernel audit=0" in page


def test_a_takes_a_parameter_out_or_adds_it_to_grub_cmdline_linux(grub):
    run("7", "3", "a", "y", "n", ESC, ESC, "q")                       # init_on_alloc: out
    assert 'GRUB_CMDLINE_LINUX="nokaslr"\n' in grub["default"].read_text()
    run("7", "3", DOWN, "a", "y", "n", ESC, ESC, "q")                 # init_on_free: in
    assert 'GRUB_CMDLINE_LINUX="nokaslr init_on_free=1"\n' in grub["default"].read_text()


def test_the_command_line_edited_in_the_file_whose_line_wins(grub):
    later = grub["default_d"] / "50-cloud.cfg"
    later.write_text('GRUB_CMDLINE_LINUX="console=ttyS0"\n')
    run("7", "3", DOWN, "a", "y", "n", ESC, ESC, "q")
    assert later.read_text() == 'GRUB_CMDLINE_LINUX="console=ttyS0 init_on_free=1"\n'
    assert grub["default"].read_text() == DEFAULT


def test_the_password_typed_twice_masked_then_bob_s_script_root_s_alone(grub, monkeypatch):
    calls = typed(monkeypatch, "admin", "s3cret", "s3cret")
    monkeypatch.setattr(G, "hash_password", lambda pw: DIGEST if pw == "s3cret" else "")
    scr = run("7", "4", "a", "y", "y", ESC, ESC, "q")
    script = grub["grub_d"] / "01_bob_password"
    assert script.read_text() == G.script_text("admin", DIGEST)
    assert script.stat().st_mode & 0o777 == 0o700
    assert [kw for _p, kw in calls] == [{}, {"masked": True}, {"masked": True}]
    assert seen(scr, "these scripts' entries ask the password at every boot (no --unrestricted): 10_linux")
    assert grub["reloads"] == [["update-grub"]]
    assert seen(scr, "superuser admin, with a password.")


def test_two_passwords_that_differ_write_nothing(grub, monkeypatch):
    typed(monkeypatch, "admin", "s3cret", "other")
    monkeypatch.setattr(G, "hash_password", lambda pw: pytest.fail("no digest for differing passwords"))
    scr = run("7", "4", "a", ESC, ESC, "q")
    assert seen(scr, "The two passwords differ: nothing written.")
    assert not (grub["grub_d"] / "01_bob_password").exists()


def test_the_password_screen_says_each_entry_script(grub):
    scr = run("7", "4", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "A GRUB superuser" in f)
    assert "10_linux: its entries carry no --unrestricted" in page
    assert "30_uefi-firmware: its entries carry --unrestricted" in page
    assert "00_header" not in page and "35_off" not in page


def test_a_password_drawn_as_dots():
    drawn = []

    class Scr:
        keys = ["p", "w", "\n"]

        def move(self, *a):
            pass

        def clrtoeol(self):
            pass

        def refresh(self):
            pass

        def addstr(self, row, col, text, attr=0):
            drawn.append(text)

        def get_wch(self):
            return self.keys.pop(0)
    from bob import manage_logs as ml
    assert ml._curses_input(Scr(), 0, 80, "Password", masked=True) == "pw"
    assert drawn[-1].startswith("  Password: ••_") and "pw" not in "".join(drawn)


def test_i_in_the_settings_file_opens_the_setting_of_the_line(grub):
    scr = run("7", "1", ENTER, "i", ENTER, ESC, ESC, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "GRUB's manual" in f)
    assert f"▶ {grub['default']}:2 GRUB_DEFAULT=0" in panel


def test_grub_cfg_older_than_the_files_is_said(grub, monkeypatch, tmp_path):
    cfg = tmp_path / "grub.cfg"
    cfg.write_text("")
    os.utime(cfg, (1, 1))
    monkeypatch.setattr(G, "active_cfg", lambda: str(cfg))
    lines = GC.boot_lines(t, G.boot())
    assert any(f"{cfg} is older than {grub['default']}" in text for text, _k in lines)


def test_bob_s_script_unexecutable_is_said(grub, monkeypatch):
    _script(grub["grub_d"] / "01_bob_password", G.script_text("admin", DIGEST), 0o600)
    text = " ".join(x for x, _k in GC.password_lines(t))
    assert "superuser admin" in text and "not executable: grub-mkconfig skips it" in text


def test_bob_s_script_root_s_alone_is_executable_for_grub_mkconfig_whoever_reads_it(grub, monkeypatch):
    _script(grub["grub_d"] / "01_bob_password", G.script_text("admin", DIGEST), 0o700)
    _script(grub["grub_d"] / "45_mine", "#!/bin/sh\necho \"menuentry 'mine' {\"\n", 0o700)
    monkeypatch.setattr(os, "access", lambda *a, **k: False)     # the calling account, not root
    text = " ".join(x for x, _k in GC.password_lines(t))
    assert "superuser admin" in text and "not executable" not in text
    assert G.EntryScript("45_mine", False) in G.entry_scripts()


def test_grub_cfg_unread_is_said_not_taken_for_no_password(monkeypatch):
    monkeypatch.setattr(checks_grub.GrubSnapshot, "from_system",
                        classmethod(lambda cls: cls(cfg_path="/boot/grub/grub.cfg", readable=False)))
    text = " ".join(x for x, _k in GC.password_lines(t))
    assert "/boot/grub/grub.cfg: not readable as tester" in text and "holds no superuser" not in text


