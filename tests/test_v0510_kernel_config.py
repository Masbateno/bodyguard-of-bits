"""v0.51.0 (asked by the user, 12 December 2026: "la gestion des noyaux avec
les fichiers de configuration en plus") — the kernel in bob --manage-config:
its settings (sysctl) beside the value in /proc/sys and the files applied
at boot in systemd-sysctl's order, its modules beside their state, and the
assisted edits of BOB's two files.

No host is read: /proc/sys, the sysctl.d and modprobe.d folders, the
modules loaded and built in are the test's own; modprobe is stood in for.
The measurements behind the rules: systemd 257 (a line without "=" is "not
an assignment", exit 1) and kmod 34.2 ("ignoring bad line", exit 0), both
on Debian 13, 12 December 2026."""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import modprobe_knowledge as MK
from bob import sysctl_knowledge as SK
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _Screen, keys

#: config_files' own, before the screen's fixture stands in for it.
_RELOAD = C.reload_command

#: What /proc/sys holds in these tests.
PROC = {"kernel/kptr_restrict": "1", "kernel/dmesg_restrict": "0", "net/ipv4/ip_forward": "1",
        "fs/protected_fifos": "1"}


@pytest.fixture(autouse=True)
def host(monkeypatch, tmp_path):
    etc, lib = tmp_path / "etc" / "sysctl.d", tmp_path / "usr" / "lib" / "sysctl.d"
    mod_etc, mod_lib = tmp_path / "etc" / "modprobe.d", tmp_path / "usr" / "lib" / "modprobe.d"
    for d in (etc, lib, mod_etc, mod_lib):
        d.mkdir(parents=True)
    (lib / "50-default.conf").write_text("kernel.kptr_restrict = 1\nfs.protected_* = 1\n")
    (etc / "10-local.conf").write_text("# local\nkernel.dmesg_restrict = 1\n-net.ipv4.ip_forward=1\n")
    (mod_lib / "blacklist.conf").write_text("blacklist dccp\n")
    monkeypatch.setattr(SK, "_dirs", lambda: (str(etc), str(lib)))
    monkeypatch.setattr(SK, "SYSCTL_CONF", tmp_path / "etc" / "sysctl.conf")
    proc = dict(PROC)

    def proc_read(path):
        rel = str(path).split("/proc/sys/", 1)[1]
        if rel not in proc:
            raise FileNotFoundError(rel)
        return proc[rel] + "\n"
    monkeypatch.setattr(SK, "_proc_read", proc_read)
    monkeypatch.setattr(MK, "_DIRS", (str(mod_etc), str(mod_lib)))
    modules = tmp_path / "proc_modules"
    modules.write_text("sctp 409600 2 - Live 0x0\nusb_storage 86016 1 uas, Live 0x0\n")
    monkeypatch.setattr(MK, "_PROC_MODULES", modules)
    monkeypatch.setattr(MK, "_release", lambda: "6.1.0-test")
    real_read = MK._read_text

    def mod_read(path):
        if path.endswith("modules.builtin"):
            return "kernel/fs/udf/udf.ko\n"
        return real_read(path)
    monkeypatch.setattr(MK, "_read_text", mod_read)
    monkeypatch.setattr(C, "_SYSCTL_CONF_MAIN", tmp_path / "etc" / "sysctl.conf")
    monkeypatch.setattr(C, "_SYSCTL_D", etc)
    monkeypatch.setattr(C, "_MODPROBE_D", mod_etc)
    monkeypatch.setattr(C, "_modprobe", lambda: "/usr/sbin/modprobe")
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    monkeypatch.setattr(C, "_CREATED", set())
    state = {"etc": etc, "lib": lib, "mod_etc": mod_etc, "proc": proc, "modprobe": (0, ""), "runs": []}

    def c_run(argv, *, err_only=False):
        state["runs"].append(list(argv))
        return state["modprobe"]
    monkeypatch.setattr(C, "_run", c_run)
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def bob_sysctl(host):
    return host["etc"] / "99-hardening.conf"


# --------------------------------------------------------------------------
# The engines
# --------------------------------------------------------------------------

def test_the_boot_files_in_systemd_sysctl_s_order_the_last_line_wins(host):
    (host["etc"] / "50-default.conf").write_text("kernel.kptr_restrict = 2\n")     # masks /usr/lib's
    b = SK.boot()
    assert [p.rsplit("/", 2)[-2:] for p in b.files] == [["sysctl.d", "10-local.conf"], ["sysctl.d", "50-default.conf"]]
    assert str(host["lib"]) not in " ".join(b.files)
    s = SK.lookup("kernel.kptr_restrict")
    assert [ln.value for ln in SK.lines_of(s, b)] == ["2"]
    assert SK.lookup("net/ipv4/ip_forward").key == "ip_forward"
    assert [ln.quiet for ln in SK.lines_of(SK.lookup("ip_forward"), b)] == [True]


def test_a_pattern_line_is_shown_never_weighed(host):
    b = SK.boot()
    s = SK.lookup("fs.protected_fifos")
    assert SK.lines_of(s, b) == [] and [ln.name for ln in SK.patterns_of(s, b)] == ["fs.protected_*"]


def test_the_value_now_absent_or_unreadable(host):
    assert SK.measure(SK.lookup("kernel.kptr_restrict")) == SK.Now("value", "1")
    assert SK.measure(SK.lookup("kernel.yama.ptrace_scope")).state == "absent"


@pytest.mark.parametrize("line", ["not an assignment", " = 3", "-  = 1"])
def test_a_line_systemd_sysctl_skips_is_refused(line):
    assert SK.bad_lines(f"kernel.dmesg_restrict = 1\n{line}\n") == [(2, line)]


def test_comments_and_blank_lines_are_no_fault():
    assert SK.bad_lines("# a\n; b\n\nkernel.dmesg_restrict=1\n-net.ipv4.ip_forward = 0\n") == []


def test_bob_s_file_changed_on_its_line_or_added_at_its_end():
    s = SK.lookup("kernel.dmesg_restrict")
    text = "# BOB\nkernel.dmesg_restrict = 0\nkernel.kptr_restrict = 2\n"
    assert SK.generate(s, text, "1") == "# BOB\nkernel.dmesg_restrict = 1\nkernel.kptr_restrict = 2\n"
    assert SK.generate(SK.lookup("ip_forward"), "a = 1\n\n", "0") == "a = 1\nnet.ipv4.ip_forward = 0\n"
    assert SK.generate(s, text, None) == "# BOB\nkernel.kptr_restrict = 2\n"
    with pytest.raises(ValueError):
        SK.generate(s, text, "7")


def test_values_checked():
    assert SK.check_value(SK.lookup("kernel.dmesg_restrict"), "2") == "not_a_choice"
    assert SK.check_value(SK.lookup("kernel.perf_event_paranoid"), "-1") is None
    assert SK.check_value(SK.lookup("kernel.perf_event_paranoid"), "x") == "not_an_int"
    assert SK.check_value(SK.lookup("kernel.perf_event_paranoid"), "1 # c") == "characters"


def test_modules_kept_out_loaded_built_in(host):
    (host["mod_etc"] / "cis.conf").write_text("install cramfs /bin/false\nblacklist hfs\noptions x y\n")
    st = MK.state()
    assert MK.kept("cramfs", st) == "install" and MK.kept("hfs", st) == "blacklist"
    assert MK.kept("dccp", st) == "blacklist" and MK.kept("tipc", st) == ""
    assert "sctp" in st.loaded and "usb_storage" in st.loaded and st.builtin == {"udf"}


def test_bob_s_modprobe_file_gets_both_lines_and_loses_them():
    text = MK.generate("# BOB\n", "usb-storage", keep_out=True)
    assert text == "# BOB\nblacklist usb_storage\ninstall usb_storage /bin/false\n"
    assert MK.generate(text, "usb_storage", keep_out=False) == "# BOB\n"


def test_the_kernel_s_files_bob_s_listed_even_absent(host):
    (host["mod_etc"] / "cis.conf").write_text("blacklist hfs\n")
    found = C.files("kernel")
    roles = [(f.path.name, f.role, f.kind, f.state) for f in found]
    assert ("10-local.conf", "sysctl_d", "sysctl", "readable") in roles
    assert ("99-hardening.conf", "bob", "sysctl", "absent") in roles
    assert ("cis.conf", "modprobe_d", "modprobe", "readable") in roles
    assert ("bob-blacklist.conf", "bob", "modprobe", "absent") in roles
    assert [g for g, _fs in C.grouped(found)] == ["kernel_sysctl", "kernel_modprobe"]


def test_a_sysctl_text_is_checked_by_bob_a_modprobe_text_by_modprobe(host):
    f = next(f for f in C.files("kernel") if f.role == "sysctl_d")
    ok, said = C.validate(f, b"kernel.dmesg_restrict = 1\nnonsense\n")
    assert not ok and "2: not an assignment: nonsense" in said[0] and host["runs"] == []
    assert C.validate(f, b"kernel.dmesg_restrict = 1\n") == (True, [])
    m = next(f for f in C.files("kernel") if f.kind == "modprobe")
    host["modprobe"] = (0, "libkmod: ERROR: kmod_config_parse: X line 2: ignoring bad line starting with 'frob'")
    ok, _said = C.validate(m, b"blacklist hfs\nfrob x\n")
    assert not ok and host["runs"][-1][:2] == ["/usr/sbin/modprobe", "-C"] and host["runs"][-1][-1] == "-c"
    host["modprobe"] = (0, "")
    assert C.validate(m, b"blacklist hfs\n")[0]


def test_sysctl_files_applied_by_sysctl_system_modprobe_s_never_reloaded(host):
    f = next(f for f in C.files("kernel") if f.kind == "sysctl")
    m = next(f for f in C.files("kernel") if f.kind == "modprobe")
    assert C.reload_for(f) == C.reload_command("kernel") and _RELOAD("kernel") == (["sysctl", "--system"], "")
    assert C.reload_for(m) == (None, "reload_modprobe")


def test_a_modprobe_change_may_need_an_initramfs_rebuild_and_a_reboot(host):
    # v0.56.0 (B-113, from the 19 December 2026 security review) — a modprobe.d
    # option may already be built into the initramfs: reloading the module is
    # not enough, so propose_reload surfaces the uniform initramfs/reboot
    # marker. sysctl --system makes its own change live: no marker.
    f = next(f for f in C.files("kernel") if f.kind == "sysctl")
    m = next(f for f in C.files("kernel") if f.kind == "modprobe")
    assert C.reboot_note(m) == "takes_effect_initramfs"
    assert C.reboot_note(f) == ""


# --------------------------------------------------------------------------
# The screens
# --------------------------------------------------------------------------

def test_the_kernel_is_the_sixth_tool_and_opens_a_menu():
    scr = run("6", ESC, "q")
    assert "6  🐧 Kernel (sysctl, modules)" in scr.frames[0]
    menu = flat(scr)[1]
    assert "2 ⚙ Settings (sysctl)" in menu and "3 🧩 Modules" in menu and "4 🐧 Kernels installed" in menu


def test_each_setting_now_and_at_boot_with_its_line(host):
    scr = run("6", "2", ESC, ESC, "q")
    rows = next(f for f in flat(scr) if "Each setting the audit reads" in f)
    assert "kernel.dmesg_restrict now: 0 · at boot: 1 ←" in rows and "10-local.conf:2" in rows
    assert "kernel.kptr_restrict now: 1 · at boot: 1 ←" in rows and "50-default.conf:1" in rows
    assert "kernel.yama.ptrace_scope now: absent from this kernel · at boot: no file" in rows
    assert "/etc/sysctl.conf is not linked" not in rows        # none here


def test_a_setting_s_panel_says_the_drift_since_boot():
    # kernel.dmesg_restrict is the fourth row.
    scr = run("6", "2", DOWN, DOWN, DOWN, ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "the kernel's documentation (admin-guide/sysctl)" in f)
    assert "kernel.dmesg_restrict — Kernel" in panel
    assert "Now 0, at boot 1: set since the boot (sysctl -w) — the next boot gives 1." in panel


def test_the_assisted_edit_writes_bob_s_file_then_proposes_sysctl_system(host, monkeypatch):
    applied = []
    monkeypatch.setattr(C, "reload_command", lambda tool: (["sysctl", "--system"], ""))

    def apply(tool, command, say=None):
        applied.append(command)
        host["proc"]["kernel/dmesg_restrict"] = "1"
        return 0, ""
    monkeypatch.setattr(C, "run_reload", apply)
    # a: the form; kernel.dmesg_restrict is its fourth field: 1 (the second value), w, y, y, then the result.
    scr = run("6", "2", "a", DOWN, DOWN, DOWN, ENTER, DOWN, ENTER, "w", "y", "y", ESC, ESC, ESC, "q")
    assert bob_sysctl(host).read_text() == "kernel.dmesg_restrict = 1\n"
    assert applied == [["sysctl", "--system"]]
    assert seen(scr, "Apply now: sysctl --system?") and not seen(scr, "Reload now")
    after = next(f for f in flat(scr) if "Measured again" in f)
    assert "kernel.dmesg_restrict: asked 1 — now 1, at boot 1" in after


def test_the_edit_jump_opens_the_sysctl_form_on_the_named_setting(host):
    # v0.59.0 (B-124 lot 4) — reached from an audit finding, the form opens
    # with the cursor on the setting: Enter edits that one. kernel.dmesg_restrict
    # (a choice, row 4) stands in for any non-first setting; row 1 is
    # kernel.randomize_va_space.
    from bob.tui import kernel_config as KC
    bob_sysctl(host).write_text("kernel.dmesg_restrict = 1\n")
    f = next(g for g in C.files("kernel") if g.role == "bob" and g.kind == "sysctl")
    scr = _Screen(keys(ENTER, ESC, ESC))        # Enter the positioned row, Esc the picker, Esc the form
    KC.sysctl_assist(scr, _Curses, t, False, f, f.path.read_text(), start="dmesg_restrict")
    assert seen(scr, "kernel.dmesg_restrict: the values it takes")


def test_the_sysctl_form_without_a_start_opens_on_the_first_setting(host):
    from bob.tui import kernel_config as KC
    bob_sysctl(host).write_text("kernel.dmesg_restrict = 1\n")
    f = next(g for g in C.files("kernel") if g.role == "bob" and g.kind == "sysctl")
    scr = _Screen(keys(ENTER, ESC, ESC))
    KC.sysctl_assist(scr, _Curses, t, False, f, f.path.read_text())
    assert not seen(scr, "kernel.dmesg_restrict: the values it takes")


def test_a_later_file_that_sets_it_again_is_said(host, monkeypatch):
    (host["etc"] / "99-zz.conf").write_text("kernel.dmesg_restrict = 0\n")
    monkeypatch.setattr(C, "run_reload", lambda tool, command, say=None: (0, ""))
    scr = run("6", "2", "a", DOWN, DOWN, DOWN, ENTER, DOWN, ENTER, "w", "y", "n", ESC, ESC, ESC, "q")
    assert seen(scr, f"Applied after it at boot: {host['etc']}/99-zz.conf — a line of theirs wins.")
    assert seen(scr, f"at boot, {host['etc']}/99-zz.conf:1 gives another value")


# /etc/sysctl.conf (the external review of 12 December 2026, kept and
# explained by the user's choice): sysctl --system reads it last, after
# BOB's file; systemd-sysctl only through a link in a sysctl.d folder —
# measured with procps 4.0.4 and systemd 257 on Debian 13.

#: The assisted edit of kernel.dmesg_restrict to 1, written and applied.
_DMESG_TO_1 = ("6", "2", "a", DOWN, DOWN, DOWN, ENTER, DOWN, ENTER, "w", "y", "y", ESC, ESC, ESC, "q")


def _applied(monkeypatch):
    monkeypatch.setattr(C, "run_reload", lambda tool, command, say=None: (0, ""))


def _review_and_result(scr, text):
    """(said in the review, said in « Measured again »)."""
    frames = flat(scr)
    return (any(text in f and "Measured again" not in f and "Apply now" not in f for f in frames),
            any(text in f and "Measured again" in f for f in frames))


def test_sysctl_conf_not_linked_said_before_the_write_and_after(host, monkeypatch):
    (host["etc"].parent / "sysctl.conf").write_text("# local\nkernel.dmesg_restrict = 0\n")
    _applied(monkeypatch)
    scr = run(*_DMESG_TO_1)
    for said in ("sysctl.conf:2 sets kernel.dmesg_restrict = 0.",
                 "sysctl --system reads /etc/sysctl.conf last, after BOB's file: that value holds once applied.",
                 "The boot does not read it (no link in a sysctl.d folder): BOB's value holds at boot."):
        assert _review_and_result(scr, said) == (True, True), said
    assert not seen(scr, "The boot reads /etc/sysctl.conf at its link's place")
    # 0 now is sysctl.conf's value, not a value still to apply.
    assert not seen(scr, "not in the kernel yet")


def test_a_value_still_to_apply_is_said(host, monkeypatch):
    _applied(monkeypatch)
    scr = run(*_DMESG_TO_1)
    assert _review_and_result(scr, "not in the kernel yet: applied by sysctl --system")[1]


def test_sysctl_conf_linked_in_sysctl_d_said_so(host, monkeypatch):
    (host["etc"].parent / "sysctl.conf").write_text("kernel.dmesg_restrict = 0\n")
    (host["etc"] / "99-sysctl.conf").symlink_to("../sysctl.conf")
    _applied(monkeypatch)
    scr = run(*_DMESG_TO_1)
    said = "The boot reads /etc/sysctl.conf at its link's place in sysctl.d; sysctl --system reads it there and again last"
    assert _review_and_result(scr, said) == (True, True)
    assert not seen(scr, "The boot does not read it")


def test_sysctl_conf_with_the_same_value_or_another_key_says_nothing(host, monkeypatch):
    (host["etc"].parent / "sysctl.conf").write_text("kernel.dmesg_restrict = 1\nkernel.kptr_restrict = 0\n")
    _applied(monkeypatch)
    scr = run(*_DMESG_TO_1)
    assert not seen(scr, "sysctl --system reads /etc/sysctl.conf last")


def test_sysctl_conf_unread_is_said(host, monkeypatch):
    (host["etc"].parent / "sysctl.conf").write_text("kernel.dmesg_restrict = 0\n")
    real = SK._read_text

    def refused(path):
        if path == str(SK.SYSCTL_CONF):
            raise PermissionError(13, "Permission denied", path)
        return real(path)
    monkeypatch.setattr(SK, "_read_text", refused)
    _applied(monkeypatch)
    scr = run(*_DMESG_TO_1)
    assert _review_and_result(scr, "could not be read: whether it sets these values is not known") == (True, True)


def test_conf_lines_absent_unread_and_found(host, monkeypatch):
    s = SK.lookup("kernel.dmesg_restrict")
    assert SK.conf_lines(s) == []
    (host["etc"].parent / "sysctl.conf").write_text("kernel.dmesg_restrict=0\n# kernel.dmesg_restrict = 2\n")
    assert [(ln.number, ln.value) for ln in SK.conf_lines(s)] == [(1, "0")]
    monkeypatch.setattr(SK, "_read_text", lambda path: (_ for _ in ()).throw(PermissionError(13, "denied")))
    assert SK.conf_lines(s) is None


def test_modules_their_state_and_what_keeps_them_out():
    scr = run("6", "3", ESC, ESC, "q")
    rows = next(f for f in flat(scr) if "Each module the audit advises" in f)
    assert "udf now: built into the kernel · kept out: no" in rows
    assert "sctp now: loaded · kept out: no" in rows
    assert "dccp now: not loaded · kept out: by its aliases only" in rows


def test_a_keeps_a_module_out_in_bob_s_file(host):
    # cramfs is the first row: a, then the review, y.
    run("6", "3", "a", "y", ESC, ESC, "q")
    assert (host["mod_etc"] / "bob-blacklist.conf").read_text() == "blacklist cramfs\ninstall cramfs /bin/false\n"
    assert host["runs"][-1][:2] == ["/usr/sbin/modprobe", "-C"]
    run("6", "3", "a", "y", ESC, ESC, "q")
    assert (host["mod_etc"] / "bob-blacklist.conf").read_text() == ""


def test_what_a_modprobe_d_line_does_not_reach_is_said(host):
    # The external review of 12 December 2026: insmod and --ignore-install
    # pass a modprobe.d line; mkinitramfs (initramfs-tools 0.148.4, Debian 13)
    # copies /etc/modprobe.d/*.conf into the image, which BOB does not remake.
    scr = run("6", "3", "a", ESC, ESC, ESC, "q")                       # cramfs: the review, not written
    assert seen(scr, "An initramfs keeps its own copy of modprobe.d (mkinitramfs, from initramfs-tools, copies it): "
                     "BOB does not make it again — update-initramfs -u does.")
    assert not (host["mod_etc"] / "bob-blacklist.conf").exists()
    scr = run("6", "3", ENTER, ESC, ESC, ESC, "q")                     # cramfs's panel
    assert seen(scr, "Neither stops insmod, nor modprobe --ignore-install.")


def test_a_module_s_panel_built_in_said():
    scr = run("6", "3", *([DOWN] * 5), ENTER, ESC, ESC, ESC, "q")      # udf
    assert seen(scr, "Built into this kernel: no modprobe.d line stops it.")


def test_i_in_a_sysctl_file_opens_the_setting_of_the_line(host):
    # The files: 10-local.conf is the first; i, its line 2.
    scr = run("6", "1", ENTER, "i", ENTER, ESC, ESC, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "admin-guide/sysctl" in f)
    assert f"▶ {host['etc']}/10-local.conf:2 kernel.dmesg_restrict = 1" in panel
