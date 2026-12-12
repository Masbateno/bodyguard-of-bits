"""v0.45.0 (B-048) — the screens of bob --manage-config, key by key.

A fake screen that RAISES a BaseException when its keys run out (a fake screen
answering a default key looped forever on 20 November 2026). The editor is a
real program — a script — run by the very code the screen runs; the tools that
check a copy are replaced (bob/config_files.py's ``_run``).
"""

from __future__ import annotations

import sys

import pytest

from bob import config_files as C
from bob import i18n
from bob import journals as J
from bob.tui import config as screen
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, _Curses, _KeysRanOut, _Screen, keys


class _EditCurses(_Curses):
    @staticmethod
    def def_prog_mode():
        pass

    @staticmethod
    def endwin():
        pass

    @staticmethod
    def reset_prog_mode():
        pass


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _EditCurses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "safe_path", lambda p: True)
    monkeypatch.setattr(C, "available", lambda tool: None)
    monkeypatch.setattr(C, "findings", lambda tool, t: [])
    monkeypatch.setattr(C, "reload_command", lambda tool: (None, "reload_unknown"))
    monkeypatch.delenv("SUDO_USER", raising=False)
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "home")
    (tmp_path / "home").mkdir()
    etc = tmp_path / "etc"
    (etc / "ssh" / "sshd_config.d").mkdir(parents=True)
    monkeypatch.setattr(C, "_SSH_DIR", etc / "ssh")
    monkeypatch.setattr(C, "_SSHD_CONFIG", etc / "ssh" / "sshd_config")
    monkeypatch.setattr(C, "_SSH_CONFIG", etc / "ssh" / "ssh_config")
    monkeypatch.setattr(C, "_SSH_KNOWN_HOSTS", etc / "ssh" / "ssh_known_hosts")
    monkeypatch.setattr(C, "_checker", lambda kind: None)
    (etc / "ssh" / "sshd_config").write_text("Port 22\nInclude sshd_config.d/*.conf\n")
    (etc / "ssh" / "sshd_config.d" / "50-x.conf").write_text("X11Forwarding no\n")
    yield
    i18n.init(before)


def t(key, **kw):
    return i18n.t(key, **kw)


@pytest.fixture
def ran(monkeypatch):
    state = {"answer": (0, "")}
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: state["answer"])
    return state


@pytest.fixture
def editor(monkeypatch, tmp_path):
    """$EDITOR: a script writing *text* into the file it is given."""
    def _set(text: str):
        script = tmp_path / "fake-editor"
        script.write_text(f"#!/bin/sh\nprintf '%b' {text!r} > \"$1\"\n")
        script.chmod(0o755)
        monkeypatch.setenv("EDITOR", str(script))
        monkeypatch.delenv("VISUAL", raising=False)
    return _set


def run(*items):
    scr = _Screen(keys(*items))
    assert screen.run(scr, None, t) == 0
    return scr


def sshd():
    return C._SSHD_CONFIG


def test_the_landing_screen_lists_the_four_tools_and_the_copies():
    scr = run("q")
    shown = scr.frames[0]
    for label in ("1  🔑 SSH (server and client)", "2  🐚 Bash (startup files)",
                  "3  📦 APT (sources, preferences, configuration)", "4  🗂 Samba (smb.conf)"):
        assert label in shown
    assert "Copies of the files edited: 5 per file" in shown and "c copies" in shown and "h help" in shown
    assert "F2-F8 ^G screens" in shown


def test_a_tool_lists_its_files_include_followed():
    scr = run("1", "1", ESC, ESC, "q")      # v0.47.0: ssh opens a menu, 1 its files
    shown = scr.frames[2]
    assert str(sshd()) in shown and "main file" in shown and "50-x.conf" in shown and "included" in shown
    assert "e edit file" in shown and "c copies" in shown and "p tool's path" in shown          # B-075
    assert "n add file" in shown and "d remove file" in shown
    assert "sshd -t for the server, ssh -G for the client" in " ".join(shown.split())


def test_e_edits_checks_writes_and_keeps_the_former_text(ran, editor):
    editor("Port 2222\n")
    scr = run("1", "1", "e", ESC, ESC, "q")
    assert sshd().read_text() == "Port 2222\n"
    assert any(f"{sshd()} written, checked first. Its former text is kept (c)." in f for f in scr.frames)
    assert [e.data["op"] for e in J.load("admin").events if e.kind == "config_file"] == ["edit"]


def test_a_refused_text_is_said_and_never_written(ran, editor):
    editor("Bogus yes\n")
    ran["answer"] = (255, "line 1: Bad configuration option: Bogus")
    scr = run("1", "1", "e", "n", ESC, ESC, "q")
    assert sshd().read_text() == "Port 22\nInclude sshd_config.d/*.conf\n"
    assert any("The tool refuses the new" in f and "Bad configuration option: Bogus" in f for f in scr.frames)
    assert any("Edit your text again?" in f for f in scr.frames)
    assert any(f"{sshd()} not written: nothing was changed." in f for f in scr.frames)


def test_sshd_stopped_says_why_every_text_is_refused(ran, editor):
    # v0.48.0 — measured on Ubuntu 26.04 (5 December 2026): ssh.service stopped
    # behind ssh.socket, /run/sshd absent, sshd -t refused every text with a
    # line of its own few would read.
    editor("Port 2222\n")
    ran["answer"] = (255, "Missing privilege separation directory: /run/sshd")
    scr = run("1", "1", "e", "n", ESC, ESC, "q")
    refusal = next(f for f in scr.frames if "Missing privilege separation directory" in f)
    joined = " ".join(refusal.split())
    assert "sshd is not running: the folder it needs, /run/sshd, does not exist yet" in joined
    assert "BOB does not create it: the service manager does." in joined
    assert sshd().read_text() == "Port 22\nInclude sshd_config.d/*.conf\n"


@pytest.mark.parametrize("tool, line, said", [
    ("ssh", "Missing privilege separation directory: /run/sshd", "/run/sshd, does not exist yet"),
    ("ssh", "Missing privilege separation directory: /var/empty", "/var/empty, does not exist yet"),
    ("ssh", "line 1: Bad configuration option: Bogus", ""),
    ("samba", "Missing privilege separation directory: /run/sshd", ""),
])
def test_the_refusal_hint_names_only_sshd_s_missing_folder(tool, line, said):
    hint = C.refusal_hint(tool, [line], t)
    assert (said in hint) if said else hint == ""


def test_the_reload_is_proposed_and_run_only_on_y(ran, editor, monkeypatch):
    # v0.48.0 (B-071, the user, 5 December 2026) — an sshd file edited with
    # e reloads as the assisted edit does: the timed rollback armed first,
    # then y keeps the change.
    from bob import config_rollback as R
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    armed, reloaded = [], []
    monkeypatch.setattr(R, "_start", lambda token, seconds: armed.append(seconds) or "systemd")
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (
        reloaded.append(list(argv)) if "reload" in argv else None) or (0, ""))
    editor("Port 2222\n")
    scr = run("1", "1", "e", "n", ESC, ESC, "q")
    assert reloaded == [] and armed == []
    assert any("Reload sshd (systemctl reload ssh.service)? The former text comes back in 120 s" in f
               for f in scr.frames)
    editor("Port 2200\n")
    scr = run("1", "1", "e", "y", "y", ESC, ESC, "q")
    assert reloaded == [["systemctl", "reload", "ssh.service"]] and armed == [120]
    assert any("kept: the rollback is disarmed." in f for f in scr.frames)
    # v0.48.0 (external review) — what does stop it is said too.
    assert any("A reboot of the host during the delay cancels it" in f for f in scr.frames)
    assert sshd().read_text() == "Port 2200\n"


def test_a_service_other_than_sshd_is_reloaded_only_on_y(ran, editor, monkeypatch, tmp_path):
    # v0.48.0 — sshd now goes through the timed rollback (above); the plain
    # reload, asked and run only on y, still serves Samba.
    smb = tmp_path / "etc" / "samba" / "smb.conf"
    smb.parent.mkdir(parents=True)
    smb.write_text("[global]\n")
    monkeypatch.setattr(C, "_SMB_CONF", smb)
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "smbd.service"], ""))
    reloaded = []
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: (
        reloaded.append(list(argv)) if "reload" in argv else None) or (0, ""))
    # v0.50.0 (B-079) — Samba opens a menu (1 its files); testparm reading
    # the files again after the write is the test's own answer.
    from bob import samba_knowledge as SBK
    monkeypatch.setattr(SBK, "check", lambda main: SBK.Start("ok"))
    editor("[global]\\n   workgroup = A\\n")
    scr = run("4", "1", "e", "n", ESC, ESC, "q")
    assert reloaded == []
    assert any("Reload" in f and "systemctl reload smbd.service" in f for f in scr.frames)
    editor("[global]\\n   workgroup = B\\n")
    run("4", "1", "e", "y", ESC, ESC, "q")
    assert reloaded == [["systemctl", "reload", "smbd.service"]]
    assert "workgroup = B" in smb.read_text()


def test_a_copy_restored_for_sshd_reloads_with_the_rollback_too(ran, editor, monkeypatch):
    from bob import config_rollback as R
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    armed = []
    monkeypatch.setattr(R, "_start", lambda token, seconds: armed.append(seconds) or "systemd")
    editor("Port 2222\n")
    run("1", "1", "e", "n", ESC, ESC, "q")
    scr = run("1", "1", "c", "r", "y", "y", "n", ESC, ESC, ESC, "q")
    assert armed == [120]
    assert any("The former text of" in f and "is back, sshd reloaded." in f for f in scr.frames)
    assert sshd().read_text() == "Port 2222\n"          # n: the restore given back, the edit's text again


def test_a_bash_file_reloads_nothing_and_arms_nothing(ran, monkeypatch):
    from bob import config_rollback as R
    monkeypatch.setattr(R, "_start", lambda token, seconds: pytest.fail("a rollback armed for bash"))

    class Out:
        kind, copy, lines = "written", "", []

    class F:
        tool, path, kind = "bashrc", "/x/.bashrc", "bash"
    assert screen._after(None, None, t, F, Out, []).startswith("✔")


def test_a_file_shows_its_lines_with_the_findings_beside_them(monkeypatch):
    from bob.scoring import Finding, FindingLevel
    monkeypatch.setattr(C, "findings", lambda tool, t: [
        Finding(FindingLevel.WARN, "sshd listens on the default Port 22", key="ssh.default_port")])
    scr = run("1", "1", ENTER, ESC, ESC, ESC, "q")
    shown = next(f for f in scr.frames if "Port 22" in f and "sshd listens" in f)
    assert "1 ⚠ Port 22" in shown and "bob -e ssh.default_port" in shown
    assert "BOB's findings about the lines marked (1):" in shown


def test_the_findings_are_measured_again_after_a_write(ran, editor, monkeypatch):
    # v0.48.0 — measured on Ubuntu 26.04 (5 December 2026): "MaxAuthTries = 6"
    # stayed beside the line just set to 5, the audit read when the view opened.
    from bob.scoring import Finding, FindingLevel
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    monkeypatch.setattr(C, "findings", lambda tool, t: [
        Finding(FindingLevel.WARN, f"sshd listens on Port {sshd().read_text().split()[1]}", key="ssh.default_port")])
    editor("Port 2222\n")
    scr = run("1", "1", ENTER, "e", "n", ESC, ESC, ESC, "q")
    after = [f for f in scr.frames if "1 ⚠ Port 2222" in f]
    assert after and all("sshd listens on Port 2222" in f for f in after)
    assert not any("sshd listens on Port 22 " in f or f.rstrip().endswith("sshd listens on Port 22") for f in after)


def test_copies_are_viewed_compared_and_restored(ran, editor):
    editor("Port 2222\n")
    run("1", "1", "e", ESC, ESC, "q")
    scr = run("1", "1", "c", ENTER, ESC, "c", ESC, "r", "y", ESC, ESC, ESC, "q")
    assert sshd().read_text() == "Port 22\nInclude sshd_config.d/*.conf\n"
    assert any("before an edit" in f for f in scr.frames)
    assert any("-Port 22" in f and "+Port 2222" in f for f in scr.frames)
    assert [e.data["op"] for e in J.load("admin").events if e.kind == "config_file"] == ["edit", "restore"]


def test_c_on_the_landing_screen_sets_the_copies_kept():
    run("c", "2", "q")                                     # 2: 3 per file
    assert C.load_settings().copies == 3
    assert [e.data["value"] for e in J.load("admin").events if e.kind == "config_file"] == ["3"]
    run("c", "1", "q")                                     # 1: none
    assert C.load_settings().copies == 0
    assert "Copies of the files edited: off" in run("q").frames[0]


def test_h_says_what_each_screen_is_for():
    scr = run("h", ESC, "1", "1", "h", ESC, ESC, ESC, "q")
    flat = [" ".join(f.split()) for f in scr.frames]           # the help is wrapped to the screen
    assert any("help — Configuration files" in f and "nothing it refuses is written" in f for f in flat)
    assert any("help — A tool's files" in f and "never run without your y" in f for f in flat)


def test_the_menu_of_every_wizard_has_its_own_entry_and_f6():
    from bob.tui import switch
    # v0.51.0 (B-076) — a seventh, the services on F8: the others do not move.
    assert switch.TARGETS == ("team", "cron", "logs", "config", "explain", "audit", "services") \
        and switch._FKEY["config"] == "F5"
    rows = [text for text, _kind in switch._entries(t, None)]
    assert rows[3] == "  4  F5  Configuration files (--manage-config)"
    assert ("KEY_F5", "config") in screen._keys.SWITCH_KEYS and ("KEY_F6", "explain") in screen._keys.SWITCH_KEYS


def test_without_a_terminal_the_files_are_listed_and_editing_said_to_need_one():
    out = "\n".join(screen.text_report(t))
    assert "SSH (server and client)" in out and str(sshd()) in out and "Editing needs a terminal" in out


def test_the_screen_never_asks_one_key_more():
    with pytest.raises(_KeysRanOut):
        screen.run(_Screen(keys("1")), None, t)


# --- BOB's ASCII art on the menu of every wizard (asked by the user, 29 November 2026) ----------

class _Sized(_Screen):
    def __init__(self, keys_, h, w):
        super().__init__(keys_)
        self._hw = (h, w)

    def getmaxyx(self):
        return self._hw


def _hub(h, w, *items):
    from bob.tui import switch
    scr = _Sized(keys(*items), h, w)
    return switch.hub(scr, t, None), scr.frames[0]


def test_the_menu_shows_bob_s_art_above_its_entries():
    target, shown = _hub(40, 150, DOWN, ENTER)
    assert target == "cron"                               # the cursor still moves on the entries
    rows = shown.splitlines()
    art = [n for n, r in enumerate(rows) if "██████╗" in r]
    entry = next(n for n, r in enumerate(rows) if "1  F2" in r)
    assert art and max(art) < entry and any("— Bodyguard Of Bits —" in r for r in rows[:entry])


@pytest.mark.parametrize("h, w", [(40, 30), (14, 150)])
def test_no_art_where_it_would_not_fit_the_entries_first(h, w):
    _target, shown = _hub(h, w, ENTER)
    assert "██████╗" not in shown and "Bodyguard Of Bits" not in shown
    assert all(f"{n}  F{n + 1}" in shown for n in range(1, 6))


# --- the list in groups, the keys apart (asked by the user, 29 November 2026) ----------------------

def test_ssh_s_list_is_grouped_the_keys_apart_from_the_configuration(tmp_path):
    ssh_dir = C._SSH_DIR
    for name in ("ssh_host_ed25519_key", "ssh_host_ed25519_key.pub"):
        (ssh_dir / name).write_text("K\n")
    own = tmp_path / "home" / ".ssh"
    own.mkdir()
    for name in ("config", "authorized_keys", "id_ed25519", "id_ed25519.pub"):
        (own / name).write_text("x\n")
    scr = run("1", "1", DOWN, ENTER, ESC, ESC, ESC, "q")
    rows = scr.frames[2].splitlines()
    titles = [r.strip() for r in rows if r.strip() in (
        "Server configuration", "Client configuration", "Your configuration",
        "Who may log in, and the hosts known", "This host's keys", "Your keys")]
    assert titles == ["Server configuration", "Client configuration", "Your configuration",
                      "Who may log in, and the hosts known", "This host's keys", "Your keys"]
    at = {name: next(n for n, r in enumerate(rows) if name in r) for name in
          ("sshd_config ", "authorized_keys", "ssh_host_ed25519_key.pub", "id_ed25519.pub")}
    assert at["sshd_config "] < at["authorized_keys"] < at["ssh_host_ed25519_key.pub"] < at["id_ed25519.pub"]
    # the cursor skips the titles: DOWN from sshd_config lands on its drop-in,
    # which Enter opens (v0.50.0 — the rows in columns reach the fake screen's
    # edge with the test's long paths: the frame alone no longer shows the cursor).
    assert "50-x.conf" in scr.frames[4].splitlines()[0]


def test_a_long_list_scrolls_with_the_cursor(monkeypatch, tmp_path):
    etc = tmp_path / "apt"
    (etc / "sources.list.d").mkdir(parents=True)
    (etc / "sources.list").write_text("\n")
    for n in range(40):
        (etc / "sources.list.d" / f"s{n:02}.list").write_text("\n")
    monkeypatch.setattr(C, "_APT_LIST", etc / "sources.list")
    monkeypatch.setattr(C, "_APT_PARTS", etc / "sources.list.d")
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/bin/" + name)
    # v0.50.0 (B-078) — apt opens a menu: 1, its files.
    scr = run("3", "1", *([DOWN] * 40), ESC, ESC, "q")
    last = scr.frames[-3]
    assert "s39.list" in last and "s00.list" not in last


def test_a_main_file_the_service_does_not_read_is_said(monkeypatch, tmp_path):
    alt = tmp_path / "etc" / "ssh" / "alt_config"
    alt.write_text("Port 2222\n")
    monkeypatch.setattr(C, "load_settings", lambda: C.Settings(paths={"ssh": str(alt)}))
    monkeypatch.setattr(C, "service_reads", lambda tool, _show=None: C._SSHD_CONFIG if tool == "ssh" else None)
    shown = "".join(run("1", "1", ESC, ESC, "q").frames[2].split())          # long paths wrap mid-word
    assert f"{alt}isthefileauditedhere,buttheservicereads{C._SSHD_CONFIG}" in shown


def _terminal(monkeypatch):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)


@pytest.mark.parametrize("which", ["config", "team"])
def test_an_error_once_the_screen_ran_is_never_taken_for_a_missing_terminal(monkeypatch, capsys, which):
    # v0.48.0 — measured on Ubuntu 26.04 (5 December 2026): root refused a
    # request after an sshd file was written; --manage-config printed
    # "editing needs a terminal" and ended with 0.
    import curses

    import bob.__main__ as M
    from bob import team_wizard
    from bob.tui import config as config_tui
    from bob.tui import switch
    _terminal(monkeypatch)
    fallback = []
    monkeypatch.setattr(config_tui, "text_report", lambda t: fallback.append(1) or ["TEXT"])
    monkeypatch.setattr(team_wizard, "run", lambda t: fallback.append(1) or 0)
    # curses is this file's fake module (_english): no wrapper of its own.
    monkeypatch.setattr(curses, "wrapper", lambda fn: fn(object()), raising=False)

    def lost(*a, **kw):
        raise OSError(0, "CollectorGone: the root collector ended")
    monkeypatch.setattr(switch, "run", lost)
    entry = M._manage_config if which == "config" else M._manage_team
    with pytest.raises(OSError, match="CollectorGone"):
        entry(None)
    assert fallback == []
    assert f"BOB --manage-{which} stopped on the error below" in capsys.readouterr().err


@pytest.mark.parametrize("which", ["config", "team"])
def test_a_screen_that_cannot_start_falls_back(monkeypatch, capsys, which):
    import curses

    import bob.__main__ as M
    from bob import team_wizard
    from bob.tui import config as config_tui
    _terminal(monkeypatch)
    fallback = []
    monkeypatch.setattr(config_tui, "text_report", lambda t: fallback.append(1) or ["TEXT"])
    monkeypatch.setattr(team_wizard, "run", lambda t: fallback.append(1) or 0)

    def cannot(fn):
        raise curses.error("setupterm: could not find terminal")
    monkeypatch.setattr(curses, "wrapper", cannot, raising=False)
    entry = M._manage_config if which == "config" else M._manage_team
    assert entry(None) == 0 and fallback == [1]
    assert "stopped on the error below" not in capsys.readouterr().err
