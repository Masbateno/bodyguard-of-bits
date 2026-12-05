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
    assert "F2-F6 ^G screens" in shown


def test_a_tool_lists_its_files_include_followed():
    scr = run("1", "1", ESC, ESC, "q")      # v0.47.0: ssh opens a menu, 1 its files
    shown = scr.frames[2]
    assert str(sshd()) in shown and "main file" in shown and "50-x.conf" in shown and "included" in shown
    assert "e edit" in shown and "c copies" in shown and "p path" in shown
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


def test_the_reload_is_proposed_and_run_only_on_y(ran, editor, monkeypatch):
    editor("Port 2222\n")
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "reload", "ssh.service"], ""))
    reloaded = []
    monkeypatch.setattr(C, "run_reload", lambda tool, cmd, say=None: reloaded.append(cmd) or (0, ""))
    scr = run("1", "1", "e", "n", ESC, ESC, "q")
    assert reloaded == [] and any("Reload now: systemctl reload ssh.service?" in f for f in scr.frames)
    editor("Port 2200\n")
    scr = run("1", "1", "e", "y", ESC, ESC, "q")
    assert reloaded == [["systemctl", "reload", "ssh.service"]] and any("Reloaded." in f for f in scr.frames)


def test_a_file_shows_its_lines_with_the_findings_beside_them(monkeypatch):
    from bob.scoring import Finding, FindingLevel
    monkeypatch.setattr(C, "findings", lambda tool, t: [
        Finding(FindingLevel.WARN, "sshd listens on the default Port 22", key="ssh.default_port")])
    scr = run("1", "1", ENTER, ESC, ESC, ESC, "q")
    shown = next(f for f in scr.frames if "Port 22" in f and "sshd listens" in f)
    assert "1 ⚠ Port 22" in shown and "bob -e ssh.default_port" in shown
    assert "BOB's findings about the lines marked (1):" in shown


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
    assert switch.TARGETS == ("team", "cron", "logs", "config", "explain") and switch._FKEY["config"] == "F5"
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
    scr = run("1", "1", DOWN, ESC, ESC, "q")
    rows = scr.frames[2].splitlines()
    titles = [r.strip() for r in rows if r.strip() in (
        "Server configuration", "Client configuration", "Your configuration",
        "Who may log in, and the hosts known", "This host's keys", "Your keys")]
    assert titles == ["Server configuration", "Client configuration", "Your configuration",
                      "Who may log in, and the hosts known", "This host's keys", "Your keys"]
    at = {name: next(n for n, r in enumerate(rows) if name in r) for name in
          ("sshd_config ", "authorized_keys", "ssh_host_ed25519_key.pub", "id_ed25519.pub")}
    assert at["sshd_config "] < at["authorized_keys"] < at["ssh_host_ed25519_key.pub"] < at["id_ed25519.pub"]
    # the cursor skips the titles: DOWN from sshd_config lands on its drop-in
    highlighted = [r for r in scr.frames[3].splitlines() if "50-x.conf" in r]
    assert highlighted and scr.frames[3] != scr.frames[2]


def test_a_long_list_scrolls_with_the_cursor(monkeypatch, tmp_path):
    etc = tmp_path / "apt"
    (etc / "sources.list.d").mkdir(parents=True)
    (etc / "sources.list").write_text("\n")
    for n in range(40):
        (etc / "sources.list.d" / f"s{n:02}.list").write_text("\n")
    monkeypatch.setattr(C, "_APT_LIST", etc / "sources.list")
    monkeypatch.setattr(C, "_APT_PARTS", etc / "sources.list.d")
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/bin/" + name)
    scr = run("3", *([DOWN] * 40), ESC, "q")
    last = scr.frames[-2]
    assert "s39.list" in last and "s00.list" not in last


def test_a_main_file_the_service_does_not_read_is_said(monkeypatch, tmp_path):
    alt = tmp_path / "etc" / "ssh" / "alt_config"
    alt.write_text("Port 2222\n")
    monkeypatch.setattr(C, "load_settings", lambda: C.Settings(paths={"ssh": str(alt)}))
    monkeypatch.setattr(C, "service_reads", lambda tool, _show=None: C._SSHD_CONFIG if tool == "ssh" else None)
    shown = "".join(run("1", "1", ESC, ESC, "q").frames[2].split())          # long paths wrap mid-word
    assert f"{alt}isthefileauditedhere,buttheservicereads{C._SSHD_CONFIG}" in shown
