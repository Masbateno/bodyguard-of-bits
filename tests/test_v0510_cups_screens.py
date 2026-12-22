"""v0.51.0 (asked by the user, 12 December 2026: "cups … même modèle que ce
qui a déjà été fait pour ssh, samba, bash et APT") — CUPS in bob
--manage-config, key by key: its menu, the directives as their files say
them, a directive's panel, the assisted edit (cupsd -t, stood in for here,
checks before the write), then the restart proposed and run only on y.

cupsd prints nothing of what it applies: every value shown here is the
file's, read as cupsd reads it (the top level, the last line, Listen and
Port line by line); the engine's own tests are in test_v0510_cups_knowledge.py.
"""

from __future__ import annotations

import pytest

from bob import config_files as C
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC, UP, _Curses, _Screen, keys

SERVER = ("LogLevel debug\nListen localhost:631\nListen /run/cups/cups.sock\nBrowsing No\n"
          "<Location />\n  Order allow,deny\n  Listen 0.0.0.0:631\n</Location>\nLogLevel warn\n")


@pytest.fixture(autouse=True)
def cups(monkeypatch, tmp_path):
    etc = tmp_path / "etc" / "cups"
    etc.mkdir(parents=True)
    server, files_ = etc / "cupsd.conf", etc / "cups-files.conf"
    server.write_text(SERVER)
    files_.write_text("SystemGroup lpadmin\n")
    monkeypatch.setattr(C, "_CUPSD_CONF", server)
    monkeypatch.setattr(C, "_CUPS_FILES", files_)
    state = {"checked": [], "answer": (True, [])}

    def validate(f, text):
        state["checked"].append((f.kind, text))
        return state["answer"]
    monkeypatch.setattr(C, "validate", validate)
    monkeypatch.setattr(C, "_LAST_WRITE", {})
    monkeypatch.setattr(C, "_CREATED", set())
    state["server"], state["files"] = server, files_
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def typed(monkeypatch, *answers):
    """The text prompt answers these, in order (then raises: never a default)."""
    queue = list(answers)

    def ask(stdscr, t, actions, prompt, default=""):
        return queue.pop(0)
    monkeypatch.setattr("bob.manage_logs._context_input", ask)


def test_cups_is_the_fifth_tool_and_opens_a_menu():
    scr = run("5", ESC, "q")
    assert "5  🖨 CUPS (cupsd.conf)" in scr.frames[0]
    menu = flat(scr)[1]
    assert "1 📄 Files — 2 files readable" in menu or "1 📄 Files" in menu
    assert "2 ⚙ Directives — 11 directives, as their files say them" in menu


def test_each_directive_with_its_file_s_value_and_line(cups):
    scr = run("5", "2", ESC, ESC, "q")
    rows = next(f for f in flat(scr) if "Each directive of BOB's base" in f)
    server = str(cups["server"])
    # The last LogLevel wins; both top-level Listen lines count, never the block's.
    assert f"LogLevel warn ← {server}:9" in rows
    assert f"Listen localhost:631, /run/cups/cups.sock ← {server}:2,3" in rows
    assert "0.0.0.0" not in rows
    assert f"SystemGroup lpadmin ← {cups['files']}:1" in rows
    assert "WebInterface absent · absent: cupsd's own default" in rows


def test_a_directive_s_panel_doc_then_the_file_s_lines():
    # LogLevel is the tenth row.
    scr = run("5", "2", *([DOWN] * 9), ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "General knowledge — cupsd.conf(5)" in f)
    assert "LogLevel — Logs" in panel and "Dangers: debug and debug2" in panel
    assert "the last one read wins (measured for LogLevel with cups 2.4.10)" in panel
    assert "without effect:" in panel and "the last to set it: gives the value" in panel
    assert "Not measured: cupsd has no command that prints what it applies" in panel


def test_an_absent_directive_is_said_absent_never_guessed():
    scr = run("5", "2", *([DOWN] * 5), ENTER, ESC, ESC, ESC, "q")       # WebInterface
    assert seen(scr, "No line at the top level sets it: cupsd applies its own default, which BOB does not claim")


def test_the_assisted_edit_checks_then_writes_then_proposes_the_restart(cups, monkeypatch):
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "restart", "cups.service"], ""))
    restarted = []
    monkeypatch.setattr(C, "run_reload", lambda tool, command, say=None: restarted.append(command) or (0, ""))
    # a on Browsing (row 3): its form; Browsing is its third field, No → Yes, w, y, then n to the restart.
    scr = run("5", "2", DOWN, DOWN, "a", DOWN, DOWN, ENTER, UP, ENTER, "w", "y", "n", ESC, ESC, "q")
    assert "Browsing Yes\n" in cups["server"].read_text() and "Browsing No" not in cups["server"].read_text()
    assert cups["checked"] and cups["checked"][-1][0] == "cupsd"
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "-Browsing No" in review and "+Browsing Yes" in review and "cupsd -t checks the text" in review
    assert restarted == []
    cups["server"].write_text(SERVER)
    run("5", "2", DOWN, DOWN, "a", DOWN, DOWN, ENTER, UP, ENTER, "w", "y", "y", ESC, ESC, "q")
    assert restarted == [["systemctl", "restart", "cups.service"]]


def test_a_restart_is_said_a_restart_never_a_reload(cups, monkeypatch):
    monkeypatch.setattr(C, "reload_command", lambda tool: (["systemctl", "restart", "cups.service"], ""))
    monkeypatch.setattr(C, "run_reload", lambda tool, command, say=None: (0, ""))
    scr = run("5", "2", DOWN, DOWN, "a", DOWN, DOWN, ENTER, UP, ENTER, "w", "y", "y", ESC, ESC, "q")
    assert seen(scr, "Restart now: systemctl restart cups.service?") and seen(scr, "Restarted.")
    assert not seen(scr, "Reload now") and not seen(scr, "Reloaded.")


def test_a_text_cupsd_refuses_is_never_written(cups):
    cups["answer"] = (False, ['Unknown directive Foo on line 3 of "/tmp/x".'])
    scr = run("5", "2", DOWN, DOWN, "a", DOWN, DOWN, ENTER, UP, ENTER, "w", "y", ESC, ESC, "q")
    assert cups["server"].read_text() == SERVER
    assert seen(scr, "Unknown directive Foo")


def test_listen_takes_its_list_on_its_first_line(cups, monkeypatch):
    typed(monkeypatch, "localhost:631 /run/cups/cups.sock 192.0.2.10:631")
    run("5", "2", "a", ENTER, "w", "y", "n", ESC, ESC, "q")
    text = cups["server"].read_text()
    assert text.startswith("LogLevel debug\nListen localhost:631\nListen /run/cups/cups.sock\n"
                           "Listen 192.0.2.10:631\nBrowsing No\n<Location />")
    assert "  Listen 0.0.0.0:631\n" in text       # the block's line never touched


def test_a_bad_value_is_refused_before_anything_is_written(cups, monkeypatch):
    typed(monkeypatch, "localhost")
    scr = run("5", "2", "a", ENTER, ESC, ESC, ESC, "q")
    assert seen(scr, "Listen: localhost is not address:port nor a socket path")
    assert cups["server"].read_text() == SERVER and cups["checked"] == []


def test_d_takes_every_top_level_line_out(cups):
    # LogLevel: the ninth field of cupsd.conf's form.
    run("5", "2", "a", *([DOWN] * 8), "d", "w", "y", "n", ESC, ESC, "q")
    text = cups["server"].read_text()
    assert "LogLevel" not in text and "Browsing No" in text


def test_systemgroup_is_written_in_cups_files_conf(cups, monkeypatch):
    typed(monkeypatch, "lpadmin  wheel")
    run("5", "2", *([DOWN] * 8), "a", ENTER, "w", "y", "n", ESC, ESC, "q")
    assert cups["files"].read_text() == "SystemGroup lpadmin wheel\n"
    assert cups["server"].read_text() == SERVER
    assert cups["checked"][-1][0] == "cups_files"


def test_i_in_cupsd_conf_opens_the_directive_of_the_line(cups):
    scr = run("5", "1", ENTER, "i", DOWN, ENTER, ESC, ESC, ESC, ESC, ESC, "q")     # line 2
    panel = " ".join(f for f in flat(scr) if "General knowledge — cupsd.conf(5)" in f)
    assert f"▶ {cups['server']}:2 Listen localhost:631" in panel


def test_i_on_a_block_s_line_says_e_edits_it():
    scr = run("5", "1", ENTER, "i", *([DOWN] * 5), ENTER, ESC, ESC, ESC, ESC, "q")    # line 6, in <Location />
    assert seen(scr, "Line 6 belongs to a <Location> or <Policy> block: e edits it")


def test_a_in_cupsd_conf_opens_its_form(cups):
    scr = run("5", "1", ENTER, "a", ESC, ESC, ESC, ESC, "q")
    assert seen(scr, "A value is changed on the last line that sets it")
    assert any("Listen" in f and "LogLevel" in f and "SystemGroup" not in f for f in flat(scr)
               if "A value is changed" in f)


def test_the_edit_jump_opens_the_form_on_the_named_directive(cups):
    # v0.59.0 (B-124 lot 4) — reached from an audit finding, the form opens
    # with the cursor on the setting: Enter edits that one. WebInterface (a
    # bool, row 6) stands in for any non-first setting; row 1 is Listen (typed).
    from bob.tui import cups_assist as CUA
    f = next(g for g in C.files("cups") if g.kind == "cupsd")
    scr = _Screen(keys(ENTER, ESC, ESC))        # Enter the positioned row, Esc the picker, Esc the form
    CUA.form(scr, _Curses, t, False, f, SERVER, start="web_interface")
    frames = [" ".join(x.split()) for x in scr.frames]
    assert any("WebInterface: the values it takes" in x for x in frames)


def test_the_form_without_a_start_opens_on_the_first_setting(cups):
    from bob.tui import cups_assist as CUA
    f = next(g for g in C.files("cups") if g.kind == "cupsd")
    scr = _Screen(keys(ENTER, ESC, ESC))
    CUA.form(scr, _Curses, t, False, f, SERVER)
    frames = [" ".join(x.split()) for x in scr.frames]
    assert not any("WebInterface: the values it takes" in x for x in frames)


def test_the_colours_come_from_the_audit_s_findings(monkeypatch):
    from bob.scoring import Finding, FindingLevel
    from bob.tui import cups_knowledge as CK
    found = [Finding(level=FindingLevel.WARN, message="m", key="cups.browsing_on")]
    tones = CK.verdicts(t, found)
    assert tones["browsing"] == "neutral" and tones["listen"] == "good" and tones["log_level"] is None
