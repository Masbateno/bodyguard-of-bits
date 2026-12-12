"""v0.50.0 (B-077) — Bash in bob --manage-config, key by key: its menu, the
settings measured, a setting's panel, the assisted edit, and the new shells
started after every write of a bash file (the former text back when one no
longer starts).

bash itself is replaced here: a fake measure reads the test home's
~/.bashrc the way bash would give its values (the last line wins), and a
fake start answers what each test says. The real bash runs in
tests/test_v0500_bash_knowledge.py.
"""

from __future__ import annotations

import pytest

from bob import bash_knowledge as K
from bob import config_files as C
from tests.test_v0450_config_screen import _english, editor, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import DOWN, ENTER, ESC


@pytest.fixture
def home(tmp_path):
    return tmp_path / "home"


@pytest.fixture(autouse=True)
def bash(monkeypatch, tmp_path):
    """bash as the screens see it: values from ~/.bashrc and BOB's file,
    starts answering from state["starts"] (a list consumed in order, then ok)."""
    h = tmp_path / "home"
    etc = tmp_path / "etc"
    (etc / "profile.d").mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(C, "_BASHRC_SYSTEM", (etc / "bash.bashrc",))
    monkeypatch.setattr(C, "_PROFILE", etc / "profile")
    monkeypatch.setattr(C, "_PROFILE_D", etc / "profile.d")
    monkeypatch.setattr(C, "_BASH_LOGOUT", (etc / "bash.bash_logout",))
    monkeypatch.setattr(K, "_account", lambda: ("ann", str(h), "/bin/bash"))
    # The account's own file is written as that account: its copies under its HOME.
    monkeypatch.setenv("HOME", str(h))
    state = {"starts": [], "measured": 0}

    def measure(context):
        state["measured"] += 1
        values = {x.key: K.Value("unset") if x.kind == "var" else K.Value("set", x.default or "")
                  for x in K.settings()}
        values["umask"] = K.Value("set", "0022")
        ran = []
        paths = [C.bob_profile()] if context == "login" else []
        paths.append(h / ".bashrc")
        for path in paths:
            if not path.exists():
                continue
            for n, line in enumerate(path.read_text().splitlines(), 1):
                for x in K.settings():
                    hit, value = K.sets(x, line.strip())
                    if hit and value is not None:
                        values[x.key] = K.Value("set", value)
                        ran.append(K.Ran(str(path), n, 1, line.strip()))
        return K.Measure(context, True, values, ran, [str(p) for p in paths], traced=True)

    def starts(context):
        return state["starts"].pop(0) if state["starts"] else K.Start("ok", 0, [])
    monkeypatch.setattr(K, "measure", measure)
    monkeypatch.setattr(K, "starts", starts)
    monkeypatch.setattr("bob.tui.bash_knowledge._findings", lambda t, s: [])
    return state


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


def test_bash_opens_a_menu_files_then_settings(home):
    (home / ".bashrc").write_text("HISTSIZE=1000\n")
    scr = run("2", ESC, "q")
    menu = next(f for f in flat(scr) if "Settings" in f and "Files" in f)
    assert "1 📄 Files — 1 readable file" in menu or "1 📄 Files" in menu
    assert "2 ⚙ Settings — 21 settings, measured for your account when opened" in menu


def test_the_settings_measured_at_a_login_and_in_a_terminal(home, bash):
    (home / ".bashrc").write_text("HISTSIZE=1000\nshopt -s histappend\n")
    scr = run("2", "2", ESC, ESC, "q")
    page = next(f for f in flat(scr) if "Each setting as bash gives it to ann" in f)
    assert "HISTSIZE login 1000 · terminal 1000" in page
    assert "histappend login on · terminal on" in page
    assert "TMOUT login not set · terminal not set" in page
    assert "Enter" in page or "⏎" in page
    assert bash["measured"] == 2


def test_a_setting_s_panel_doc_then_measured_never_mixed(home):
    (home / ".bashrc").write_text("HISTSIZE=10\nHISTSIZE=1000\n")
    scr = run("2", "2", ENTER, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "General knowledge — bash(1)" in f or "Measured for ann" in f)
    assert "HISTSIZE — History" in panel
    assert "bash's default: 500, given by bash after the startup files when none of them sets it (bash(1))." in panel
    assert "Measured for ann, now" in panel
    assert f"{home}/.bashrc:2 HISTSIZE=1000 the last to set it: gives the value" in panel
    assert f"{home}/.bashrc:1 HISTSIZE=10 without effect: {home}/.bashrc:2, run after it, sets it again" in panel
    assert panel.index("General knowledge") < panel.index("Measured for ann")


def test_the_assisted_edit_writes_your_bashrc_then_measures_again(home):
    (home / ".bashrc").write_text("HISTSIZE=1000\n")
    # a, file 1 (yours), Enter on the first field (HISTSIZE), 5000, w, y.
    scr = run("2", "2", "a", "1", ENTER, *"\b\b\b\b", "5000", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert (home / ".bashrc").read_text() == "HISTSIZE=5000\n"
    review = next(f for f in flat(scr) if "What BOB will write in" in f)
    assert "-HISTSIZE=1000" in review and "+HISTSIZE=5000" in review
    assert "a new login shell and a new terminal shell are started" in review
    after = next(f for f in flat(scr) if "Measured again" in f)
    assert "HISTSIZE: asked 5000 — now login 5000 · terminal 5000" in after
    assert seen(scr, "New shells start (at a login and in a terminal).")


def test_a_shell_that_no_longer_starts_gives_the_former_text_back(home, bash):
    (home / ".bashrc").write_text("HISTSIZE=1000\n")
    # Before the write both start; after it, the terminal's fails.
    bash["starts"] = [K.Start("ok", 0, []), K.Start("ok", 0, []),
                      K.Start("ok", 0, []), K.Start("failed", 2, ["bashrc: line 3: syntax"])]
    scr = run("2", "2", "a", "1", ENTER, *"\b\b\b\b", "5000", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert (home / ".bashrc").read_text() == "HISTSIZE=1000\n"
    broken = next(f for f in flat(scr) if "a new shell no longer starts" in f)
    assert "In a terminal (bash -i): it ended with code 2. bash said:" in broken
    assert "bashrc: line 3: syntax" in broken
    assert f"The former text of {home}/.bashrc is back." in broken


def test_new_words_from_bash_ask_before_the_change_is_kept(home, bash):
    (home / ".bashrc").write_text("HISTSIZE=1000\n")
    bash["starts"] = [K.Start("ok", 0, []), K.Start("ok", 0, []),
                      K.Start("ok", 0, ["new complaint"]), K.Start("ok", 0, [])]
    scr = run("2", "2", "a", "1", ENTER, *"\b\b\b\b", "5000", ENTER, "w", "y", "n", ESC, ESC, "q")
    assert (home / ".bashrc").read_text() == "HISTSIZE=1000\n"
    assert seen(scr, "new complaint")
    assert seen(scr, "Keep this change? (n gives the former text back)")


def test_a_value_bash_refuses_is_said_and_never_kept(home):
    (home / ".bashrc").write_text("HISTSIZE=1000\n")
    scr = run("2", "2", "a", "1", ENTER, *"\b\b\b\b", "5k", ENTER, ESC, ESC, ESC, "q")
    assert seen(scr, "HISTSIZE: 5k is not a whole number (TMOUT: 0 or more).")
    assert (home / ".bashrc").read_text() == "HISTSIZE=1000\n"


def test_bob_s_file_is_offered_and_written_for_every_account(home, tmp_path):
    (home / ".bashrc").write_text("")
    bob = tmp_path / "etc" / "profile.d" / "bob.sh"
    # a, file 2 (BOB's), down to TMOUT (the ninth editable field), 900, w, y.
    scr = run("2", "2", "a", "2", *([DOWN] * 8), ENTER, "900", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert seen(scr, "BOB's file: the login shells of every account")
    assert bob.read_text().endswith("TMOUT=900\n")
    assert bob.read_text().startswith("# BOB's file")
    assert oct(bob.stat().st_mode & 0o777) == "0o644"
    after = next(f for f in flat(scr) if "Measured again" in f)
    assert "TMOUT: asked 900 — now login 900 · terminal not set" in after
    assert "In a terminal (bash -i): not the value asked — BOB's file is not read there." in after


def test_bob_s_file_made_then_given_back_is_removed(home, tmp_path, bash):
    (home / ".bashrc").write_text("")
    bob = tmp_path / "etc" / "profile.d" / "bob.sh"
    bash["starts"] = [K.Start("ok", 0, []), K.Start("ok", 0, []),
                      K.Start("timeout", None, []), K.Start("ok", 0, [])]
    scr = run("2", "2", "a", "2", *([DOWN] * 8), ENTER, "900", ENTER, "w", "y", ESC, ESC, ESC, "q")
    assert not bob.exists()
    assert seen(scr, "At a login (bash --login -i): no answer within 10 seconds.")
    assert seen(scr, f"The former text of {bob} is back.")


def test_e_on_a_bash_file_starts_new_shells_too(home, bash, editor):
    (home / ".bashrc").write_text("A=1\n")
    editor("A=2\\n")
    bash["starts"] = [K.Start("ok", 0, []), K.Start("ok", 0, []),
                      K.Start("failed", 1, ["boom"]), K.Start("ok", 0, [])]
    scr = run("2", "1", "e", ESC, ESC, ESC, "q")
    assert (home / ".bashrc").read_text() == "A=1\n"
    assert seen(scr, "boom")


def test_i_in_a_bash_file_opens_the_setting_of_the_line(home):
    (home / ".bashrc").write_text("alias ll='ls -l'\nHISTSIZE=1000\n")
    # v0.50.0 — line 2 chosen, Esc back to the list (its cursor on line 2), then line 1.
    scr = run("2", "1", ENTER, "i", DOWN, ENTER, ESC, "k", ENTER, ESC, ESC, ESC, ESC, "q")
    panel = " ".join(f for f in flat(scr) if "Measured for ann" in f)
    assert f"▶ {home}/.bashrc:2 HISTSIZE=1000" in panel
    assert seen(scr, "Line 1 sets none of the settings in BOB's base.")


def test_a_on_another_bash_file_says_which_two_it_writes(home, tmp_path):
    (home / ".bashrc").write_text("")
    (home / ".profile").write_text(". ~/.bashrc\n")
    scr = run("2", "1", ENTER, "a", ESC, ESC, ESC, "q")
    assert seen(scr, f"The assisted edit writes your ~/.bashrc or BOB's file /etc/profile.d/bob.sh, not {home}/.profile")
