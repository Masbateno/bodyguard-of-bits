"""v0.54.0 — the audit's profile on ``--bob-tui``'s F7: BOB's and the person's.

Asked by the user (18 December 2026): "Profile: none given — …" stays the
default, a profile can be chosen there, and a line says so while none is
given. Decided that day: the picker also offers the person's own profiles
(``~/.config/bob/profiles``, the folder --profile searches first), one of
BOB's names taken by a file there said to be used in place of BOB's; a folder
refused is said, and the ``.conf`` files not offered (their name not a
profile's) are counted.

Nothing reads the host: the person's folder is the test's own. The fake
screens RAISE when their keys run out — never a default key.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from bob import i18n
from bob.tui import audit as screen
from tests.test_v0450_masters_screen import DOWN, ENTER, _Curses, _Screen, keys
from tests.test_v0490_audit_screen import folder, terminal  # noqa: F401 — fixtures

UP = 1001
#: From the landing screen's cursor (Run the audit) up to Profile, then Enter.
TO_PROFILE = (UP, UP, UP, UP, ENTER)
SAYS_IT_CAN_BE = "No profile given: Enter on the Profile line chooses one — BOB's or yours — as --profile does."


@pytest.fixture(autouse=True)
def _english(monkeypatch, tmp_path):
    before = i18n.current_lang()
    i18n.init("en")
    from bob import config
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "config")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    monkeypatch.setattr(screen._keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "home")
    monkeypatch.setattr("bob.profiles._USER_PROFILES_DIR", tmp_path / "home/.config/bob/profiles")
    yield
    i18n.init(before)


@pytest.fixture
def mine(tmp_path):
    """The person's profiles folder, made: *mine* writes the files named."""
    d = tmp_path / "home/.config/bob/profiles"
    d.mkdir(parents=True)

    def _write(*names):
        for name in names:
            (d / name).write_text("[profile]\nname = x\n")
        return d
    return _write


def pick(*items):
    """The picker alone, its frames and the choice it left."""
    scr = _Screen(keys(*items))
    choices = screen.Choices()
    screen._pick_profile(scr, i18n.t, choices)
    return scr, choices


# --- the landing screen's line --------------------------------------------------------------------

def test_none_given_a_line_says_one_can_be_chosen(folder):  # noqa: F811
    scr = _Screen(keys("q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert "Profile: none given — BOB's choice" in scr.frames[0]
    assert SAYS_IT_CAN_BE in scr.frames[0]


def test_once_one_is_chosen_the_line_is_gone(folder):  # noqa: F811
    scr = _Screen(keys(*TO_PROFILE, "2", "q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert "Profile: container" in scr.frames[-1]
    assert SAYS_IT_CAN_BE not in scr.frames[-1]


def test_the_line_comes_back_with_none_given(folder):  # noqa: F811
    scr = _Screen(keys(*TO_PROFILE, "2", ENTER, "1", "q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert SAYS_IT_CAN_BE in scr.frames[-1]


def test_the_line_is_said_in_french_too(folder):  # noqa: F811
    i18n.init("fr")
    scr = _Screen(keys("q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert "Aucun profil donné : Entrée sur la ligne Profil en choisit un" in scr.frames[0]


# --- the picker: BOB's and the person's ----------------------------------------------------------

def test_without_a_folder_bob_s_alone_and_where_yours_would_be():
    scr, choices = pick("1")
    frame = scr.frames[0]
    for n, name in enumerate(screen.profiles(), start=2):
        assert f"{n}. {name}  \n" in frame
    assert "6. " not in frame
    assert "\n  Yours would be in ~/.config/bob/profiles (NAME.conf): none there." in frame
    assert choices.profile == ""


def test_the_person_s_profiles_are_offered_and_chosen(mine):
    mine("mine.conf", "audit-2.conf")
    scr, choices = pick("7")
    frame = scr.frames[0]
    assert "6. audit-2 (yours)" in frame and "7. mine (yours)" in frame
    # One row per line of the hint, under the options.
    assert "\n  A profile chosen here is kept for the audits after, as --profile is.\n" in frame
    assert "\n  Yours: the profiles (NAME.conf) in ~/.config/bob/profiles." in frame
    assert choices.profile == "mine"


def test_one_of_bob_s_names_taken_by_a_file_of_yours_is_said_once(mine):
    mine("desktop.conf")
    scr, choices = pick("3")
    frame = scr.frames[0]
    assert "3. desktop (yours, used in place of BOB's)" in frame
    assert frame.count("desktop") == 1
    assert "6. " not in frame
    assert choices.profile == "desktop"


def test_the_folder_is_shown_whole_outside_the_home(monkeypatch, tmp_path, mine):
    mine("mine.conf")
    monkeypatch.setattr("bob.sysinfo.get_user_home", lambda: tmp_path / "elsewhere")
    scr, _ = pick("1")
    assert f"Yours: the profiles (NAME.conf) in {tmp_path}/home/.config/bob/profiles." in scr.frames[0]


def test_a_refused_folder_is_said_and_nothing_of_it_offered(monkeypatch, tmp_path, mine):
    mine("mine.conf")

    class Refused(type(Path())):
        def iterdir(self):
            raise PermissionError(13, "Permission denied", str(self))

    monkeypatch.setattr("bob.profiles._USER_PROFILES_DIR", Refused(tmp_path / "home/.config/bob/profiles"))
    scr, _ = pick("1")
    assert "Yours are not listed: ~/.config/bob/profiles could not be read." in scr.frames[0]
    assert "mine" not in scr.frames[0]
    assert screen.personal_profiles() == screen.Personal([], True, 0)


def test_files_whose_name_is_not_a_profile_s_are_counted_not_offered(mine):
    d = mine("ok.conf", "bad name.conf", ".hidden.conf", "esc\x1b[31m.conf", "notes.txt")
    (d / "dir.conf").mkdir()
    scr, _ = pick("1")
    frame = scr.frames[0]
    assert "6. ok (yours)" in frame and "7. " not in frame
    assert "\x1b" not in frame and "hidden" not in frame and "bad name" not in frame and "dir" not in frame
    assert "Not offered, their name not a profile's (letters, digits, . _ -): 3 file(s) there." in frame
    assert screen.personal_profiles() == screen.Personal(["ok"], False, 3)


def test_the_person_s_profile_goes_into_the_command(terminal, mine):  # noqa: F811
    mine("mine.conf")
    scr = _Screen(keys(*TO_PROFILE, "6", DOWN, DOWN, DOWN, DOWN, ENTER, "x", "y", "q"))
    assert screen.run(scr, None, i18n.t) == 0
    assert terminal["ran"] == [["sudo", "bob", "-d", "--profile=mine", "--english"]]
