"""v0.46.0 — r relaunches --manage-team and --manage-config with root.

Reported by the user (4 December 2026): --manage-team opened without sudo, a
master's address could not be set — "Changing the team declaration needs
root: sudo bob --team …" — and nothing offered r, as B-058's screen does.
Decided with the user: both wizards; the whole menu relaunched through sudo
or doas, opened on the wizard left; r announced on each of its screens that
announces h and leaves r free; the refusal says it.

The suite turns the offer off (tests/conftest.py: whether the machine has
sudo must not change a screen); these tests turn it on. The fake screens
RAISE a BaseException when their keys run out — never a default key.
"""

from __future__ import annotations

import sys

import pytest

from bob import i18n, team
from bob.tui import _keys, switch
from bob.tui import config as config_screen
from bob.tui import team as team_screen
from tests.test_v0450_masters_screen import ESC, _Curses, _Screen, keys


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
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _EditCurses)
    monkeypatch.setattr(_keys, "complete_escape", lambda s, c, ch: ch)
    monkeypatch.setattr("bob.manage_logs._init_colors_ml", lambda: False)
    yield
    i18n.init(before)


@pytest.fixture
def offer(monkeypatch):
    """A session without root on a host with sudo: what r runs is recorded,
    and answered with *answer* (exit code, last line on stderr)."""
    from bob import _collector
    state = {"ran": [], "answer": (0, "")}
    monkeypatch.setattr(switch, "OFFER_ROOT", True)
    monkeypatch.setattr(_collector, "privileged", lambda: False)
    monkeypatch.setattr(switch, "relaunch",
                        lambda target, lang=None: ["sudo", "bob", f"--bob-tui={target}", "--english"])

    def _as_root(stdscr, command, runner=None):
        state["ran"].append(command)
        return state["answer"]
    monkeypatch.setattr(switch, "_as_root", _as_root)
    return state


def t(key, **kw):
    return i18n.t(key, **kw)


# --- the offer ------------------------------------------------------------------------------------------

def test_without_root_the_wizard_offers_r(offer):
    with switch.root_offer("team") as command:
        assert command == ["sudo", "bob", "--bob-tui=team", "--english"]
        assert _keys._ROOT_OFFER == ("team", "sudo")


def test_root_or_a_splits_child_is_not_offered_r(offer, monkeypatch):
    from bob import _collector
    monkeypatch.setattr(_collector, "privileged", lambda: True)
    with switch.root_offer("team") as command:
        assert command is None and _keys._ROOT_OFFER is None
        assert _keys.with_root(team_screen._HOME_KEYS) == team_screen._HOME_KEYS


def test_no_sudo_nor_doas_no_r(offer, monkeypatch):
    monkeypatch.setattr(switch, "relaunch", lambda target, lang=None: None)
    with switch.root_offer("config") as command:
        assert command is None and _keys._ROOT_OFFER is None


def test_the_offer_ends_with_the_wizard(offer):
    with switch.root_offer("team"):
        pass
    assert _keys._ROOT_OFFER is None
    with pytest.raises(_keys.SwitchScreen):
        with switch.root_offer("team"):
            raise _keys.SwitchScreen("hub")
    assert _keys._ROOT_OFFER is None


# --- which screens take it --------------------------------------------------------------------------------

@pytest.fixture
def offered(monkeypatch):
    monkeypatch.setattr(_keys, "_ROOT_OFFER", ("team", "sudo"))


def test_r_is_announced_and_accepted(offered):
    actions = team_screen._HOME_KEYS
    text = "\n".join(_keys.footer_lines(t, actions, 150))
    assert "r " + t(_keys._label_key(_keys.ROOT)) in text
    assert text.index("r " + t(_keys._label_key(_keys.ROOT))) < text.index("h " + t(_keys._label_key(_keys.HELP)))
    assert ord("r") in _keys.accepted(_Curses, actions)


def test_r_is_left_to_a_screen_that_uses_it(offered):
    actions = config_screen._COPIES_KEYS
    assert _keys.RESTORE in actions and _keys.HELP in actions
    assert _keys.with_root(actions) == actions
    assert _keys.resolve(_Curses, ord("r"), actions) == _keys.RESTORE


def test_r_is_not_offered_in_a_confirmation(offered):
    actions = (_keys.SELECT,) + _keys.NESTED_EXIT
    assert _keys.with_root(actions) == actions
    assert _keys.resolve(_Curses, ord("r"), actions) is None


def test_without_the_offer_nothing_changes():
    actions = team_screen._HOME_KEYS
    assert _keys._ROOT_OFFER is None
    assert _keys.with_root(actions) == actions
    assert ord("r") not in _keys.accepted(_Curses, actions)
    assert _keys.root_hint(t) == ""


# --- what r does -------------------------------------------------------------------------------------------

def test_r_relaunches_the_menu_on_the_team_wizard(offer):
    scr = _Screen(keys("r", "y"))
    assert team_screen.run(scr, None, t) == 0
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=team", "--english"]]
    assert "r " + t(_keys._label_key(_keys.ROOT)) in scr.frames[0]
    assert _keys._ROOT_OFFER is None


def test_r_from_a_screen_deeper_in_relaunches_too(offer):
    scr = _Screen(keys("1", "r", "y"))
    assert team_screen.run(scr, None, t) == 0
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=team", "--english"]]


def test_r_relaunches_the_menu_on_the_config_wizard(offer, monkeypatch):
    scr = _Screen(keys("r", "y"))
    assert config_screen.run(scr, None, t) == 0
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=config", "--english"]]


def test_r_on_the_borrowed_choice_screen_relaunches_config(offer):
    """bob/tui/cron.py's choice screen reads its keys by hand: r announced
    there was taken by nothing (measured on the real Mint, 4 December 2026)."""
    scr = _Screen(keys("c", "r", "y"))
    assert config_screen.run(scr, None, t) == 0
    assert t("config_ui.copies_prompt") in scr.frames[-2]
    assert "r " + t(_keys._label_key(_keys.ROOT)) in scr.frames[-2]
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=config", "--english"]]


def test_r_on_the_borrowed_choice_screen_relaunches_team(offer, monkeypatch, tmp_path):
    from bob import config
    from tests.test_v0450_masters_screen import DOWN, ENTER
    from tests.test_v0460_team_group_name import _declare
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "book")
    monkeypatch.setattr(team, "_account_exists", lambda name: True)
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    _declare()
    scr = _Screen(keys("4", DOWN, ENTER, "r", "y"))
    assert team_screen.run(scr, None, t) == 0
    assert t("team_tui.mail_when_prompt") in scr.frames[-2]
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=team", "--english"]]


def test_a_relaunch_that_failed_is_said(offer):
    offer["answer"] = (1, "sudo: a password is required")
    scr = _Screen(keys("r", "y", "q"))
    assert team_screen.run(scr, None, t) == 0
    assert len(offer["ran"]) == 1
    said = scr.frames[-1]
    assert t("switch.relaunch_ended", code=1) in said and "sudo: a password is required" in said


def test_a_refusal_for_root_says_r(offered):
    hint = " — " + t("switch.r_hint", tool="sudo")
    assert team_screen._team_err(t, team.TeamError("needs_root")).endswith(hint)
    assert hint not in team_screen._team_err(t, team.TeamError("usage"))


def test_the_refusal_without_the_offer_says_nothing_more():
    assert team_screen._team_err(t, team.TeamError("needs_root")) == t("team.err.needs_root")


def test_the_users_case_a_master_s_address_refused_then_r(offer, monkeypatch, tmp_path):
    """The user's report, key by key: the fourth choice, your address typed,
    refused for want of root — the refusal says r, and r relaunches the menu
    on --manage-team."""
    from bob import config
    from tests.test_v0450_masters_screen import ENTER
    from tests.test_v0460_team_group_name import _declare
    monkeypatch.setattr(config, "_DEFAULT_CONFIG_DIR", tmp_path / "book")
    monkeypatch.setattr(team, "_account_exists", lambda name: True)
    monkeypatch.setattr(team, "full_sudo", lambda account: None)
    monkeypatch.setattr(team, "_actor", lambda: "alice")
    _declare()
    monkeypatch.setattr(team, "_CONF_UID", -1)
    scr = _Screen(keys("4", ENTER, "n", "alice@example.com", ENTER, ENTER, "r", "y"))
    assert team_screen.run(scr, None, t) == 0
    refused = next(f for f in scr.frames if t("team.err.needs_root") in f)
    assert t("team.err.needs_root") + " — " + t("switch.r_hint", tool="sudo") in refused
    assert offer["ran"] == [["sudo", "bob", "--bob-tui=team", "--english"]]
    assert team.load().mail == {}
