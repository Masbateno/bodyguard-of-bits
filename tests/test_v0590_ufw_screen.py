"""v0.59.0 (B-126 lot 2) — ufw in bob --manage-config: the ninth managed tool,
a command tool (no files). The ufw screen lists the closed catalogue's actions
with their state read from `ufw status verbose`, and shows the command that
applies each — never run here (the live apply is lot 3)."""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import manage_logs as ml
from bob.checks import _ufw
from bob.tui import ufw_config as UFC
from tests.test_v0450_config_screen import _english, run, t  # noqa: F401 — the screen's fixtures
from tests.test_v0450_masters_screen import ENTER, ESC  # noqa: F401

_ACTIVE_OPEN = """\
Status: active

Default: allow (incoming), allow (outgoing), disabled (routed)
Logging: off
"""


def flat(scr):
    return [" ".join(f.split()) for f in scr.frames]


def seen(scr, text):
    return any(text in f for f in flat(scr))


@pytest.fixture
def ufw(monkeypatch):
    """ufw present, its status readable (active, open policy, logging off)."""
    monkeypatch.setattr(_ufw, "status_verbose", lambda: _ACTIVE_OPEN)
    return {}


# --------------------------------------------------------------------------
# The ufw screen
# --------------------------------------------------------------------------

def test_the_ninth_entry_opens_the_ufw_action_screen(ufw):
    scr = run("9", ESC, "q")
    assert seen(scr, "Turn the firewall on")
    assert seen(scr, "Refuse incoming traffic by default")
    assert seen(scr, "Turn ufw logging on")


def test_an_open_active_ufw_shows_the_policy_and_logging_as_not_set(ufw):
    scr = run("9", ESC, "q")
    actions = next(f for f in flat(scr) if "Turn the firewall on" in f)
    # enable is satisfied (active), deny-incoming and logging are not.
    assert "(ufw enable). in ufw now: set" in actions
    assert "deny incoming). in ufw now: not set" in actions
    assert "(ufw logging low). in ufw now: not set" in actions


def test_a_non_lockout_action_sheet_shows_its_static_command(ufw):
    # logging is the third action, no SSH-port prompt.
    from tests.test_v0450_masters_screen import DOWN
    scr = run("9", DOWN, DOWN, ENTER, ESC, ESC, "q")
    assert seen(scr, "sudo ufw logging low")
    assert seen(scr, "Shown only")


def test_a_lockout_action_asks_the_ssh_ports_then_shows_the_command(ufw, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    scr = run("9", ENTER, ESC, ESC, "q")        # enable is the first action
    assert seen(scr, "sudo ufw allow 22/tcp")
    assert seen(scr, "sudo ufw --force enable")
    assert seen(scr, "Shown only")


def test_a_lockout_action_without_ssh_ports_shows_no_command(ufw, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: None)   # the operator backs out
    scr = run("9", ENTER, ESC, ESC, "q")
    assert seen(scr, "No SSH port given")
    assert not seen(scr, "sudo ufw --force enable")


def test_an_unread_status_is_said_not_guessed(monkeypatch):
    monkeypatch.setattr(_ufw, "status_verbose", lambda: "")          # not root: nothing read
    scr = run("9", ESC, "q")
    assert seen(scr, "ufw status could not be read")
    actions = next(f for f in flat(scr) if "Turn the firewall on" in f)
    assert "not read" in actions                                    # every action unknown


# --------------------------------------------------------------------------
# status_verbose, read apart from the screen
# --------------------------------------------------------------------------

def test_ask_ports_parses_and_backs_out(monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22 2222")
    assert UFC._ask_ports(None, t) == [22, 2222]
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: None)
    assert UFC._ask_ports(None, t) is None
