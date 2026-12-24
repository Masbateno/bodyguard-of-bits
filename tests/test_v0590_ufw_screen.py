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

_INACTIVE = "Status: inactive\n"

_ARMED = {"token": "0" * 32, "how": "systemd", "seconds": 120, "code": 0, "last": "ok"}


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
# The on/off switch (Space) — lot 3
# --------------------------------------------------------------------------

@pytest.fixture
def ufw_off(monkeypatch):
    monkeypatch.setattr(_ufw, "status_verbose", lambda: _INACTIVE)
    return {}


def test_space_on_an_active_ufw_disables_under_rollback_and_keeps(ufw, monkeypatch):
    calls = []
    monkeypatch.setattr(C, "apply_ufw_guarded",
                        lambda action, ports, t, **k: calls.append((action, ports)) or _ARMED)
    monkeypatch.setattr(C, "rollback_keep", lambda token: True)
    scr = run("9", " ", "y", "y", ESC, "q")             # Space, confirm, keep
    assert calls == [("disable", None)]                 # active now → the switch turns it off
    assert seen(scr, "Disable ufw now?")
    assert seen(scr, "Switch kept")


def test_space_on_an_inactive_ufw_allows_ssh_then_enables(ufw_off, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    calls = []
    monkeypatch.setattr(C, "apply_ufw_guarded",
                        lambda action, ports, t, **k: calls.append((action, ports)) or _ARMED)
    monkeypatch.setattr(C, "rollback_now", lambda token: "done")
    scr = run("9", " ", "y", "n", ESC, "q")             # Space, confirm, undo now
    assert calls == [("enable", [22])]                  # inactive now → the switch turns it on, SSH kept
    assert seen(scr, "Enable ufw now?")


def test_space_when_the_status_is_unknown_will_not_switch(monkeypatch):
    monkeypatch.setattr(_ufw, "status_verbose", lambda: "")      # not root: nothing read
    called = []
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: called.append(1))
    scr = run("9", " ", ESC, "q")
    assert called == []                                 # BOB will not switch what it cannot see
    assert seen(scr, "will not switch what it cannot see")


def test_declining_the_confirm_switches_nothing(ufw, monkeypatch):
    called = []
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: called.append(1))
    scr = run("9", " ", "n", ESC, "q")                  # 'n' at the confirm
    assert called == []
    assert seen(scr, "ufw not switched")


def test_enabling_without_ssh_ports_does_not_enable(ufw_off, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "")   # nothing valid typed
    called = []
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: called.append(1))
    scr = run("9", " ", ESC, "q")
    assert called == []
    assert seen(scr, "ufw was not enabled")


# --------------------------------------------------------------------------
# Apply a hardening action ('a') — deny-incoming and logging, lot 3
# --------------------------------------------------------------------------

from tests.test_v0450_masters_screen import DOWN  # noqa: E402 — a screen key, grouped with its tests


def test_a_on_the_logging_row_applies_it_under_rollback_and_keeps(ufw, monkeypatch):
    calls = []
    monkeypatch.setattr(C, "apply_ufw_guarded",
                        lambda action, ports, t, **k: calls.append((action, ports)) or _ARMED)
    monkeypatch.setattr(C, "rollback_keep", lambda token: True)
    scr = run("9", DOWN, DOWN, "a", "y", "y", ESC, "q")   # logging is the third action
    assert calls == [("logging", None)]                   # no SSH prompt for a non-lockout action
    assert seen(scr, "Turn ufw logging on (low) now?")
    assert seen(scr, "ufw logging turned on (low).")
    assert seen(scr, "Switch kept")


def test_a_on_the_deny_incoming_row_asks_ssh_ports_then_applies_and_undoes_now(ufw, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    calls = []
    monkeypatch.setattr(C, "apply_ufw_guarded",
                        lambda action, ports, t, **k: calls.append((action, ports)) or _ARMED)
    monkeypatch.setattr(C, "rollback_now", lambda token: "done")
    scr = run("9", DOWN, "a", "y", "n", ESC, "q")         # deny-incoming is the second action
    assert calls == [("deny_incoming", [22])]             # the lockout action keeps the SSH ports
    assert seen(scr, "Set default deny incoming now?")
    assert seen(scr, "ufw was put back to where it was")


def test_a_leaving_the_apply_armed_without_an_answer(ufw, monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: _ARMED)
    undone = []
    monkeypatch.setattr(C, "rollback_now", lambda token: undone.append(1) or "done")
    monkeypatch.setattr(C, "rollback_keep", lambda token: undone.append(1) or True)
    scr = run("9", DOWN, "a", "y", ESC, ESC, "q")         # Esc on the keep screen: leave it armed
    assert undone == []                                   # neither kept nor undone now
    assert seen(scr, "Left without an answer")


def test_keep_after_the_rollback_already_ran_says_too_late(ufw, monkeypatch):
    # the shared rollback panel: rollback_keep returns False (the timer fired)
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22")
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: _ARMED)
    monkeypatch.setattr(C, "rollback_keep", lambda token: False)
    scr = run("9", DOWN, "a", "y", "y", ESC, "q")        # deny-incoming, confirm, then keep
    assert seen(scr, "Too late")


def test_a_on_the_enable_row_sends_you_to_the_switch(ufw, monkeypatch):
    called = []
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: called.append(1))
    scr = run("9", "a", ESC, "q")                         # enable is the first action
    assert called == []                                   # enable/disable is Space's job
    assert seen(scr, "use Space")


def test_declining_the_apply_confirm_applies_nothing(ufw, monkeypatch):
    called = []
    monkeypatch.setattr(C, "apply_ufw_guarded", lambda *a, **k: called.append(1))
    scr = run("9", DOWN, DOWN, "a", "n", ESC, "q")        # 'n' at the confirm, on logging
    assert called == []
    assert seen(scr, "Action not applied")


# --------------------------------------------------------------------------
# status_verbose, read apart from the screen
# --------------------------------------------------------------------------

def test_ask_ports_parses_and_backs_out(monkeypatch):
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: "22 2222")
    assert UFC._ask_ports(None, t) == [22, 2222]
    monkeypatch.setattr(ml, "_context_input", lambda *a, **k: None)
    assert UFC._ask_ports(None, t) is None
