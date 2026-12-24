"""v0.59.0 (B-126 lot 3) — the served ufw on/off switch, applied live with the
timed rollback armed first (config_files.apply_ufw_guarded).

No firewall is ever touched and no timer started: ``_run`` (the command runner)
and ``config_rollback.arm_ufw`` are seams. The order matters — the SSH ports are
allowed, then the rollback armed, then ufw enabled — so one recorder keeps every
step in sequence.
"""

from __future__ import annotations

import pytest

from bob import config_files as C
from bob import config_rollback as R


def _t(key, **kw):
    return key


@pytest.fixture
def firewall(monkeypatch):
    """Seam root, the command runner, ufw's presence, the full-sudo gate and
    the arming — recording every step in one list, in order."""
    steps = []
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/sbin/ufw" if name == "ufw" else None)
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: steps.append(list(argv)) or (0, "ok"))
    monkeypatch.setattr(C, "load_settings", lambda: type("S", (), {"rollback": 120})())

    def arm(revert, seconds):
        steps.append(("ARM", revert, seconds))
        return "0" * 32, "systemd"
    monkeypatch.setattr(R, "arm_ufw", arm)
    return steps


def test_enable_allows_ssh_then_arms_a_disable_then_enables(firewall):
    got = C.apply_ufw_guarded("enable", [22], _t)
    assert firewall == [["ufw", "allow", "22/tcp"], ("ARM", "disable", 120), ["ufw", "--force", "enable"]]
    assert got == {"token": "0" * 32, "how": "systemd", "seconds": 120, "code": 0, "last": "ok"}


def test_enable_turns_ipv6_on_first_when_asked(firewall):
    C.apply_ufw_guarded("enable", [22], _t, ipv6_off=True)
    assert firewall[0] == list(C._UFW_IPV6_ON)                       # the IPV6=yes edit precedes the allow
    assert firewall[:2] == [list(C._UFW_IPV6_ON), ["ufw", "allow", "22/tcp"]]


def test_enable_without_ssh_ports_is_refused_and_nothing_runs(firewall):
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("enable", None, _t)
    assert exc.value.key == "ufw_no_ssh_ports"
    assert firewall == []                                            # no allow, no arm, no enable


def test_disable_arms_an_enable_then_disables_no_ssh_prompt(firewall):
    got = C.apply_ufw_guarded("disable", None, _t)
    assert firewall == [("ARM", "enable", 120), ["ufw", "--force", "disable"]]
    assert got["token"] == "0" * 32


def test_an_arming_failure_leaves_ufw_unswitched(firewall, monkeypatch):
    def refuse(revert, seconds):
        raise OSError("systemd-run: refused")
    monkeypatch.setattr(R, "arm_ufw", refuse)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("enable", [22], _t)
    assert exc.value.key == "ufw_unarmed"
    # the allow ran (harmless), the enable did not: no switch without its net.
    assert firewall == [["ufw", "allow", "22/tcp"]]


def test_not_root_is_refused(firewall, monkeypatch):
    monkeypatch.setattr(C, "_root", lambda: False)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("disable", None, _t)
    assert exc.value.key == "needs_root"


def test_a_missing_ufw_is_refused(firewall, monkeypatch):
    monkeypatch.setattr(C.shutil, "which", lambda name: None)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("disable", None, _t)
    assert exc.value.key == "unavailable_no_ufw"


def test_an_action_outside_the_catalogue_is_refused(firewall):
    with pytest.raises(ValueError):
        C.apply_ufw_guarded("reset", None, _t)


# --------------------------------------------------------------------------
# deny-incoming and logging (B-126 lot 3, 24 December 2026): the revert is the
# value ufw has now, read server-side, not a fixed opposite.
# --------------------------------------------------------------------------

def _status(monkeypatch, verbose):
    from bob.checks import _ufw
    monkeypatch.setattr(_ufw, "status_verbose", lambda: verbose)


def test_deny_incoming_allows_ssh_then_arms_the_prior_policy_then_sets_deny(firewall, monkeypatch):
    _status(monkeypatch, "Status: active\nDefault: allow (incoming), allow (outgoing)\nLogging: on (low)\n")
    got = C.apply_ufw_guarded("deny_incoming", [22], _t)
    assert firewall == [["ufw", "allow", "22/tcp"], ("ARM", "default:allow:incoming", 120),
                        ["ufw", "default", "deny", "incoming"]]
    assert got["code"] == 0


def test_deny_incoming_without_ssh_ports_is_refused_and_nothing_runs(firewall, monkeypatch):
    _status(monkeypatch, "Status: active\nDefault: allow (incoming)\nLogging: on (low)\n")
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("deny_incoming", None, _t)
    assert exc.value.key == "ufw_no_ssh_ports"
    assert firewall == []


def test_deny_incoming_with_an_unreadable_policy_is_refused(firewall, monkeypatch):
    _status(monkeypatch, "Status: active\nLogging: on (low)\n")       # no Default line
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("deny_incoming", [22], _t)
    assert exc.value.key == "ufw_policy_unread"
    assert firewall == []                                             # no net could be set: nothing ran


def test_logging_arms_the_prior_level_then_sets_low_no_ssh_prompt(firewall, monkeypatch):
    _status(monkeypatch, "Status: active\nDefault: deny (incoming)\nLogging: off\n")
    got = C.apply_ufw_guarded("logging", None, _t)
    assert firewall == [("ARM", "logging:off", 120), ["ufw", "logging", "low"]]
    assert got["code"] == 0


def test_logging_with_an_unreadable_level_is_refused(firewall, monkeypatch):
    _status(monkeypatch, "Status: active\nDefault: deny (incoming)\n")  # no Logging line
    with pytest.raises(C.ConfigError) as exc:
        C.apply_ufw_guarded("logging", None, _t)
    assert exc.value.key == "ufw_logging_unread"
    assert firewall == []


def test_the_perimeter_can_refuse(firewall, monkeypatch):
    from bob import team
    monkeypatch.setattr(team, "gate", lambda *a, **k: False)
    assert C.apply_ufw_guarded("disable", None, _t) is None
    assert firewall == []                                            # nothing armed, nothing run
