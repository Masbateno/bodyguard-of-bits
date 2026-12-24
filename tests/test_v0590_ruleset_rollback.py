"""v0.59.0 (B-126, lot 0) — config_rollback generalised to a firewall ruleset.

The same timer, state folder and keep/fire/now as the file rollback, but the
state's ``kind`` is ``"ruleset"``: it holds a backend and a snapshot that root
feeds to that backend's fixed restore command. No timer is ever started and no
firewall command is ever run — ``_start``, ``_systemd`` and ``_ruleset_run``
are all seams.
"""

from __future__ import annotations

import base64
import json

import pytest

from bob import config_rollback as R
from bob import journals as J


@pytest.fixture
def started(monkeypatch):
    calls = []
    monkeypatch.setattr(R, "_start", lambda token, seconds: calls.append((token, seconds)) or "systemd")
    monkeypatch.setattr(R, "_systemd", lambda: False)      # keep/now never touch systemctl here
    return calls


class _Calls(list):
    pass


@pytest.fixture
def ruleset(monkeypatch):
    """Seam the backend commands: record (argv, data), answer (0, b'')."""
    calls = _Calls()
    state = {"answer": (0, b"")}

    def run(argv, data=None):
        calls.append((tuple(argv), data))
        return state["answer"]

    monkeypatch.setattr(R, "_ruleset_run", run)
    calls.answer = lambda code, out=b"": state.update(answer=(code, out))
    return calls


def _events():
    return [e.data for e in J.load("admin").events if e.kind == "config_file"]


def test_arm_ruleset_writes_root_s_state_then_starts_the_timer(started):
    token, how = R.arm_ruleset("nftables", b"flush ruleset\ntable inet f {}\n", 120)
    assert how == "systemd" and started == [(token, 120)]
    p = R.STATE_DIR / f"{token}.json"
    assert oct(p.stat().st_mode & 0o777) == "0o600" and oct(R.STATE_DIR.stat().st_mode & 0o777) == "0o700"
    state = json.loads(p.read_text())
    assert state["kind"] == "ruleset" and state["backend"] == "nftables" and state["seconds"] == 120
    assert base64.b64decode(state["snapshot"]) == b"flush ruleset\ntable inet f {}\n"


def test_an_unknown_backend_is_refused_and_arms_nothing(started):
    with pytest.raises(ValueError):
        R.arm_ruleset("pf", b"x", 120)
    assert started == [] and not list(R.STATE_DIR.glob("*.json"))


@pytest.mark.parametrize("seconds", [29, 601])
def test_the_ruleset_delay_is_bounded(started, seconds):
    with pytest.raises(ValueError):
        R.arm_ruleset("nftables", b"x", seconds)


def test_fire_feeds_the_snapshot_to_the_backend_restore(started, ruleset):
    snap = b"flush ruleset\ntable inet f { chain c { } }\n"
    token, _how = R.arm_ruleset("nftables", snap, 120)
    assert R.fire(token) == 0
    assert ruleset == [(("nft", "-f", "-"), snap)]           # the former ruleset put back, verbatim
    assert R.fire(token) == 0 and ruleset == [(("nft", "-f", "-"), snap)]   # once: the state was taken


def test_a_failed_restore_is_reported(started, ruleset):
    ruleset.answer(1, b"")
    token, _how = R.arm_ruleset("iptables", b"*filter\nCOMMIT\n", 120)
    assert R.fire(token) == 1


def test_kept_the_timer_finds_nothing(started, ruleset):
    token, _how = R.arm_ruleset("nftables", b"x", 120)
    assert R.keep(token) is True
    assert R.fire(token) == 0 and ruleset == []              # nothing restored
    assert R.keep(token) is False                            # too late, or already kept


def test_now_and_gone(started, ruleset):
    token, _how = R.arm_ruleset("nftables", b"x", 120)
    assert R.now(token) == "done" and ruleset == [(("nft", "-f", "-"), b"x")]
    assert R.now(token) == "gone" and ruleset == [(("nft", "-f", "-"), b"x")]


def test_a_state_left_too_long_is_not_acted_on(started, ruleset, monkeypatch):
    real = R.time.time
    token, _how = R.arm_ruleset("nftables", b"x", 120)
    monkeypatch.setattr(R.time, "time", lambda: real() + R._STALE + 1)
    assert R.fire(token) == 3 and ruleset == []              # the reboot already reloaded the boot config


def test_a_ruleset_rollback_reads_in_the_journal(started, ruleset):
    token, _how = R.arm_ruleset("nftables", b"x", 120)
    R.fire(token)
    assert any(d.get("op") == "rollback" and d.get("tool") == "nftables" and d.get("path") == "ruleset:nftables"
               for d in _events())


def test_kept_is_journaled_under_the_backend(started, ruleset):
    token, _how = R.arm_ruleset("iptables", b"x", 120)
    R.keep(token)
    assert any(d.get("op") == "rollback_kept" and d.get("tool") == "iptables" and d.get("path") == "ruleset:iptables"
               for d in _events())


# --- capture ---------------------------------------------------------------

def test_capture_prefixes_a_flush_for_nftables(ruleset):
    ruleset.answer(0, b"table inet filter { }\n")
    assert R.capture_ruleset("nftables") == b"flush ruleset\ntable inet filter { }\n"
    assert ruleset[-1][0] == ("nft", "list", "ruleset")


def test_capture_iptables_has_no_flush_prefix(ruleset):
    ruleset.answer(0, b"*filter\nCOMMIT\n")
    assert R.capture_ruleset("iptables") == b"*filter\nCOMMIT\n"
    assert ruleset[-1][0] == ("iptables-save",)


def test_capture_returns_none_when_the_ruleset_cannot_be_read(ruleset):
    ruleset.answer(1, b"")
    assert R.capture_ruleset("nftables") is None


def test_capture_rejects_an_unknown_backend():
    with pytest.raises(ValueError):
        R.capture_ruleset("pf")


# --- the ufw switch (lot 3): a command-pair revert, not a ruleset snapshot ---

def test_arm_ufw_writes_the_revert_name_not_a_command(started):
    token, how = R.arm_ufw("disable", 120)
    assert how == "systemd" and started == [(token, 120)]
    state = json.loads((R.STATE_DIR / f"{token}.json").read_text())
    assert state["kind"] == "ufw" and state["revert"] == "disable" and state["seconds"] == 120
    assert "snapshot" not in state and "backend" not in state      # ufw is not a raw ruleset


def test_arm_ufw_refuses_a_revert_outside_the_closed_set(started):
    with pytest.raises(ValueError):
        R.arm_ufw("reset", 120)
    assert started == [] and not list(R.STATE_DIR.glob("*.json"))


def test_fire_runs_the_opposite_ufw_subcommand(started, ruleset):
    # an enable was made → the revert is a disable
    token, _how = R.arm_ufw("disable", 120)
    assert R.fire(token) == 0
    assert ruleset == [(("ufw", "--force", "disable"), None)]       # --force: the timer never waits on a prompt


def test_fire_re_enables_after_a_disable(started, ruleset):
    token, _how = R.arm_ufw("enable", 120)
    assert R.fire(token) == 0
    assert ruleset == [(("ufw", "--force", "enable"), None)]


def test_a_failed_ufw_revert_is_reported(started, ruleset):
    ruleset.answer(1, b"")
    token, _how = R.arm_ufw("disable", 120)
    assert R.fire(token) == 1


def test_ufw_kept_runs_no_command(started, ruleset):
    token, _how = R.arm_ufw("disable", 120)
    assert R.keep(token) is True
    assert R.fire(token) == 0 and ruleset == []


def test_ufw_now_and_gone(started, ruleset):
    token, _how = R.arm_ufw("enable", 120)
    assert R.now(token) == "done" and ruleset == [(("ufw", "--force", "enable"), None)]
    assert R.now(token) == "gone"


def test_a_ufw_state_left_too_long_is_not_acted_on(started, ruleset, monkeypatch):
    real = R.time.time
    token, _how = R.arm_ufw("disable", 120)
    monkeypatch.setattr(R.time, "time", lambda: real() + R._STALE + 1)
    assert R.fire(token) == 3 and ruleset == []        # a reboot since: ufw's ENABLED= persists


def test_a_ufw_rollback_reads_in_the_journal(started, ruleset):
    token, _how = R.arm_ufw("disable", 120)
    R.fire(token)
    assert any(d.get("op") == "rollback" and d.get("tool") == "ufw" and d.get("path") == "ufw:disable"
               for d in _events())


# --- ufw default-policy and logging reverts (lot 3, 24 December 2026): the
#     prior value ufw had, built from a closed enum, not a fixed opposite ---

def test_ufw_argv_builds_a_default_policy_revert():
    assert R._ufw_argv("default:allow:incoming") == ("ufw", "default", "allow", "incoming")


def test_ufw_argv_builds_a_logging_revert():
    assert R._ufw_argv("logging:off") == ("ufw", "logging", "off")


@pytest.mark.parametrize("revert", ["default:evil:incoming", "default:allow:sideways", "default:allow",
                                    "logging:screaming", "logging:off:extra", "logging: rm -rf", "whatever"])
def test_ufw_argv_rejects_anything_outside_the_enums(revert):
    assert R._ufw_argv(revert) is None


def test_arm_ufw_accepts_a_default_policy_revert(started):
    token, _how = R.arm_ufw("default:allow:incoming", 120)
    state = json.loads((R.STATE_DIR / f"{token}.json").read_text())
    assert state["kind"] == "ufw" and state["revert"] == "default:allow:incoming"


def test_fire_restores_the_prior_default_policy(started, ruleset):
    # default deny incoming was set → the revert puts the prior policy back
    token, _how = R.arm_ufw("default:allow:incoming", 120)
    assert R.fire(token) == 0
    assert ruleset == [(("ufw", "default", "allow", "incoming"), None)]


def test_fire_restores_the_prior_logging_level(started, ruleset):
    token, _how = R.arm_ufw("logging:off", 120)
    assert R.fire(token) == 0
    assert ruleset == [(("ufw", "logging", "off"), None)]
