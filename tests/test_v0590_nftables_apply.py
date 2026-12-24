"""v0.59.0 (B-126 lot 3) — the served nftables live apply, the ruleset rollback
armed first (config_files.apply_nftables_guarded).

No firewall is touched and no timer started: ``_run``, ``_active`` and
``config_rollback``'s capture/arm are seams. The order matters — read the live
ruleset, arm its rollback, then load the file — so one recorder keeps the steps
in sequence.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import config_files as C
from bob import config_rollback as R

_PATH = "/etc/nftables.conf"


def _t(key, **kw):
    return key


@pytest.fixture
def firewall(monkeypatch):
    steps = []
    monkeypatch.setattr(C, "_root", lambda: True)
    monkeypatch.setattr(C, "_require_caller_full_sudo", lambda: None)
    monkeypatch.setattr(C, "shutil", C.shutil)
    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/sbin/nft" if name == "nft" else None)
    monkeypatch.setattr(C, "nftables_conf_path", lambda: Path(_PATH))
    monkeypatch.setattr(C, "_active", lambda unit: False)        # firewalld not running
    monkeypatch.setattr(C, "load_settings", lambda: type("S", (), {"rollback": 120})())
    monkeypatch.setattr(C, "_run", lambda argv, *, err_only=False: steps.append(list(argv)) or (0, ""))

    def capture(backend):
        steps.append(("CAPTURE", backend))
        return b"flush ruleset\ntable inet filter { }\n"
    monkeypatch.setattr(R, "capture_ruleset", capture)

    def arm(backend, snapshot, seconds):
        steps.append(("ARM", backend, seconds, snapshot[:13]))
        return "f" * 32, "systemd"
    monkeypatch.setattr(R, "arm_ruleset", arm)
    return steps


def test_capture_then_arm_then_load(firewall):
    got = C.apply_nftables_guarded(_PATH, _t)
    assert firewall == [("CAPTURE", "nftables"),
                        ("ARM", "nftables", 120, b"flush ruleset"),
                        ["nft", "-f", _PATH]]
    assert got == {"token": "f" * 32, "how": "systemd", "seconds": 120, "code": 0, "last": ""}


def test_firewalld_running_refuses_and_touches_nothing(firewall, monkeypatch):
    monkeypatch.setattr(C, "_active", lambda unit: unit == "firewalld.service")
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "nft_firewalld"
    assert firewall == []


def test_an_iptables_nft_ruleset_refuses_the_live_load(firewall, monkeypatch):
    # ufw/docker/iptables manage the live ruleset via iptables-nft (a standard
    # iptables table in the ip family) → refuse, as under firewalld.
    monkeypatch.setattr(R, "capture_ruleset",
                        lambda backend: b"flush ruleset\ntable ip filter {\n\tchain INPUT { }\n}\n")
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "nft_iptables"
    assert ["nft", "-f", _PATH] not in firewall                  # nothing loaded


def test_the_managed_by_iptables_nft_warning_also_refuses(firewall, monkeypatch):
    monkeypatch.setattr(R, "capture_ruleset",
                        lambda backend: b"flush ruleset\n# Warning: table ip filter is managed by iptables-nft, do not touch!\n")
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "nft_iptables"


def test_the_iptables_nft_detector_spares_a_native_nft_ruleset():
    # the user's own nft ruleset (inet family, or a custom ip table) is not
    # iptables-nft and must not be flagged; the compat tables (ip/ip6 filter,
    # nat, …) and nft's warning are.
    assert not C._ruleset_has_iptables_nft("flush ruleset\ntable inet filter { }\n")
    assert not C._ruleset_has_iptables_nft("table ip my_vpn { }\n")
    assert C._ruleset_has_iptables_nft("table ip filter { }\n")
    assert C._ruleset_has_iptables_nft("table ip6 nat { }\n")
    assert C._ruleset_has_iptables_nft("# Warning: table ip filter is managed by iptables-nft, do not touch!")


def test_a_path_other_than_the_managed_script_is_refused(firewall):
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded("/tmp/evil.conf", _t)
    assert exc.value.key == "nft_not_managed_path"
    assert firewall == []


def test_an_unreadable_ruleset_will_not_load_blind(firewall, monkeypatch):
    monkeypatch.setattr(R, "capture_ruleset", lambda backend: None)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "nft_capture_failed"
    # captured nothing to roll back to → nothing armed, nothing loaded
    assert not any(s == ["nft", "-f", _PATH] for s in firewall)


def test_an_arming_failure_leaves_the_ruleset_unloaded(firewall, monkeypatch):
    def refuse(backend, snapshot, seconds):
        raise OSError("systemd-run: refused")
    monkeypatch.setattr(R, "arm_ruleset", refuse)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "nft_unarmed"
    assert ["nft", "-f", _PATH] not in firewall      # captured, but never loaded


def test_not_root_is_refused(firewall, monkeypatch):
    monkeypatch.setattr(C, "_root", lambda: False)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "needs_root"


def test_a_missing_nft_is_refused(firewall, monkeypatch):
    monkeypatch.setattr(C.shutil, "which", lambda name: None)
    with pytest.raises(C.ConfigError) as exc:
        C.apply_nftables_guarded(_PATH, _t)
    assert exc.value.key == "unavailable_no_nft"


def test_the_perimeter_can_refuse(firewall, monkeypatch):
    from bob import team
    monkeypatch.setattr(team, "gate", lambda *a, **k: False)
    assert C.apply_nftables_guarded(_PATH, _t) is None
    assert ["nft", "-f", _PATH] not in firewall


def test_apply_nftables_guarded_is_a_served_dialog():
    # a write, so a dialog (perimeter + access confirmation are root's); only a
    # file path crosses (the function checks it is the managed script).
    from bob import _collector as col
    op = col._SCREENS["config_files.apply_nftables_guarded"]
    assert op.module == "bob.config_files" and op.target == "apply_nftables_guarded" and op.dialog is True
    assert set(op.kwargs) == {"path"} and op.kwargs["path"]("/etc/nftables.conf")
    assert op.sites == (("bob.config_files", "apply_nftables_guarded"),)