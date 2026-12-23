"""v0.59.0 (B-126 lot 1) — nftables wired into bob --manage-config: the eighth
managed tool, its file discovered from the service, checked by nft -c, never
reloaded here (the live apply is armed, lot 3), and the audit→edit bridge."""

from __future__ import annotations

from pathlib import Path

import pytest

from bob import config_files as C


@pytest.fixture
def no_service(monkeypatch, tmp_path):
    """No nftables.service unit: the path falls back to /etc/nftables.conf."""
    monkeypatch.setattr(C, "_NFTABLES_UNITS", (tmp_path / "absent.service",))


def test_nftables_is_the_eighth_managed_tool():
    assert C.TOOLS[7] == "nftables"
    assert C.TOOLS.count("nftables") == 1


def test_the_path_comes_from_the_service_execstart(monkeypatch, tmp_path):
    unit = tmp_path / "nftables.service"
    unit.write_text("[Service]\nExecStart=/usr/sbin/nft -f /etc/sysconfig/nftables.conf\n",
                    encoding="utf-8")
    monkeypatch.setattr(C, "_NFTABLES_UNITS", (unit,))
    assert C.nftables_conf_path() == Path("/etc/sysconfig/nftables.conf")


def test_the_path_falls_back_when_the_service_is_silent(no_service):
    assert C.nftables_conf_path() == C._NFTABLES_CONF == Path("/etc/nftables.conf")


def test_files_lists_the_one_script_as_a_main_nftables_file(no_service):
    found = C.files("nftables")
    assert len(found) == 1
    f = found[0]
    assert (f.tool, f.role, f.kind) == ("nftables", "main", "nftables")
    assert f.path == Path("/etc/nftables.conf")


def test_without_nft_the_tool_is_unavailable(monkeypatch):
    monkeypatch.setattr(C.shutil, "which", lambda name: None if name == "nft" else "/bin/" + name)
    assert C.available("nftables") == "no_nft"


def test_validate_checks_with_nft_c(monkeypatch):
    seen = {}

    def fake_run(argv, **k):
        seen["argv"] = argv
        return 0, ""

    monkeypatch.setattr(C.shutil, "which", lambda name: "/usr/sbin/nft" if name == "nft" else None)
    monkeypatch.setattr(C, "_run", fake_run)
    f = C.File("nftables", Path("/etc/nftables.conf"), "main", "nftables", "readable")
    ok, said = C.validate(f, b"flush ruleset\n")
    assert ok and said == []
    assert seen["argv"][:3] == ["nft", "-c", "-f"]


def test_the_checker_names_nft_when_absent(monkeypatch):
    monkeypatch.setattr(C.shutil, "which", lambda name: None if name == "nft" else "/bin/" + name)
    assert C._checker("nftables") == "no_nft"


def test_the_live_apply_is_armed_not_an_ordinary_reload():
    assert C.reload_command("nftables") == (None, "reload_nftables_armed")


def test_the_bridge_maps_firewall_findings_to_the_catalogue():
    idx = C.edit_targets()
    assert C.EditTarget("nftables", "", "loopback") in idx["firewall_iptables.no_loopback"]
    assert C.EditTarget("nftables", "", "input_drop") in idx["firewall_iptables.input_accept"]
    assert C.EditTarget("nftables", "", "forward_drop") in idx["firewall_iptables.forward_accept"]


def test_edit_file_opens_the_nftables_script(no_service):
    f = C.edit_file(C.EditTarget("nftables", "", "loopback"))
    assert f is not None
    assert (f.tool, f.role) == ("nftables", "main")
