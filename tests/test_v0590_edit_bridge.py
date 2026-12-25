"""v0.59.0 (B-124, lot 1) — the reverse index audit finding → assisted edit.

``config_files.edit_targets()`` maps each finding key a knowledge directive
declares (ssh, samba, cups, kernel, nftables) to the ``EditTarget`` that sets it
right. The later lots (the audit screen jumping into ``--manage-config``)
consume it; here we hold its shape and that it stays consistent with the
knowledge modules it is built from.
"""

from __future__ import annotations

from datetime import datetime, timezone

from bob import compare
from bob import config_files as C


def _report(tmp_path, finding_keys, fixes=None):
    """A report with a state that keeps *finding_keys* (and optional *fixes*)."""
    report = tmp_path / "report.txt"
    report.write_text("audit\n")
    baseline = compare.AuditBaseline(
        timestamp=datetime.now(timezone.utc).isoformat(),
        score=7, alert_count=0, warn_count=len(finding_keys),
        finding_keys=list(finding_keys))
    compare.save_report_state(report, baseline, {}, fixes=fixes)
    return report


def test_an_ssh_server_directive_is_a_target():
    assert C.EditTarget("ssh", "sshd", "permitrootlogin") in C.edit_targets()["ssh.permit_root_login"]


def test_both_ssh_sides_are_scanned():
    # a client-side directive is reached only when the ssh side (not just sshd)
    # is scanned — the client config is a managed file of its own.
    assert C.EditTarget("ssh", "ssh", "forwardagent") in C.edit_targets()["ssh.client_forward_agent"]


def test_samba_cups_kernel_each_contribute():
    idx = C.edit_targets()
    assert C.EditTarget("samba", "", "server_min_protocol") in idx["samba.smb1_enabled"]
    assert C.EditTarget("kernel", "", "randomize_va_space") in idx["kernel_hardening.aslr"]
    # a finding two settings address: both are offered, in scan order.
    assert {t.directive for t in idx["cups.listen_exposed"]} >= {"listen", "port"}


def test_a_finding_with_no_directive_has_no_target():
    # a firewall finding sets no managed-file directive: no assisted edit.
    assert "firewall.ufw_disabled" not in C.edit_targets()


def test_the_help_names_exactly_the_jumpable_tools():
    """The "Set a finding right" help must name every tool the jump reaches
    and none it does not. A draft shipped the inverse — it listed grub (which
    has no target) and said the firewall is not listed (nftables has targets).
    This ties the help's positive clause to ``edit_targets()`` so the two
    cannot drift apart again."""
    import json
    from pathlib import Path

    import bob

    covered = {tgt.tool for targets in C.edit_targets().values() for tgt in targets}
    assert covered == {"ssh", "samba", "cups", "kernel", "nftables"}

    loc_dir = Path(bob.__file__).resolve().parent / "locales"
    # the positive clause (what IS jumpable) is everything up to where the
    # negative clause begins ("A finding about … is not listed here").
    for loc, cut in (("en", ". A finding about"), ("fr", ". Un constat sur")):
        body = json.loads((loc_dir / f"{loc}.json").read_text(encoding="utf-8")
                          )["screen_help"]["audit_edits"]["body"]
        positive = body.split(cut)[0]
        for tool in covered:
            assert tool in positive, (loc, tool)
        assert "grub" not in positive, loc   # grub has no target: never positive


def test_every_target_resolves_to_a_real_directive():
    """No target points at a directive its module cannot open — the index stays
    consistent with the directives it is built from."""
    from bob import cups_knowledge as CK
    from bob import grub_knowledge as GK
    from bob import nftables_knowledge as NK
    from bob import samba_knowledge as MK
    from bob import ssh_knowledge as SK
    from bob import sysctl_knowledge as YK
    for key, targets in C.edit_targets().items():
        assert targets, key
        for tgt in targets:
            if tgt.tool == "ssh":
                assert SK.lookup(tgt.side, tgt.directive) is not None, (key, tgt)
            elif tgt.tool == "nftables":
                # nftables' "directive" is a catalogue rule key, not a setting.
                assert NK.lookup(tgt.directive) is not None, (key, tgt)
            else:
                mod = {"samba": MK, "cups": CK, "kernel": YK, "grub": GK}[tgt.tool]
                assert any(s.key == tgt.directive for s in mod.settings()), (key, tgt)


# --- lot 2: the editable findings a report keeps -----------------------------------------------

def test_editable_findings_keeps_only_those_with_a_target(tmp_path):
    report = _report(tmp_path,
                     ["ssh.permit_root_login", "firewall.ufw_disabled", "kernel_hardening.aslr"])
    got = C.editable_findings(report)
    assert {f.key for f in got} == {"ssh.permit_root_login", "kernel_hardening.aslr"}
    by = {f.key: f for f in got}
    assert by["ssh.permit_root_login"].targets == C.edit_targets()["ssh.permit_root_login"]


def test_the_label_is_the_kept_message_else_the_key(tmp_path):
    report = _report(tmp_path, ["ssh.permit_root_login", "kernel_hardening.aslr"],
                     fixes=[{"key": "ssh.permit_root_login", "message": "Root login is enabled",
                             "cmd": "", "kind": "manual"}])
    by = {f.key: f for f in C.editable_findings(report)}
    assert by["ssh.permit_root_login"].label == "Root login is enabled"
    assert by["kernel_hardening.aslr"].label == "kernel_hardening.aslr"   # no message kept → the key


def test_a_key_kept_twice_is_offered_once(tmp_path):
    report = _report(tmp_path, ["kernel_hardening.aslr", "kernel_hardening.aslr"])
    assert [f.key for f in C.editable_findings(report)] == ["kernel_hardening.aslr"]


def test_no_editable_finding_is_an_empty_list(tmp_path):
    report = _report(tmp_path, ["firewall.ufw_disabled"])
    assert C.editable_findings(report) == []


def test_a_report_with_no_state_is_an_empty_list(tmp_path):
    report = tmp_path / "ghost.txt"
    report.write_text("audit\n")
    assert C.editable_findings(report) == []


# --- lot 3: the File a target opens --------------------------------------------------------------

def test_edit_file_picks_the_role_for_the_tool_and_side(monkeypatch, tmp_path):
    listing = {
        "ssh": [C.File("ssh", tmp_path / "sshd_config", "main", "sshd"),
                C.File("ssh", tmp_path / "ssh_config", "client", "ssh")],
        "kernel": [C.File("kernel", tmp_path / "20-x.conf", "sysctl_d", "sysctl"),
                   C.File("kernel", tmp_path / "99-hardening.conf", "bob", "sysctl")],  # BOB's own file
    }
    monkeypatch.setattr(C, "files", lambda tool, settings=None: listing.get(tool, []))
    assert C.edit_file(C.EditTarget("ssh", "sshd", "permitrootlogin")).role == "main"
    assert C.edit_file(C.EditTarget("ssh", "ssh", "forwardagent")).role == "client"
    # the kernel writes BOB's own sysctl file, not a (non-existent) main file.
    assert C.edit_file(C.EditTarget("kernel", "", "randomize_va_space")).role == "bob"


def test_edit_file_is_none_when_the_role_is_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(C, "files", lambda tool, settings=None: [])
    assert C.edit_file(C.EditTarget("ssh", "sshd", "permitrootlogin")) is None
