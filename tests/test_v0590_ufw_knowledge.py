"""v0.59.0 (B-126 lot 2) — the ufw hardening catalogue: its closed set, the
status read (as the audit reads it), the present/absent/unknown recognizers,
and the ufw command each action applies (keeping the way in)."""

from __future__ import annotations

from bob import ufw_knowledge as uk

_ACTIVE_HARDENED = """\
Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip
"""

_ACTIVE_OPEN = """\
Status: active
Logging: off
Default: allow (incoming), allow (outgoing), disabled (routed)
"""

_INACTIVE = "Status: inactive\n"


def test_the_catalogue_is_the_closed_set_decided():
    assert [a.key for a in uk.actions()] == ["enable", "deny_incoming", "logging"]


def test_every_entry_is_well_formed():
    for a in uk.actions():
        assert a.recognizer in uk._RECOGNIZERS
        assert a.text_key("what") == f"ufw_kb.{a.key}.what"


def test_only_the_lockout_actions_keep_the_way_in():
    lockout = {a.key for a in uk.actions() if a.lockout}
    assert lockout == {"enable", "deny_incoming"}
    assert uk.lookup("enable").needs == ("ssh_ports",)
    assert uk.lookup("deny_incoming").needs == ("ssh_ports",)
    assert uk.lookup("logging").needs == ()


def test_read_status_parses_the_three_facts():
    s = uk.read_status(_ACTIVE_HARDENED)
    assert (s.active, s.incoming, s.logging) == (True, "deny", "low")
    s = uk.read_status(_ACTIVE_OPEN)
    assert (s.active, s.incoming, s.logging) == (True, "allow", "off")
    s = uk.read_status(_INACTIVE)
    assert (s.active, s.incoming, s.logging) == (False, "unknown", "unknown")


def test_a_hardened_active_ufw_satisfies_every_action():
    s = uk.read_status(_ACTIVE_HARDENED)
    for a in uk.actions():
        assert uk.state(a, s) == uk.PRESENT, a.key


def test_an_open_active_ufw_misses_the_policy_and_logging():
    s = uk.read_status(_ACTIVE_OPEN)
    assert uk.state(uk.lookup("enable"), s) == uk.PRESENT          # it is active
    assert uk.state(uk.lookup("deny_incoming"), s) == uk.ABSENT
    assert uk.state(uk.lookup("logging"), s) == uk.ABSENT


def test_an_inactive_ufw_misses_enable_and_leaves_the_rest_unknown():
    s = uk.read_status(_INACTIVE)
    assert uk.state(uk.lookup("enable"), s) == uk.ABSENT
    assert uk.state(uk.lookup("deny_incoming"), s) == uk.UNKNOWN
    assert uk.state(uk.lookup("logging"), s) == uk.UNKNOWN


def test_enable_keeps_the_ssh_ports_then_enables():
    cmd = uk.command(uk.lookup("enable"), ssh_ports=[22])
    assert "allow 22/tcp" in cmd and "ufw --force enable" in cmd
    assert cmd.index("allow 22/tcp") < cmd.index("enable")


def test_enable_without_ssh_ports_builds_no_command():
    assert uk.command(uk.lookup("enable"), ssh_ports=None) is None


def test_deny_incoming_allows_ssh_first_then_sets_the_policy():
    cmd = uk.command(uk.lookup("deny_incoming"), ssh_ports=[22, 2222])
    assert cmd == "sudo ufw allow 22/tcp && sudo ufw allow 2222/tcp && sudo ufw default deny incoming"


def test_deny_incoming_without_ssh_ports_is_refused():
    assert uk.command(uk.lookup("deny_incoming"), ssh_ports=None) is None


def test_logging_turns_logging_on():
    assert uk.command(uk.lookup("logging")) == "sudo ufw logging low"


def test_each_entry_declares_the_finding_it_answers():
    assert uk.lookup("enable").findings == ("firewall.inactive",)
    assert uk.lookup("deny_incoming").findings == ("firewall.policy_open",)
    assert uk.lookup("logging").findings == ("firewall.logging_off",)


# --------------------------------------------------------------------------
# ufw wired into --manage-config as the ninth, command-only tool
# --------------------------------------------------------------------------

def test_ufw_is_the_ninth_managed_tool_and_a_command_tool():
    from bob import config_files as C
    assert C.TOOLS[8] == "ufw"
    assert C.TOOLS.count("ufw") == 1
    assert C.files("ufw") == []                 # no files: a command tool


def test_without_ufw_the_tool_is_unavailable(monkeypatch):
    from bob import config_files as C
    monkeypatch.setattr(C.shutil, "which", lambda name: None if name == "ufw" else "/bin/" + name)
    assert C.available("ufw") == "no_ufw"


def test_edit_ufw_is_a_team_edit_attribute():
    from bob import config_files as C
    from bob import team
    assert "edit:ufw" in team.EDIT_ATTRIBUTES
    assert C.ATTRIBUTES["ufw"] == "edit:ufw"
