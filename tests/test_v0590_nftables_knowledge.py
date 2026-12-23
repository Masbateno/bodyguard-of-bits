"""v0.59.0 (B-126 lot 1) — the nftables hardening catalogue and its recognizers.

The recognizers are the audit's own (iptables_nftables), reused: these tests
check the catalogue binding, the present/absent/unknown reading on ruleset
text, and the finding→entry bridge (B-124).
"""

from __future__ import annotations

from bob import nftables_knowledge as nk

# A restrictive input chain: loopback, conntrack, SSH, drop policy, and a
# forward chain also at drop, with the ICMPv6 neighbour-discovery accept.
_HARDENED = """\
table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
		tcp dport 22 accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
}
"""

# An open ruleset: an input chain that accepts by default, nothing else.
_OPEN = """\
table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
	}
}
"""

# No input base chain at all.
_NO_INPUT = """\
table inet filter {
	chain output {
		type filter hook output priority 0; policy accept;
	}
}
"""


def test_the_catalogue_is_the_closed_set_decided():
    keys = [r.key for r in nk.rules()]
    assert keys == ["loopback", "conntrack", "icmpv6_nd", "input_drop", "forward_drop"]


def test_every_entry_is_well_formed():
    for r in nk.rules():
        assert r.kind in ("rule", "policy")
        assert r.hook in nk.GROUPS
        assert r.recognizer in nk._RECOGNIZERS
        assert r.families                      # never empty
        assert r.text_key("what") == f"nft_kb.{r.key}.what"


def test_keys_are_unique():
    keys = [r.key for r in nk.rules()]
    assert len(keys) == len(set(keys))


def test_lookup_finds_an_entry_and_misses_a_stranger():
    assert nk.lookup("loopback").recognizer == "loopback"
    assert nk.lookup("not-a-key") is None


def test_only_the_input_policy_asks_to_keep_the_way_in():
    lockout = {r.key for r in nk.rules() if r.lockout}
    assert lockout == {"input_drop"}
    assert nk.lookup("input_drop").needs == ("ssh_ports",)


def test_a_hardened_ruleset_satisfies_every_rule():
    for r in nk.rules():
        assert nk.state(r, _HARDENED) == nk.PRESENT, r.key


def test_an_open_ruleset_misses_the_input_hardening():
    assert nk.state(nk.lookup("loopback"), _OPEN) == nk.ABSENT
    assert nk.state(nk.lookup("conntrack"), _OPEN) == nk.ABSENT
    assert nk.state(nk.lookup("icmpv6_nd"), _OPEN) == nk.ABSENT
    assert nk.state(nk.lookup("input_drop"), _OPEN) == nk.ABSENT


def test_no_input_chain_leaves_the_input_policy_unknown():
    # Nothing on the hook to make restrictive; the edit would have to create it.
    assert nk.state(nk.lookup("input_drop"), _NO_INPUT) == nk.UNKNOWN
    # And no forward chain either.
    assert nk.state(nk.lookup("forward_drop"), _NO_INPUT) == nk.UNKNOWN


def test_a_missing_forward_chain_is_unknown_not_absent():
    # _OPEN has an input chain but no forward one.
    assert nk.state(nk.lookup("forward_drop"), _OPEN) == nk.UNKNOWN


def test_each_entry_declares_the_findings_it_answers():
    # The bridge itself (finding → entry) is built in config_files.edit_targets;
    # here, that each entry carries the right audit finding keys.
    assert nk.lookup("loopback").findings == ("firewall_iptables.no_loopback",)
    assert nk.lookup("conntrack").findings == ("firewall_iptables.no_conntrack",)
    assert nk.lookup("input_drop").findings == ("firewall_iptables.input_accept",)
    assert nk.lookup("forward_drop").findings == ("firewall_iptables.forward_accept",)
    # The ICMPv6 entry answers no single finding of its own.
    assert nk.lookup("icmpv6_nd").findings == ()
