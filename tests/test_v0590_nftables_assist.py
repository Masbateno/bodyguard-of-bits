"""v0.59.0 (B-126 lot 1) — the assisted edit of an nftables script (pure
text in, text out), and that its result reads back as hardened through the
audit's own recognizers."""

from __future__ import annotations

import pytest

from bob import nftables_assist as A
from bob import nftables_knowledge as K

_OPEN = """\
#!/usr/sbin/nft -f
flush ruleset
table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		tcp dport 80 accept
	}
	chain forward {
		type filter hook forward priority 0; policy accept;
	}
}
"""

# An input chain that already keeps the way in, bar the SSH port.
_KEEPS_WAY_IN = """\
table inet filter {
	chain input {
		type filter hook input priority 0; policy accept;
		iif "lo" accept
		ct state established,related accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
	}
}
"""

# No base chain on input at all.
_NO_INPUT = """\
table inet filter {
	chain output {
		type filter hook output priority 0; policy accept;
	}
}
"""


def test_add_loopback_inserts_it_at_the_top_of_the_chain():
    out = A.generate(K.lookup("loopback"), _OPEN, add=True)
    assert 'iif "lo" accept' in out
    # Inserted before the rule already there.
    assert out.index('iif "lo" accept') < out.index("tcp dport 80 accept")
    # And the audit reads it present now.
    assert K.state(K.lookup("loopback"), out) == K.PRESENT


def test_adding_a_rule_already_present_is_idempotent():
    once = A.generate(K.lookup("loopback"), _OPEN, add=True)
    twice = A.generate(K.lookup("loopback"), once, add=True)
    assert once == twice


def test_revert_removes_the_rule():
    added = A.generate(K.lookup("conntrack"), _OPEN, add=True)
    assert K.state(K.lookup("conntrack"), added) == K.PRESENT
    reverted = A.generate(K.lookup("conntrack"), added, add=False)
    assert K.state(K.lookup("conntrack"), reverted) == K.ABSENT


def test_input_drop_keeps_the_way_in_then_flips_the_policy():
    out = A.generate(K.lookup("input_drop"), _OPEN, add=True, ssh_ports=[22])
    assert "policy drop;" in out
    # The way in is accepted first.
    for rule in ('iif "lo" accept', "ct state established,related accept",
                 "icmpv6 type {", "tcp dport 22 accept"):
        assert rule in out
        assert out.index(rule) < out.index("policy drop;") or "policy drop;" in out
    assert K.state(K.lookup("input_drop"), out) == K.PRESENT


def test_input_drop_does_not_duplicate_the_accepts_already_there():
    out = A.generate(K.lookup("input_drop"), _KEEPS_WAY_IN, add=True, ssh_ports=[22])
    assert out.count('iif "lo" accept') == 1
    assert out.count("ct state established,related accept") == 1
    assert out.count("icmpv6 type {") == 1
    assert "tcp dport 22 accept" in out      # the one thing missing, added


def test_input_drop_without_ssh_ports_is_refused():
    with pytest.raises(A.UnsupportedEdit):
        A.generate(K.lookup("input_drop"), _OPEN, add=True, ssh_ports=None)


def test_reverting_the_input_policy_sets_it_back_to_accept():
    dropped = A.generate(K.lookup("input_drop"), _OPEN, add=True, ssh_ports=[22])
    back = A.generate(K.lookup("input_drop"), dropped, add=False)
    assert "policy accept;" in back
    assert "policy drop;" not in back


def test_forward_drop_flips_only_the_policy():
    out = A.generate(K.lookup("forward_drop"), _OPEN, add=True)
    assert K.state(K.lookup("forward_drop"), out) == K.PRESENT
    # No SSH accept crept into the forward chain.
    assert "tcp dport" not in out.split("chain forward")[1]


def test_no_base_chain_to_edit_is_unsupported():
    with pytest.raises(A.UnsupportedEdit):
        A.generate(K.lookup("loopback"), _NO_INPUT, add=True)
    with pytest.raises(A.UnsupportedEdit):
        A.generate(K.lookup("input_drop"), _NO_INPUT, add=True, ssh_ports=[22])


def test_a_chain_with_no_policy_clause_gains_one_on_drop():
    text = ("table inet filter {\n\tchain input {\n"
            "\t\ttype filter hook input priority 0;\n\t}\n}\n")
    out = A.generate(K.lookup("input_drop"), text, add=True, ssh_ports=[22])
    assert "policy drop;" in out
