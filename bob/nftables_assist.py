"""v0.59.0 (B-126 lot 1) — the assisted edit of an nftables script: one of the
closed catalogue's hardening rules added to, or reverted from, the text of
``/etc/nftables.conf``.

Pure: the file's text and the catalogue entry in, a text out. The screens are
in ``bob/tui/`` (lot 4); the write goes through ``config_files`` (root, the
text checked by ``nft -c -f`` on a copy first), then the reload — the live
apply under ``arm_ruleset`` — is a step of its own (lot 3), never run here.

Decided with the user (23 December 2026):

* the edit works **only on a base chain already there**. BOB does not create a
  table or a chain, nor bootstrap a firewall: with no ip/inet base chain on the
  hook the edit is :class:`UnsupportedEdit` and is not offered — the same
  conservatism the audit's own fix keeps (``_input_default_deny`` returns no
  command without a target);
* a hardening rule is inserted **at the top of the chain**, right after its
  header, so the way in is accepted before anything already there refuses;
* a restrictive **input** policy keeps the operator's way in first — loopback,
  established/related, the ICMPv6 neighbour discovery IPv6 needs, and the SSH
  ports — inserting any that are missing before the policy is flipped. Without
  the SSH ports it is :class:`UnsupportedEdit`: a drop that might cut sshd is
  no edit (as ``_input_default_deny`` declines without them).

Idempotent: adding a rule already present, or reverting one absent, returns the
text unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bob import nftables_knowledge as K
from bob.checks.iptables_nftables import _ICMPV6_NEEDED

#: The canonical form of each rule-kind entry, as the audit writes it.
_TEMPLATES = {
    "loopback": 'iif "lo" accept',
    "conntrack": "ct state established,related accept",
    "icmpv6_nd": f"icmpv6 type {{ {_ICMPV6_NEEDED} }} accept",
}
#: What a rule-kind entry looks like when already present, for the revert.
_REMOVE = {
    "loopback": re.compile(r'iif(?:name)?\s+"?lo"?\b.*\baccept\b', re.IGNORECASE),
    "conntrack": re.compile(r"ct\s+state\b.*\bestablished\b.*\baccept\b", re.IGNORECASE),
    "icmpv6_nd": re.compile(r"icmpv6\s+type\b.*nd-neighbor.*\baccept\b", re.IGNORECASE),
}

_HEADER_RE = re.compile(r"\btype\s+\w+\s+hook\s+(\w+)\b")
_POLICY_RE = re.compile(r"\bpolicy\s+(\w+)")


class UnsupportedEdit(Exception):
    """The edit cannot be made on this file (no base chain to edit, or the way
    in cannot be kept). It is not offered rather than written wrong. It carries
    a locale key (``self.key``) and its variables so a screen can say why
    without re-deriving it (``nft_kb_ui.<key>``)."""

    def __init__(self, key: str, **kw):
        super().__init__(key)
        self.key = key
        self.vars = kw


@dataclass(frozen=True)
class _Chain:
    family: str
    table: str
    name: str
    hook: str
    #: line index of the ``type … hook … [policy …];`` header line.
    header: int
    #: line index of the chain's closing ``}``.
    close: int
    #: the indentation a rule of this chain carries.
    indent: str
    policy: str


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _chains(lines: "list[str]") -> "list[_Chain]":
    """Every base chain (one with a ``hook``) of the script, with the line
    indices a rule insertion and a policy change need."""
    out: "list[_Chain]" = []
    family = table = name = hook = None
    header = policy = indent = None
    depth = 0
    for i, line in enumerate(lines):
        s = line.strip()
        if name is None:
            m = re.match(r"table\s+(\w+)\s+(\S+)\s*\{", s)
            if m:
                family, table = m.group(1), m.group(2)
                continue
            m = re.match(r"chain\s+(\S+)\s*\{", s)
            if m and table:
                name, header, policy, hook = m.group(1), None, "ACCEPT", None
                indent = _indent_of(line) + "\t"
                depth = 1
            else:
                m = re.match(r"\}", s)
                if m:
                    table = family = None
            continue
        depth += s.count("{") - s.count("}")
        if header is None:
            hm = _HEADER_RE.search(s)
            if hm:
                header = i
                hook = hm.group(1).lower()
                pm = _POLICY_RE.search(s)
                policy = pm.group(1).upper() if pm else "ACCEPT"
                ind = _indent_of(line)
                if ind:
                    indent = ind
        if depth <= 0:
            if header is not None:
                out.append(_Chain(family, table, name, hook, header, i, indent, policy))
            name = header = None
    return out


def _locate(lines: "list[str]", hook: str, families: "tuple[str, ...]") -> "_Chain | None":
    """The first base chain of *families* on *hook* — the one a fix targets
    (as :func:`_nft_hook_target` picks it)."""
    return next((c for c in _chains(lines) if c.hook == hook and c.family in families), None)


def _chain_text(lines: "list[str]", ch: "_Chain") -> str:
    return "\n".join(lines[ch.header : ch.close])


def _insert_top(lines: "list[str]", ch: "_Chain", new_rules: "list[str]") -> "list[str]":
    """Insert *new_rules* right after the chain header, in order."""
    at = ch.header + 1
    lines[at:at] = [ch.indent + r for r in new_rules]
    return lines


def _present(key: str, chain_text: str) -> bool:
    if key == "loopback":
        return K._nft_has_loopback(chain_text)
    if key == "conntrack":
        return K._nft_has_conntrack(chain_text)
    if key == "icmpv6_nd":
        return K._nd_accepted(chain_text)
    return False


def _way_in_rules(ch: "_Chain", chain_text: str, ssh_ports: "list[int]") -> "list[str]":
    """The accepts missing from *ch* that a drop policy must keep: loopback,
    established/related, ICMPv6 neighbour discovery (inet/ip6 only), the SSH
    ports — each only if absent, in that order."""
    missing: "list[str]" = []
    for key in ("loopback", "conntrack"):
        if not _present(key, chain_text):
            missing.append(_TEMPLATES[key])
    if ch.family in ("inet", "ip6") and not _present("icmpv6_nd", chain_text):
        missing.append(_TEMPLATES["icmpv6_nd"])
    for port in sorted(set(ssh_ports)):
        if not re.search(rf"\btcp\s+dport\s+{port}\b.*\baccept\b", chain_text):
            missing.append(f"tcp dport {port} accept")
    return missing


def _set_policy_line(line: str, want: str) -> str:
    """Set the header line's policy to *want* (drop/accept), adding the clause
    when the chain states none (a base chain defaults to accept)."""
    if _POLICY_RE.search(line):
        return _POLICY_RE.sub(f"policy {want}", line, count=1)
    if want == "accept":
        return line                              # no policy clause means accept already
    return line.rstrip() + f" policy {want};"


def _join(lines: "list[str]") -> str:
    return "\n".join(lines) + "\n"


def generate(rule: "K.Rule", text: str, *, add: bool, ssh_ports: "list[int] | None" = None) -> str:
    """*text* edited to add (``add=True``) or revert (``add=False``) *rule*.

    Raises :class:`UnsupportedEdit` when there is no base chain to edit, or an
    input drop is asked with no SSH port to keep.
    """
    lines = text.splitlines()
    ch = _locate(lines, rule.hook, rule.families)
    if ch is None:
        raise UnsupportedEdit("no_chain", hook=rule.hook)

    if rule.kind == "policy":
        if add and rule.hook == "input":
            if ssh_ports is None:
                raise UnsupportedEdit("no_ssh_ports")
            missing = _way_in_rules(ch, _chain_text(lines, ch), ssh_ports)
            lines = _insert_top(lines, ch, missing)   # header index unchanged (inserted after it)
        lines[ch.header] = _set_policy_line(lines[ch.header], "drop" if add else "accept")
        return _join(lines)

    # rule kind
    chain_text = _chain_text(lines, ch)
    if add:
        if _present(rule.key, chain_text):
            return _join(lines)                       # idempotent
        lines = _insert_top(lines, ch, [_TEMPLATES[rule.key]])
        return _join(lines)
    # revert: drop every matching line within the chain
    pattern = _REMOVE[rule.key]
    kept = [ln for i, ln in enumerate(lines)
            if not (ch.header < i < ch.close and pattern.search(ln))]
    return _join(kept)
