"""v0.59.0 (B-126 lot 1) — the nftables hardening rules ``bob --manage-config``
knows, and whether a ruleset satisfies each.

Asked by the user (23 December 2026): nftables (and ufw) in ``bob
--manage-config``, the model of SSH, Samba, CUPS. The catalogue is **closed**
(decided the same day): only the rules the audit already reads — a loopback
accept, an established/related accept, the ICMPv6 neighbour-discovery accept
IPv6 needs, a restrictive input policy (keeping the operator's way in), a
restrictive forward policy. An open rule editor would write rulesets the audit
cannot read back, which would break the doctrine of saying only what was
measured.

Two halves, never mixed:

* **the documentation** — the texts in the locales (``nft_kb.<key>.what``,
  ``.why``, ``.danger``, added in lot 4), the binding in
  ``bob/data/nftables_rules.json``;
* **what the ruleset says** — read by the audit's own recognizers
  (:mod:`bob.checks.iptables_nftables`, proven in network namespaces). The
  same nftables syntax serves ``/etc/nftables.conf`` (what lot 1 edits) and
  ``nft list ruleset`` (what lot 3 applies), so one recognizer reads both.

This module decides; it never reads the host and never imports curses. The
file's edit (lot 1) and the live apply under ``arm_ruleset`` (lot 3) build on
the catalogue here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from bob.checks.iptables_nftables import (
    _nd_accepted,
    _nft_base_chains,
    _nft_has_conntrack,
    _nft_has_loopback,
    _nft_policy,
)

DATA_FILE = Path(__file__).parent / "data" / "nftables_rules.json"
#: The hooks, in the order a screen shows them.
GROUPS = ("input", "forward")

#: A rule's state read from a ruleset text.
PRESENT = "present"
ABSENT = "absent"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Rule:
    """One catalogue entry: a hardening rule the audit reads, and how to edit it."""

    key: str
    #: rule | policy
    kind: str
    #: input | forward
    hook: str
    families: "tuple[str, ...]"
    recognizer: str
    findings: "tuple[str, ...]" = ()
    #: True when the apply can cut the operator off: it must keep the way in
    #: and go through arm_ruleset (lot 3).
    lockout: bool = False
    #: The parameters the apply asks for (e.g. ``ssh_ports``).
    needs: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"nft_kb.{self.key}.{part}"


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def rules() -> "list[Rule]":
    """The catalogue, in the order the screens show it."""
    return [Rule(e["key"], e["kind"], e["hook"], tuple(e["families"]), e["recognizer"],
                 tuple(e.get("findings", ())), e.get("lockout", False), tuple(e.get("needs", ())))
            for e in _data()["rules"]]


def lookup(key: str) -> "Rule | None":
    """A catalogue entry by its key."""
    return next((r for r in rules() if r.key == key), None)


def _restrictive(ruleset: str, hook: str, families: "tuple[str, ...]") -> str:
    """Whether *hook* refuses by default for *families* (the policy read as the
    audit reads it): PRESENT when restrictive, ABSENT when it accepts, UNKNOWN
    when no base chain of these families sits on the hook — there is nothing
    yet to make restrictive, which the edit would have to create."""
    if not [c for c in _nft_base_chains(ruleset, hook) if c["family"] in families]:
        return UNKNOWN
    policy = _nft_policy(ruleset, hook)
    if policy in ("DROP", "REJECT", "PARTIAL"):
        return PRESENT
    if policy == "ACCEPT":
        return ABSENT
    return UNKNOWN


#: Each recognizer name to the function that reads it. All read a ruleset text
#: (file or `nft list ruleset`) and never touch the host.
_RECOGNIZERS = {
    "loopback": lambda text, fams: PRESENT if _nft_has_loopback(text) else ABSENT,
    "conntrack": lambda text, fams: PRESENT if _nft_has_conntrack(text) else ABSENT,
    "nd": lambda text, fams: PRESENT if _nd_accepted(text) else ABSENT,
    "input_policy": lambda text, fams: _restrictive(text, "input", fams),
    "forward_policy": lambda text, fams: _restrictive(text, "forward", fams),
}


def state(rule: "Rule", ruleset: str) -> str:
    """Whether *ruleset* already satisfies *rule*: PRESENT, ABSENT or UNKNOWN."""
    return _RECOGNIZERS[rule.recognizer](ruleset, rule.families)
