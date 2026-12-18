"""v0.55.0 — B-109: no BOB source claims to ship a MAC profile it does not ship.

Found by an external review of 0.54.0 (18 December 2026): the header of
``bob/_sandbox.py`` said BOB "ships an AppArmor profile … the actual boundary
against malicious plugins". SECURITY.md is the authority and says the opposite
— BOB ships none; the former Debian profile was removed in 0.53.0. A
maintainer reading the module could lean on a confinement that is not there.

The guard scans BOB's own sources for an affirmative claim of a shipped
AppArmor / SELinux / MAC profile, newlines ignored so a claim wrapped across
lines is caught too.
"""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

#: "ships an AppArmor profile", "ships a SELinux profile", "ships a MAC
#: profile" — the affirmative claim. "ships no AppArmor profile" / "ships
#: none" do not match (no "a"/"an").
_CLAIM = re.compile(r"ships?\s+an?\s+(?:AppArmor|SELinux|MAC)\s+profile", re.IGNORECASE)


def test_no_bob_source_claims_a_shipped_mac_profile():
    offenders = []
    for path in sorted((ROOT / "bob").rglob("*.py")):
        text = " ".join(path.read_text(encoding="utf-8").split())
        if _CLAIM.search(text):
            offenders.append(path.relative_to(ROOT).as_posix())
    assert offenders == [], f"BOB claims a shipped MAC profile it does not ship: {offenders}"


def test_the_sandbox_header_points_to_security_as_the_authority():
    text = (ROOT / "bob" / "_sandbox.py").read_text(encoding="utf-8")
    assert "BOB ships\nnone today" in text or "BOB ships none today" in " ".join(text.split())
