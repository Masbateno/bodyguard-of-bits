*[Lire en français](BACKLOG_FR.md)* · *[Changelog](CHANGELOG.md)*

# BOB — Backlog

What is planned or waiting, sorted by severity. Each line is one item of the maintainer's backlog; its ID never changes (missing numbers are items already dealt with: see the [changelog](CHANGELOG.md)). **Planned** names the version it is scheduled for, or `pending` when none is set.

Last updated: 2026-12-25.

## Severity

| Severity | What it means |
|---|---|
| 🔴 HIGH | BOB may give a wrong score: points taken or granted wrongly. |
| 🟠 MEDIUM | BOB may state something false or too reassuring, with no point at stake. |
| 🟡 LOW | Imprecise wording, presentation, robustness: the verdict stays right. |
| 🔵 LIMIT | What BOB does not read, and says so (the score becomes a ceiling). |
| ⚪ EXTERNAL | Waits on someone else. |
| 🟢 ENHANCEMENT | Asked for or to be decided: not a defect of the current verdict. |
| ⚫ LONG TERM | Useful, with no deadline. |

## Open items

| Severity | ID | Description | Planned |
|---|---|---|---|
| 🟡 LOW | B-026 | A CI test that fails on purpose when an image reaches end of support (next deadline: 1 May 2027). | pending |
| ⚪ EXTERNAL | B-016 | Wait for CIS Fedora (draft) and Ubuntu 26.04 level 2 at ComplianceAsCode. | pending |
| 🟢 ENHANCEMENT | B-126 | Add nftables and ufw as managed `--manage-config` tools (knowledge base + assisted editing, files and rule add/remove), with a rollback armed BEFORE any apply to the live ruleset and an access-confirmation step. | CADRÉ en détail avec l'user (23 décembre 2026, les deux KB verrouillées ↓) ; lot 0 FAIT, lot 1 FAIT (formulaire de règles inclus), lot 2 FAIT (ufw surface commandes seules) ; restent lot 3 (apply live unifié nftables+ufw, risque ÉLEVÉ) + lot 4 (finitions). fstab **différé** (même session). |
| 🟢 ENHANCEMENT | B-127 | Extend B-125's original recovery to the rpm package cache (dnf/libdnf5/zypper) via an `.rpm` extractor — the rpm-side equivalent of the "`.deb` still in the apt cache" tier. | NON retenu pour l'instant (décidé avec l'user, 23 décembre 2026 ; sorti de B-125 au « on tague » 0.59.0, 25 décembre 2026) — gain faible × coût non nul : |
| ⚫ LONG TERM | B-018 | Run other Raspberry Pi models on real hardware. | pending |

No item at 🔴 HIGH, 🟠 MEDIUM or 🔵 LIMIT today.

---

© 2026 Cédric Clauzel
