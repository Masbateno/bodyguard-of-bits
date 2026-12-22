*[Lire en français](BACKLOG_FR.md)* · *[Changelog](CHANGELOG.md)*

# BOB — Backlog

What is planned or waiting, sorted by severity. Each line is one item of the maintainer's backlog; its ID never changes (missing numbers are items already dealt with: see the [changelog](CHANGELOG.md)). **Planned** names the version it is scheduled for, or `pending` when none is set.

Last updated: 2026-12-22.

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
| 🟡 LOW | B-120 | Deleting an SSH host key: if an unlink fails mid-group the state can stay partial (recoverable via the copy kept first) and an old-copy eviction is not journaled on that failure path. | pending |
| 🟡 LOW | B-121 | Locale keys composed at runtime (e.g. `ssh_keys_ui.allowed_<state>`) are not checked leaf by leaf; strict parity and dynamic-prefix checks cover the common case. | pending |
| 🟡 LOW | B-122 | Reading journald's oldest entry goes through a subprocess with no timeout (theoretical hang). | pending |
| 🟡 LOW | B-123 | One screen test asks for an extra key under a recent local Python interpreter; green in CI. | pending |
| ⚪ EXTERNAL | B-016 | Wait for CIS Fedora (draft) and Ubuntu 26.04 level 2 at ComplianceAsCode. | pending |
| ⚫ LONG TERM | B-018 | Run other Raspberry Pi models on real hardware. | pending |

No item at 🔴 HIGH, 🟠 MEDIUM or 🔵 LIMIT today.

---

© 2026 Cédric Clauzel
