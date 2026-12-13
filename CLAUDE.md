# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

BOB (Bodyguard Of Bits, `bodyguard-of-bits` on PyPI) is a Linux hardening auditor: it reads
the host, scores it in six domains, explains each finding, and can apply some fixes. Pure
Python, **zero runtime dependencies outside the standard library** (`geoip2` is an optional
extra) — a founding decision, not to be undone. Python 3.10 to 3.14.

## Commands

The CI installs only `requirements-ci.txt` (pinned by hash). Reproduce it in a venv rather
than trusting the development machine's packages:

```sh
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-ci.txt
.venv/bin/pip install -e .

ruff check bob/                          # the CI's lint gate: correctness only (E9/F/B, .ruff.toml)
python -m pytest tests/                  # whole suite (~27 000 tests, a few minutes)
python -m pytest tests/test_ntp.py::test_name   # one test
python3 scripts/mutate.py --only <id-part>      # mutations whose id contains <id-part>
python3 scripts/mutate.py                # every mutation (~30 min); must end N/N killed
python3 scripts/mutate.py --shard 2/4    # one slice of four (the CI runs the four side by side)
python3 scripts/lint_locales.py          # en/fr locale checks
python3 scripts/regen_loc.py --dry-run   # line counts quoted in SNAPSHOT / README_DEV
sudo bob                                 # an audit (root for a full one); bob --help
```

Never run the suite and `scripts/mutate.py` at the same time on one tree: a mutation applied
mid-run makes the other one lie. `mutate.py` restores each file; a killed run can leave one
mutated — check `git diff` afterwards.

## Architecture

- **Pipeline**: `bob/__main__.py` (orchestrator) → `bob/cli.py` (`AuditConfig`) →
  `bob/runner.py` (`run_checks`, the `_SECTIONS` tuple) → `bob/checks/*.py` →
  `bob/scoring.py` (`ScoreEngine`, `Finding`, posture) → `bob/domain_scores.py` (six domains,
  `_PREFIX_TO_DOMAIN`) → renderers (`display.py`, `output.py`) and exporters
  (`json_output.py`, `html_output.py`, `csv_output.py`, `markdown_output.py`).
- **Every check is a pair**: `FooSnapshot.from_system()` reads the host (subprocesses go
  through the module's `_run()` helper); `check_foo(snapshot, t)` decides, testable on a
  built snapshot. A finding carries a `key`; its text comes from `t(key, **vars)`. Adding a
  check touches `runner._SECTIONS`, `_PREFIX_TO_DOMAIN`, `explain.EXPLAIN_KEYS` for WARN/ALERT
  keys, and both locale files — the checklist is in `DOCUMENTS/SNAPSHOT.md`, *Quick references*.
- **Data, not code**: `bob/data/services.json` (services and ports), `cis_refs.json`,
  `profiles/*.conf` (server, desktop, workstation, container), JSON schemas.
- **Running as root (since 0.45.0)**: with an account behind `sudo`/`doas`, `sudo bob`
  forks in `bob/_collector.py`. The root parent only runs collections named in a closed list
  plus a few checked writes (`_WRITES`: journals, a sysctl fix); the child becomes the
  calling account and does the analysis, score, screens, reports and network. Requests
  are JSON, never pickle. `--fix --apply` runs each command through that person's own
  sudo or doas (`bob/fixes.py`). Plugins run sandboxed as the caller (`bob/_sandbox.py`).
- **Journals**: `bob/fix_journal.py` writes hash-chained, append-only (`chattr +a`) journals
  in `/var/log/bob` (fixes; team, cron and admin through `bob/journals.py`), with a
  journald witness and archives past a size ceiling.
- **Team**: `bob/team.py` (declaration in `/etc/bob/team.conf`, perimeters, the Linux group
  `bob` — never an account's primary group), `team_mail.py`, `notepads.py` (POSIX ACLs),
  `shared_reports.py`.
- **Wizards**: curses screens in `bob/tui/` behind `--bob-tui`, `--manage-team`,
  `--manage-cron`, `--manage-logs`, `--manage-config`, `--explain`; keys in `tui/_keys.py`.
  A screen accepts exactly the keys it announces, and only Esc goes back
  (`DOCUMENTS/CONVENTIONS.md`).
- **Frozen contracts** (`DOCUMENTS/SNAPSHOT.md`, *Frozen contracts*): JSON `schema_version`
  "3", exit codes 0–4, `EXPLAIN_KEYS`, the six domain keys, section names, the CSV header,
  the `services.json` plugin schema. Changing one is BREAKING and is said so in the changelog.

`DOCUMENTS/SNAPSHOT.md` is the working map of the code (module index, patterns, numbers);
read it before a refactor. `DOCUMENTS/DOCTRINE.md` states the rule every text follows: say
only what was measured, and say what was not read (an unread section caps the score).

## Tests and their guards

- **Tests must not read the host.** `tests/conftest.py` redirects BOB's root files
  (`/etc/bob`, `/var/log/bob`, journald, mail, systemd) and forces the C locale. A new test
  that touches accounts, groups, login names, `/etc` folders or Docker passes here and
  fails on the CI runner (account `runner`, Docker running, no `/etc/samba`): replace them
  with seams.
- **Every guard has its mutation.** `tests/mutations.py` lists `Mutation(id, file, old, new,
  kills, reason)`; `scripts/mutate.py` applies each one and requires its tests to go red.
  `old` must occur exactly once in `file` (`tests/test_v0164_mutation_contract.py` checks it),
  so moving guarded code means moving its anchor.
- **Documents are tested.** Counts quoted in the docs (tests collected, test files, locale
  keys, mutations) must match the live values; every relative link in a `.md` must resolve;
  every document at the root or in `DOCUMENTS/` needs its `_FR.md` twin
  (`test_v0450_doc_language_parity.py`; exempted, with their reason: `SNAPSHOT.md` and this
  file).
- **Locales**: `bob/locales/en.json` and `fr.json` have strictly the same keys.
- Curses screens are driven by fake screens that raise when the test's keys run out — never
  give one a default key (an endless loop once took the machine down).

## Releases and repository conventions

- Branches: `main` holds released versions only, `unstable` the work in progress; `main`
  moves by fast-forward. A release is a bare SemVer tag `X.Y.Z` on `main` (no `v`), pushed
  only once its CI is green; it publishes to PyPI, which cannot be undone, after a manual
  approval of the `release` environment. Procedure: `DOCUMENTS/CI.md`.
- A version is bumped in many places (pyproject, `bob/__init__.py`, three man pages,
  README badges and banners, four changelogs, `TESTING`, `debian/changelog`, the rpm spec):
  list in `SNAPSHOT.md`, *Quick references*. Release dates are local time; the CI runs in UTC.
- The maintainer keeps trigger-phrase protocols (« on assemble », « on commit »,
  « on pousse », « on tague ») in the gitignored `PROTOCOLS.local.md`, and the private
  backlog in `BACKLOG.local.md` (the public `BACKLOG.md` is generated from it). Read the
  protocol before acting on its phrase.
- Every `.md` ends with `---` then `© 2026 Cédric Clauzel`. Commit messages end with a
  `Co-Authored-By: Claude …` line, pull request descriptions with the Claude Code mention
  (since 3 December 2026; older commits have none). Field data from real audits (public addresses, account and machine
  names) never enters the repository.

---

© 2026 Cédric Clauzel
