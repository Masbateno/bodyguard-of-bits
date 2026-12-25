# BOB — Security Policy

*[Lire en français](SECURITY_FR.md)*

## Release chain check: emSign CA incident

> [!NOTE]
> **Checked on 23 October 2026: no difference found between BOB's published
> packages and the source tagged in this repository.** All 105 releases on PyPI
> (wheels and sdists) and the 104 wheels piwheels built were compared file by
> file with their git tag. BOB is published without any stored PyPI token.
> Two steps of the 0.26.0 publication ran with tools that still trusted the
> affected certificate authorities; 0.26.1 closes that.

On 20 October 2026 a security incident affecting eMudhra / emSign certificate
authorities was publicly disclosed ([Python Discourse thread](https://discuss.python.org/t/information-for-python-users-regarding-emudhra-emsign-ca-certificate-security-incident/109576)):
their private keys were trivially weak, so a TLS client that still trusted them
could be served a forged certificate — for pypi.org among others. pip below
26.2.2, and `pypa/gh-action-pypi-publish` below v1.14.3
([GHSA-5xjx-3w67-w9x9](https://github.com/pypa/gh-action-pypi-publish/security/advisories/GHSA-5xjx-3w67-w9x9)),
still trusted them.

### What was checked

| Check | Result |
|---|---|
| **Content.** All 105 releases (0.1.0 to 0.26.0): wheel and sdist downloaded from PyPI, SHA-256 checked against PyPI's index, every file compared with `git archive <tag>` | No difference. Only the metadata generated at build time (`*.dist-info/`, `*.egg-info/`, `PKG-INFO`, `setup.cfg`) is not in git; in it, the command entry point is `bob = bob.__main__:main` in every wheel, and no wheel holds a `.pth` file or a compiled module |
| **piwheels.** The 104 wheels built for Raspberry Pi (0.1.0 to 0.25.1), compared the same way | No difference. 0.26.0 is still queued on piwheels' side |
| **Credentials.** How BOB is published | GitHub Actions, PyPI Trusted Publishing (OIDC), `.github/workflows/publish.yml`, environment `release`. No PyPI API token exists — none could leak, none to rotate. The build job's GitHub token is read-only |
| **Provenance.** PyPI attestations (PEP 740) | All 105 releases carry them, with `Masbateno/bodyguard-of-bits`, workflow `publish.yml`, as publisher and the file's digest as subject |

What each check establishes, and no more: the comparison shows the published
code is the tagged source; the attestations tie each file to this repository's
publish workflow — they say who published it, not that the workflow or its
tools were sound.

### What this does not cover

- **The 0.26.0 publication (20 October 2026, the day of the public disclosure).** Its
  build ran with pip 26.2.1 to fetch its build tools (`build`, `setuptools`),
  and its upload used `pypa/gh-action-pypi-publish` v1.14.2 — both still
  trusting the affected authorities; v1.14.3 came out the same day, a few hours later. The
  comparison found the published files identical to the tagged source; it does
  not by itself prove that the build environment was uncompromised, or that
  nothing else happened during the build or the upload.
- **The repository itself is the reference.** Commits and tags are pushed over
  SSH, which does not rely on certificate authorities.
- **Your own machine** is yours to check: upgrade pip to 26.2.2 or later (and
  uv, certifi) as the Python thread describes, and keep your system's
  `ca-certificates` up to date.

The whole chain — workflows, rights, pins, repository settings and what is
not covered — is described in [DOCUMENTS/CI.md](DOCUMENTS/CI.md).

### What changed in 0.28.2

The CI/CD was audited end to end (details and limits in
[DOCUMENTS/CI.md](DOCUMENTS/CI.md)):

- a publication waits for `Tests` and `Integration` to have passed on the
  tagged commit, pushed to `main` — "tag only a green commit" was a rule, it
  is now a lock;
- the container the PyPI upload action starts, which holds the OIDC token, was
  pulled by tag; it is now pulled by digest before the action runs, and
  checked again after it;
- the files attached to the GitHub Release are compared, by SHA-256, with the
  files PyPI lists for the version;
- `scripts/check_repo_settings.py` reads the 13 repository settings the chain
  relies on, which no file holds;
- the release is created by GitHub's own CLI instead of a third-party action
  that held `contents: write`;
- the test builds install pip 26.2.2 and setuptools by hash too, in every
  container and on arm64 — the 0.28.1 limit is closed;
- each workflow says its token is read-only; no checkout leaves the token in
  `.git/config`; every job has a timeout; no expression is expanded into a
  script; the QEMU image, run privileged, is pinned by digest and not cached;
- the repository requires actions pinned by commit, and secret scanning, push
  protection and Dependabot alerts are on;
- CI runs only supported releases — Ubuntu 25.04 and Fedora 41 replaced,
  Alpine 3.24 and openSUSE Leap 16 added — and a test fails when one reaches
  its end of support.

### What changed in 0.28.1

The build backend is pinned by hash. `python -m build` creates an isolated
environment and installs `setuptools` there from `pyproject.toml`'s `requires =
["setuptools>=77"]`; until 0.28.0 that was whichever release was current that
day (84.2.1 for 0.28.0, from its build log), with no hash. The publish workflow
now hands `requirements-build.txt` — `setuptools==84.2.1` and its two SHA-256 —
to that environment through `PIP_CONSTRAINT`. Measured with pip 26.2.2 and build
1.6.1: the pinned file builds, an altered hash fails the build, and the wheel
built this way holds the same 155 files, byte for byte, as the 0.28.0 wheel on
PyPI. What this pins is the backend: a setuptools file with another hash is
refused. It does not make the whole build environment reproducible — the
runner image, its Python and its system are GitHub's.

Not covered: the test jobs (`pip install -e .`, and `pip install .` in the
integration containers) still build BOB with an unpinned setuptools. They
publish nothing.

### What changed in 0.27.0

- every action the workflows use is pinned by commit, with its version beside
  it, and Dependabot proposes their updates;
- the test, lint and build tools — pytest, beautifulsoup4, ruff, build and
  what they pull in — are installed with `pip install --require-hashes` from
  `requirements-ci.txt`, which pins each by version and SHA-256: a file not
  listed fails the job instead of being installed;
- the build refuses any tag other than a bare `MAJOR.MINOR.PATCH` equal to the
  version in `pyproject.toml`;
- the `release` environment the PyPI upload runs in requires a reviewer's
  approval and admits only tags matching `[0-9]*.[0-9]*.[0-9]*` (a repository
  setting).

### What changed in 0.26.1

In the publish workflow, before any build dependency is installed:

- pip is installed from a wheel pinned by its SHA-256 (the method of the
  Python thread), not upgraded by the pip in place — which would fetch it over
  the very connection at risk;
- the job fails if pip is older than 26.2.2, and logs the versions it built
  with;
- the upload action is pinned by commit to `pypa/gh-action-pypi-publish`
  v1.14.3 (`7245906…`), no longer to a moving branch.

## Supported versions

Security patches are issued for the latest minor release line only. Older minors
are not backported.

| Version        | Supported          |
|----------------|--------------------|
| 0.59.x         | ✅ current          |
| 0.58.x         | ❌ end of life      |
| 0.57.x         | ❌ end of life      |
| 0.56.x         | ❌ end of life      |
| 0.55.x         | ❌ end of life      |
| 0.54.x         | ❌ end of life      |
| 0.53.x         | ❌ end of life      |
| 0.52.x         | ❌ end of life      |
| 0.49.x         | ❌ end of life      |
| 0.48.x         | ❌ end of life      |
| 0.47.x         | ❌ end of life      |
| 0.46.x         | ❌ end of life      |
| 0.45.x         | ❌ end of life      |
| 0.44.x         | ❌ end of life      |
| 0.43.x         | ❌ end of life      |
| 0.42.x         | ❌ end of life      |
| 0.41.x         | ❌ end of life      |
| 0.40.x         | ❌ end of life      |
| 0.39.x         | ❌ end of life      |
| 0.38.x         | ❌ end of life      |
| 0.37.x         | ❌ end of life      |
| 0.36.x         | ❌ end of life      |
| 0.35.x         | ❌ end of life      |
| 0.34.x         | ❌ end of life      |
| 0.33.x         | ❌ end of life      |
| 0.32.x         | ❌ end of life      |
| 0.31.x         | ❌ end of life      |
| 0.30.x         | ❌ end of life      |
| 0.29.x         | ❌ end of life      |
| 0.28.x         | ❌ end of life      |
| 0.27.x         | ❌ end of life      |
| 0.26.x         | ❌ end of life      |
| 0.25.x         | ❌ end of life      |
| 0.24.x         | ❌ end of life      |
| 0.23.x         | ❌ end of life      |
| 0.22.x         | ❌ end of life      |
| 0.21.x         | ❌ end of life      |
| 0.20.x         | ❌ end of life      |
| 0.19.x         | ❌ end of life      |
| 0.18.x         | ❌ end of life      |
| 0.17.x         | ❌ end of life      |
| 0.16.x         | ❌ end of life      |
| 0.15.x         | ❌ end of life      |
| 0.14.x         | ❌ end of life      |
| 0.13.x         | ❌ end of life      |
| 0.12.x         | ❌ end of life      |
| 0.8.x – 0.11.x | ❌ end of life      |
| 0.7.x          | ❌ end of life      |
| 0.6.x          | ❌ end of life      |
| ≤ 0.5.x        | ❌ end of life      |

Patches release as `0.59.x+1`. A change to the stable contract — exit codes, the
JSON schema, option names, finding keys ([CONVENTIONS](DOCUMENTS/CONVENTIONS.md#8-versioning))
— bumps the minor (`0.60.0`). A patch can still move scores, when a finding is
corrected against a measurement: its changelog entry then says *BREAKING for
scores* and lists every penalty it newly triggers (0.31.1 to 0.31.4 did).

**v0.58.x is end-of-life as of the day 0.59.0 ships**, per the "latest minor
line only" policy above. No security fixes will be backported. Users on v0.58.x
must `pipx upgrade bodyguard-of-bits` to v0.59.x.

The upgrade changes what the score *means* when BOB cannot read part of the
host. Until v0.16.0 the score was a sum over the checks that ran, and a check
that could not read its input contributed nothing — so masking
`/etc/ssh/sshd_config` moved the score from 7 to **8**, up, on a host BOB could
see less of. The number is now rendered as the ceiling it is (`≤ 8/10`), the
risk level derived from it reads as a best case, and a summary line names how
many sections could not be fully read.

**v0.16.2 adds a third state.** The ceiling holds while the blinded check's
domain is still scored; when blindness removes a *whole* domain from the score
average the denominator changes and the number can move either way, so it
renders as `~ 8/10` beside the span it is known to lie in (`between 6 and 8`).
A `--target` gate fails closed in both cases: it consults whether anything went
unread, not which direction the error points. `score` stays an integer in JSON;
`score_is_upper_bound`, `unverified`, `score_low`, `score_high` and
`unscored_domains` are additive. `--diff` no longer reports a finding as
resolved when its section was not re-evaluated, nor calls a score movement an
improvement or a degradation when the run read less than the one before it.

**v0.14.x is end-of-life as of 2026-08-31** (the day v0.15.0 ships, per the
"latest minor line only" policy above). No security fixes will be backported.
Users on v0.14.x must `pipx upgrade bodyguard-of-bits` to v0.15.x.

The upgrade carries **behavioural** changes, and one of them broke the usual
versioning discipline deliberately. v0.15.4 shipped scoring changes under a
patch number — a documented exception, taken to empty a backlog that had been
deferring them for several releases — so a host's score can move on that
upgrade without any change to the host:

* container isolation now costs points where it is an operator choice:
  `--privileged` (−3), a lone `CAP_SYS_ADMIN` (−2), seccomp switched off (−1).
  A container started with no flags still scores zero;
* the nftables path reached parity with iptables. This mostly *removes* a false
  deduction: a correctly hardened nftables host was losing a point for a
  loopback rule it had, because only the `iif` spelling was matched and not
  `iifname`;
* world-readable cloud-init user-data (−2) and an orphan socket unit bound to a
  non-loopback address (−1) were promoted from INFO.

v0.15.x also states more, and asserts less, where BOB cannot see: a check that
could not read its input now says so instead of substituting a default. That
direction only ever *removes* deductions.

**v0.13.x is end-of-life as of 2026-08-29** (the day v0.14.0 ships, per the
"latest minor line only" policy above). No security fixes will be backported.
Users on v0.13.x must `pipx upgrade bodyguard-of-bits` to v0.14.x. The upgrade
carries two **behavioural** changes: audits under the `desktop` / `workstation`
profiles report fewer warnings (their profile overrides were silently inert
before, so a host could never return exit 0), and output redirected to a file
or a pipe no longer contains ANSI colour codes — set `FORCE_COLOR=1` to restore
the previous behaviour.

**v0.12.x is end-of-life as of 2026-06-20** (the day v0.13.0 ships and the EOL
is formally declared, per the "latest minor line only" policy above). No
security fixes will be backported to v0.12.x. Users on v0.12.x must
`pipx upgrade bodyguard-of-bits` to v0.13.x to receive patches — the upgrade is
fully backwards-compatible (v0.13.0 only *adds* two INFO-only checks; no
existing output field or exit code changed). The v0.8.x – v0.11.x lines are
likewise end-of-life, each superseded by the next minor; v0.13.x is the only
supported line.

**v0.7.x is end-of-life as of 2026-06-05** (the day v0.8.1 ships and the EOL is
formally declared, mirroring the pattern that retired v0.6.x in v0.7.2). No
security fixes will be backported to v0.7.x. Users on v0.7.x must
`pipx upgrade bodyguard-of-bits` to v0.8.x to receive security patches. The
v0.8.x line is largely backwards-compatible with v0.7.x via `__init__.py`
re-exports (the `--json-v1` legacy JSON flag was later retired in v0.9.0), but **one
behavioural BREAKING change** lands in v0.8.1: the `workstation` audit profile
is no longer a silent alias for `desktop` — it's a first-class business-tier
profile that keeps `backup.no_backup` / `auditd.*` /
`mac_policy.apparmor_no_enforce` at WARN while relaxing the same SSH / clamav /
rootkit / file_integrity / log_rotation / secure_boot ergonomics as `desktop`.
Users on `bob -p workstation` who want the pre-v0.8.1 semantics can drop a copy
of `bob/data/profiles/desktop.conf` at
`~/.config/bob/profiles/workstation.conf`.

**v0.6.x is end-of-life as of 2026-06-01** (same day v0.7.0 shipped). No
security fixes will be backported to v0.6.x. Users on v0.6.x must
`pipx upgrade bodyguard-of-bits` to v0.8.x to receive security patches.
The v0.7.x → v0.8.x upgrade chain is backwards-compatible with the v0.6.x
public API via `__init__.py` re-exports (the `--json-v1` legacy JSON flag was
later retired in v0.9.0).

v0.5.x was declared EOL on the same day v0.6.0 shipped (2026-05-25). The
v0.6.0 release is backwards-compatible with the full v0.5.x public API via
`__init__.py` re-exports — upgrading is a `pipx upgrade bodyguard-of-bits`
with no source-code changes required on the user side.

## Reporting a vulnerability

**Do not file a public GitHub issue for a security report.**

Report security issues by email to:

```
cedricclauzel@mailo.com
```

with the subject prefix `[BOB security]`. Include:

  - BOB version (`bob --version`)
  - Platform (distro + version, kernel version)
  - Minimal reproduction (commands, expected vs observed behavior)
  - Impact assessment as you see it

You will receive an acknowledgement within **7 days**. A fix or remediation
plan will be communicated within **30 days** for high-severity issues
(arbitrary code execution, privilege escalation, sensitive data leak).
Lower-severity issues (denial of service against the audit itself,
information disclosure of public sysctl values, etc.) are handled
best-effort on the public issue tracker once acknowledged.

This is a solo-maintained project. Please be patient; a CVE assignment is
not guaranteed for every report.

## Threat model

This section is the authoritative source for "what BOB defends against and
what it does not". Read it before integrating BOB into a security pipeline.

### What BOB is

BOB is an **audit-only** tool. It inspects local Linux system state and
reports findings to the terminal, a log file, and optionally a JSON output
or an outbound webhook. It is invoked by a privileged user (`sudo bob`) on
a system the user already controls.

BOB is **not**:

  - a daemon that listens on a network port (no inbound network surface);
  - a remote agent (no remote command-and-control connection);
  - an active defense tool (BOB does not block traffic, kill processes,
    or modify firewall rules on its own — the `--fix` mode prompts the
    user for each command);
  - a forensics tool (no chain-of-custody, no immutable evidence storage);
  - a vulnerability scanner (no CVE database probing, no exploit testing,
    no version-fingerprinting against known issues — use OpenVAS, Nessus,
    Wazuh, etc.);
  - a threat-modeling engine (no attacker-path enumeration, no active
    reachability probing from outside the host, no compromise-scenario
    simulation — use external scanners or red-team tooling);
  - an autonomous verdict system. BOB's score reflects **configuration
    hygiene under the active audit profile and detected network context**
    — not an absolute security verdict. A clean score means "hygienically
    configured for the chosen profile in the detected context", not
    "impossible to compromise". Human interpretation is required to
    translate the verdict into operational risk. See README.md
    "What BOB is — and is not" for the user-facing scope statement.

### Adversary model

BOB makes three assumptions about its operating environment:

  1. **The invoking user is trusted — less so since 0.45.0.** `sudo bob`
     starts as root and, when an account is behind sudo or doas, splits:
     root no longer runs the audit — it keeps the collection, by name, from a closed list, and a few checked operations the child asks for (the journal of fixes, the team journal, reading a member's sudo or doas rules, a sysctl fix for an account whose rules give it everything); the audit, the score,
     the reports, the history and the network run as that account
     (`bob/_collector.py`). The commands of `--fix --apply` go through that
     person's own sudo — their sudoers decide, sudo logs — and a sysctl fix
     BOB makes itself is made only for an account whose sudo rules give it
     everything; plugins run as the calling account (0.44.0). So granting
     `sudo bob` alone (a sudoers rule naming BOB) no longer grants an audit
     as root nor a way to run commands as root. **Since 0.46.0 the screens
     split as well** (B-055 step 4): `--team`, `--manage-team`, `--journals`,
     `--team-journal`, `--install-cron` / `--manage-cron`, `--manage-logs`,
     `--manage-config` and `--bob-tui` run as the calling account, and root
     serves them operations from the same closed list. The child sends an
     intention — a team command, a job's name, schedule and addresses, a
     note, a copy's name — never content root would write as is; root finds
     what it acts on itself (a job by its key, a file in its own list, a copy
     by its name), asks the team's perimeter itself and reads who acts
     itself. One deliberate exception: the text of a system file edited from
     `--manage-config` goes up to root, which takes it only for an edit it
     began itself, checks it as before (`bash -n`, `sshd -t`, `testparm -s`,
     apt), checks that the file did not change meanwhile (a change made in the
     instant between that reading and the replacement is not seen), keeps a
     copy, then
     installs it. **Since 0.55.0** (B-107) root begins such an edit, or
     restores a copy over a system file, only for an account whose sudo or
     doas rules let it run everything as root — as a native sysctl fix
     already was (the account is read by root, never sent by the child; rules
     it cannot read refuse too, with a "try again" message distinct from
     "you may not" since 0.55.0 (B-111), so a transient `sudo -l` failure does
     not tell a full-sudo administrator it lacks a right it has). An account allowed only `sudo bob` is refused
     there, exit nothing written: it had been able to have root write a file
     it runs (measured on a Mint, `/etc/bash.bashrc`). The same rule guards the
     reads root serves those screens (B-110) — a listed file's text, a kept
     copy's text or its diff: a limited account cannot have root show it the
     content of a file only root can read (the PBKDF2 hash in
     `/etc/grub.d/01_bob_password`, an APT proxy credential). The audit does not
     come here; it reads files as the account. **Since 0.58.0** deleting a
     system file goes the same way, under that same full-sudo gate: root deletes
     an apt source drop-in or an ssh drop-in (`config_files.remove_config_file`),
     or this host's keys `/etc/ssh/ssh_host_*` together
     (`config_files.remove_host_key`), only for a deletion it began itself and
     only for a full-sudo account, a restorable copy kept first; a main file
     (`sources.list`, `sshd_config`, `ssh_config`) is never deletable. An
     account's own `~/.ssh` keys are deleted by the calling account itself, no
     root, a restorable copy kept too. **Since 0.48.0** (B-071) the assisted edit writes through
     that same path, and sshd's reload after any write of an sshd file from
     `--manage-config` (assisted, `e`, a copy restored) arms a timed rollback
     first:
     root keeps the former text in `/var/lib/bob/rollback` (0600, in a 0700
     folder) and starts a systemd timer (`systemd-run`), or a process of its
     own session, that later runs BOB's own code as root (this interpreter,
     isolated with `-I`, BOB's package folder first on its path — so a BOB
     installed in a folder another account may write gives that account the
     rollback's root, as it already gives it `sudo bob`); it gives the former
     text back only into the file BOB wrote (same device and inode, a link
     followed and the file's own mode kept) while its text is still BOB's,
     then runs root's own reload command; a rollback that cannot be armed
     tries to give the former text back at once, without a reload, and says
     when it could not. Keeping the change removes the state. Root also
     measures what sshd applies (`sshd -T` on the main file of its own list;
     the child sends no path, only the answer comes back). Before "keys
     only", root counts the keys in every account's `authorized_keys` — the
     counts go to the child, never a key. **Since 0.49.0** (B-063, B-060)
     the screens also run an audit, `--fix --apply --fix-only` and the
     commands BOB classes as diagnostics on the terminal, through the
     calling account's own sudo or doas, each shown and confirmed first:
     BOB grants no right of its own and starts no shell — a command it
     cannot run as bash would (an operator other than `&&`, an expansion,
     a first word bash reads itself…) is not run, its reason said.
     **Since 0.50.0** the assisted edits of Bash, APT and Samba (B-077,
     B-078, B-079) take that same path; root may now also make a file of
     BOB's own when it does not exist (`/etc/profile.d/bob.sh`,
     `/etc/apt/apt.conf.d/99bob`, `/etc/apt/preferences.d/00bob`: root's,
     0644, never over an object that appeared at the path), and gives the
     former text back when the screen reports that a new shell no longer
     starts, or that apt or testparm no longer reads the files — only into a
     file it wrote itself in this session, never over a later change, and
     the file it made removed. An account made from `--manage-team` (B-064)
     is made by the commands shown, through the caller's own sudo or doas;
     root only reads whether the account exists and writes it to the team
     journal — no password ever crosses: `passwd` asks it on the terminal.
     The secret notepad (B-047): root makes `/var/lib/bob/secret` and sets
     its ACLs for the holders it reads in the declaration itself (a master's
     action), and journals what the screen reports pass ran — the action, an
     entry's name checked against a closed pattern, a code; pass and gpg run
     as the caller, never as root, on the terminal: BOB captures none of
     their output and writes no clear text, and reads no passphrase. Limits written on the screen: root, who can read any
     member's memory, is not kept out; a member taken out keeps what they read; entry names are in
     clear. **Since 0.51.0**, the assisted edits of CUPS, the kernel and
     GRUB take that same path, root checking the text as before (`cupsd -t`;
     the sysctl.d syntax by BOB; `modprobe -C`; `sh -n`, and
     `grub-script-check` on what a GRUB script prints into grub.cfg); the
     files of BOB's own root may create are `/etc/sysctl.d/99-hardening.conf`
     and `/etc/modprobe.d/bob-blacklist.conf` (0644) and
     `/etc/grub.d/01_bob_password` (root's alone, 0700). The GRUB password is
     typed in the calling account's process, never shown, and given to
     `grub-mkpasswd-pbkdf2` on its standard input, never on a command line;
     only its digest goes up to root, inside the script's text, and the
     former script is kept as a copy in root's own folder (0700) like any
     file edited. grub.cfg is made again by root (`update-grub`, or
     `grub-mkconfig -o` on the grub.cfg the audit reads), only the command
     root works out itself, only once confirmed. An old kernel is removed,
     and a service (systemd's, or since 0.52.0 OpenRC's) started, stopped, enabled or disabled from
     `--manage-services`, through the calling account's own sudo or doas,
     each command shown and confirmed first; root reads the effect itself and
     writes it to the admin journal. **Since 0.53.0** (B-055 step 5) a
     scheduled audit — the script `--install-cron` writes marks it
     `BOB_SCHEDULED=1` — with no account behind root splits too, its child
     the system account `bob-audit` (its own group, never the team's, a
     shell that refuses a login, `/var/lib/bob/audit` 0700 its own): its
     settings, history, baseline and reports live there, and it mails its
     own report as that account — until 0.52.0 a `python3` run as root by
     the script mailed the newest report of the folder. Root keeps the
     collection, as for `sudo bob`. Without a fitting account (missing, uid
     0, another group, a member of the team's group, a login shell, another
     home, a home open to others) the audit stays root and says why, on its
     error output and in its report; an audit started by hand from a root
     login stays root. `--install-cron` offers to create the account — the
     commands shown, run through the caller's own sudo or doas once
     confirmed, the account read again — and never changes an existing one;
     a script written before 0.53.0 runs as root until it is written again,
     which `--manage-cron` says beside the job. On a host run by systemd
     (block B) a new job is a systemd timer and a hardened service
     (`/etc/systemd/system/bob-audit-NAME.{timer,service}`) running the same
     script; a job already in cron moves only when asked from
     `--manage-cron`, its cron line removed once the timer is enabled and
     read back (should the cron line not go, the timer is taken back).
     The service keeps fourteen capabilities, each measured needed on a
     real Mint, Fedora 44 or Ubuntu Server 26.04, the whole set checked on
     real Debian 13 and Leap 16 too (`DOCUMENTS/AUTOMATION.md` names them
     and what each one reads) — among them `CAP_SYS_ADMIN`, without which podman as root
     cannot be read: a broad capability, kept by the user's choice to see
     everything cron saw. Around them: `/usr`, `/boot` and `/etc` read-only
     (`ProtectSystem=full`; the rest of the file system stays writable),
     the system call filter `@system-service @mount`, no write-and-execute
     memory, no new namespace, no real-time scheduling, no set-uid file
     created, kernel tunables and logs untouchable, no module loaded (no
     `CAP_SYS_MODULE`);
     `systemd-analyze security` rates it 5.0 MEDIUM, a bare unit 9.4 UNSAFE.
     It is still root inside these limits, not a sandbox against BOB's own
     code. Left out because they broke the audit or the mail, measured:
     `PrivateTmp`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`,
     `ProtectKernelModules`. The team's daily summary unit carries the same
     lines plus `CAP_LINUX_IMMUTABLE`. The child of a scheduled
     audit is served the collections only — no write, no screen's operation:
     no person is behind it (measured: a scheduled audit asks for no other).
     The team's daily summary (`--team mail-summary`, marked the same way by
     its timer) is prepared by root — the days due and why late, the
     "missed" written, each mail's text — and handed to sendmail by
     `bob-audit`, which root serves one operation only: what sendmail
     answered for a mail of root's own plan, once, written to the team
     journal as reported by the account; a mail never reported is written
     so. That account thus reads the masters' addresses and the summaries it
     sends. Without the account, root sends, and the mail says why. The
     immediate mails (each action, the first of the day, a change of the
     masters) are still sent by root at the moment of the action.
     **Since 0.54.0** (B-103, measured on a real Linux Mint 22.3) root reads
     nothing of the calling account's own BOB files: its `config.conf`,
     profiles and `services.d` are read by the child, as that account,
     after the split. Read by root, a `config.conf` linked to a file only
     root may read put that file's `key=value` lines into the child, which
     wrote them back into the account's own `config.conf` on `-p`. The
     services the child declares in `services.d` reach root as data — at
     most 256, an entry that is not a valid service or whose id is taken
     dropped — stripped of every file of the account's choosing: root keeps
     bare binary names and snap names, never a binary given by its path nor
     a `config_files` entry (one naming a file only root may read put a port
     written in it into the report; its absence answered whether the file
     exists). An INFO line names each plugin whose files root did not read;
     its declared ports are still used. Where root still opens a file of the
     account's `~/.config/bob`, `~/.local/share/bob` or `~/.cache/bob`
     itself (`--ignore`, `--log-max-size`, `--reconfigure`,
     `--test-webhook`), it opens it without following a link, and only a
     regular file with a single link, owned by root or the account, not
     leading out of the home; anything else is refused, its reason said,
     nothing changed, exit code 3. The child closes itself to the account
     (`prctl(PR_SET_DUMPABLE, 0)`: neither its memory read nor a trace) and
     stops, exit code 3, if it cannot: with `fs.suid_dumpable=1` the account
     could read its memory and trace it — even with `ptrace_scope=1` —
     measured. In 0.54.0 it did so just after becoming the account, which
     left a window between the two (found by an external review, measured
     on the Mint: attached, memory and environment read); since **0.55.0**
     it does so while its saved user id is still root's, which the kernel
     requires to be the account's before it lets that account trace it, then
     gives that id up and reads the flag again — refused at every step for
     `suid_dumpable` 0, 1 and 2, `ptrace_scope` 0 and 1. Found while assembling
     0.54.0 and measured the same way: `--install-completion` replaced
     `/usr/local/bin/bob` with a link to the account's `~/.local/bin/bob`, a
     file that account writes — an account allowed only `sudo
     /usr/local/bin/bob` put a script there, and the next `sudo bob` ran it as
     root. Root now installs only the completion file (BOB's own); the link is
     made by the account, split from root and served no operation, through
     its own sudo or doas, the command shown and confirmed, the link read
     again; a `/usr/local/bin/bob` that is a program is never replaced.
     `--test-email` printed the first line of a root-only file the address
     book was linked to: the book is read like `config.conf` above.
     `--reset-baseline` deleted, through a linked `~/.config/bob`, the file of
     that name in a root folder: it now deletes through a descriptor on the
     account's own folder (not a link, inside the home, owned by the account
     or root). Still run as root, each on the account's own files opened as
     above (a regular file with a single link, owned by root or the account,
     not leading out of the home): `--install-completion` writes BOB's own
     completion file; `--log-max-size` writes the reports' size ceiling into
     the account's `config.conf`; `--reconfigure` deletes that `config.conf`;
     `--ignore` / `--unignore` add or remove a finding key in the account's
     `ignore.yml`; `--reset-baseline` deletes the account's baseline file;
     `--test-email` sends one test mail through sendmail to the configured
     address; `--test-webhook` posts one test notification to the configured
     URL; and `--fix-journal`, which only reads. With a team declared, a
     member whose sudo or doas rules do not grant every command is refused
     outside their perimeter (BOB does not judge whether a command they may
     run gives root anyway), and
     without a team nothing limits them there. A user with full sudo access
     already has full system control; BOB is not a privilege firewall
     against them.
  2. **The local filesystem layout is sane.** BOB reads `/etc/`, `/proc/`,
     `/var/log/`, `~/.ssh/`, etc. Some of what root parses is shaped by an
     ordinary, unprivileged account: the home files root still opens itself
     (the `--ignore`, `--log-max-size`, `--reconfigure`, `--test-email`,
     `--test-webhook`, `--reset-baseline` operations above, and the
     `authorized_keys` it counts for "keys only"), log lines any local process
     can write, and the `/proc` entries of that account's own processes. That
     input is defended, not merely trusted: a home file is opened without
     following a link and taken only when it is a regular file with a single
     link, owned by root or the account, and does not lead out of the home
     (`sysinfo.not_the_accounts_own`; the rest of the account's own BOB files
     the child reads as the account since 0.54.0); every read is bounded (size
     and line caps, `errors='replace'`); every subprocess carries a `timeout=`
     and no shell runs (`shell=True` nowhere, and `--fix` refuses a command
     that would need one); and every line of every finding is stripped of ANSI
     escapes and non-printable bytes before it is shown or exported
     (`output.sanitize`, `scoring.Finding.__post_init__`, since 0.14.1), so a
     value an account chose cannot move the cursor or forge a verdict on a
     master's screen. What BOB does **not** defend against is a path **tampered
     with by an attacker who already has root**: there BOB's findings may be
     misleading. BOB is part of the post-compromise audit toolchain, not
     pre-compromise detection.
  3. **The host package manager is intact.** Checks like `apt-cache policy`,
     `fwupdmgr get-updates`, `systemctl is-active` rely on legitimate system
     binaries. A compromised package manager that lies will mislead BOB.

### Trust boundaries

BOB crosses three trust boundaries during a run:

| Boundary                       | Inbound to BOB                       | BOB-side defense                                                 |
|--------------------------------|--------------------------------------|------------------------------------------------------------------|
| **User-controlled config**     | `~/.config/bob/config.conf`, `services.d/*.json`, `checks.d/*.py`, `profiles/*.conf` | Strict JSON Schema validation (`bob/data/schemas/`), ANSI sanitization (`bob.plugin_checks`), file size limits, Python identifier check on `config_key`; under `sudo bob`, read by the calling account's process, never by root, and a plugin's own files never read by root (0.54.0) |
| **System file content**        | `/etc/ssh/sshd_config`, `/var/log/auth.log`, cron files, sudoers… | Bounded reads (`errors='replace'`, size caps, max-line counts), regex never anchors on user content, `_C_LOCALE_ENV` for subprocess to avoid locale-dependent parsing |
| **Subprocess output**          | `ufw status`, `ss -tulnp`, `iptables -L`, `journalctl`, `openssl x509` … | All subprocess calls have `timeout=`, capture mode, no `shell=True` anywhere — `--fix` runs each command as an argv list and refuses one that needs a shell — output never `eval`'d or interpolated into another command |

### Out of scope

  - **Pre-existing root compromise.** BOB cannot detect a rootkit that has
    replaced the binaries it relies on (`ss`, `iptables`, …). Use a separate
    integrity scanner (AIDE, Tripwire — BOB recommends installing them).
  - **Kernel-level attacks.** BOB reads `/proc/sys` and trusts it. A
    malicious kernel module can lie about every sysctl value.
  - **Application-level vulnerabilities.** BOB audits the OS hardening
    surface, not the security of arbitrary user applications.

### `--fix` mode

The `--fix` mode displays remediation commands and runs them only after the
user types `y`. BOB **never** writes to system files outside of `~/.config/bob/`
and the user-chosen log directory without explicit user confirmation. Even
in `--apply` mode (auto-fix), only the commands listed in BOB's own remediation
text are eligible — there is no eval of finding messages or shell expansion
of dynamic data.

Since **v0.16.4** the eligible set is narrower still, and narrowed where the
commands are *classified* rather than where they are run. A command is
executed only if it is declared `cmd_type="fix"` — a diagnostic such as
`smartctl -a` is a finding's evidence, not its remediation, and was being
executed and reported as applied — and only if BOB can run it unattended: no
shell operators, no interactive editor. Everything else is displayed with its
command and never run, so the count shown above the confirmation prompt is a
promise BOB can keep. Paths interpolated into a command go through
`shlex.quote`, and execution is `shlex.split` without a shell.

Since **v0.40.0** every command `--fix --apply` launches is written to a
journal kept for the host, `/var/log/bob/fixes.journal` (`root:adm`, `0640`,
`chattr +a`) — before it starts, then with its outcome — and no command runs
if that journal cannot be written. Each line is chained to the one before and
sent to the system log as a witness, read back by `bob --fix-journal` and
`--manage-logs`: a journal changed outside BOB is shown, with what the system
log recorded. It is tamper-evident, not tamper-proof — root can rewrite both
the journal and an unsealed system log. What it shows, the demonstration
measured on a real host, and its limits:
[DOCUMENTS/FIX_JOURNAL.md](DOCUMENTS/FIX_JOURNAL.md).

Since **v0.46.0**, `--fix --apply -y` says before its first command what it
gives up: no one reads each command before it runs, and a fix unsuited to the
host is applied unseen. It asks nothing, so a script that passes `-y` keeps
running; it names what `-y` does not get round — the commands `--fix --apply`
never runs, the calling account's own sudo or doas, the team's perimeter, the
journal — and each command it launches is written to the journal as run
*without confirmation (-y)*.

### Plugin checks (`~/.config/bob/checks.d/*.py`)

Since **v0.7.0**, plugins run in a **restricted in-process sandbox**:

  - Process isolation via `multiprocessing.get_context("spawn")` (separate
    Python interpreter, no shared memory with the audit).
  - 5-second wall-clock timeout + `RLIMIT_AS = 256 MiB` + `RLIMIT_CPU = 10 s`
    enforced in the worker.
  - Import allowlist (only `bob.scoring` and a curated stdlib subset —
    `json`, `re`, `pathlib`, `datetime`, …).
  - Restricted `__builtins__` (no `eval` / `exec` / `compile` / `__import__` /
    `input` / `breakpoint`) installed as an `_ImmutableBuiltins` dict
    subclass that overrides `__setitem__`/etc. to raise TypeError. This
    blocks the natural-Python mutation path `bins["eval"] = ...`. A
    determined attacker can still bypass via
    `dict.__setitem__(bins, "eval", ...)` (unbound base method); fully-
    immutable alternatives (`MappingProxyType`, `frozendict`) trigger
    `SystemError` from CPython's C-level dict fast paths that `exec()`
    requires, so the subclass approach is the best Python allows here.
  - `open()` wrapper that rejects write modes AND denies reads on a small
    list of well-known-secret paths (`/etc/shadow`, `~/.ssh/id_*`,
    `/dev/mem`, …).
  - `pathlib.Path` write methods monkey-patched to `PermissionError`.
  - **Loader hardening** (v0.14.1): a plugin must be a *regular file*, and
    the source is read through a bounded read. The 64 KB cap used to be
    enforced via `stat().st_size`, which is `0` for a character device — so
    `ln -s /dev/zero ~/.config/bob/checks.d/p.py` sailed through the cap and
    was read until the OOM killer intervened.
  - Extensive strip of dangerous `os` module attributes
    (subprocess/spawn, raw fd I/O, FS writes, privilege changes,
    env mutations, …).
  - CheckResult shipped from worker to parent via a JSON-safe dict round-trip
    (not pickle of the plugin-controlled object) so a malicious `__reduce__`
    in `template_vars` cannot trigger code execution in the parent.
  - The parent never `exec`s plugin source — `_load_one` is AST-read-only
    (size + syntax + `run_check` presence + `CHECK_NAME` extraction).

#### Threat model — what the sandbox does and does NOT protect against

**In-process Python sandboxing is not a security boundary** — this is a
defence-in-depth layer. The Python community has converged on this
position since 2012 (PEP 416, rejected): a determined attacker can
always reach the unrestricted builtins via any allowlisted stdlib
module's `__globals__["__builtins__"]` chain, and no Python-level
mitigation can close that without breaking legitimate use of those
modules. RestrictedPython hardens bytecode-level attribute access but
does not catch the `__globals__` chain (public attribute lookups +
dict access only).

What the sandbox **does** stop:

  - **Accidents** — a buggy plugin calling `os.unlink`, looping forever,
    allocating 2 GiB, leaking handles.
  - **Naïve attacks** — `import subprocess; subprocess.run(...)` at module
    level, `open("/etc/passwd", "w")`, `eval(...)`.
  - **Confused-deputy reads** — accidental `open("/etc/shadow")` because
    the user forgot BOB runs as root.

What it does **NOT** stop:

  - A determined attacker who knows the Python escape playbook
    (`json.dumps.__globals__["__builtins__"]["__import__"]` is reachable
    by any plugin — this is *expected* and tested at
    `TestKnownInProcessLimitation::test_real_builtins_reachable_via_stdlib_globals`).
  - `dict.__setitem__(bins, "eval", real_eval)` unbound bypass of the
    restricted-builtins subclass — also pinned as known limitation in
    `TestKnownInProcessLimitation::test_i1_known_limitation_unbound_dict_setitem_bypass`.
  - Side-channel attacks via timing, scheduling, or shared resources.
  - Attacks that exploit BOB's own input-parsing surface (a malicious
    `sshd_config` BOB tries to audit).

**Real adversarial isolation requires an OS-level boundary. BOB ships one for
the scheduled audit only, not for the interactive audit.** Until 0.52.0 this
document said the Debian package shipped an AppArmor profile
(`debian/apparmor.d/bob`). It did not: nothing installed that file, the Debian
source built no package at all, and the profile described 0.4.2, before root
gave up its rights to the calling account (measured on Debian 13 on 13 December
2026; the stale profile is removed in 0.53.0). Since 0.57.0 BOB ships an
AppArmor profile for the scheduled-audit unit (B-055, step 5-C), in `complain`
mode by default and enforce-validated on Linux Mint 22.3; SELinux is left to the
host's policy, where the audit already runs unconfined (B-055, step 5-D). The
interactive `sudo bob` audit still has no BOB-shipped profile. Distros that ship
BOB inside a confined runtime (snap, flatpak, container) inherit their runtime's
isolation.

If you are running BOB unconfined under `sudo`, **you must code-review
your plugins before installing them**. The sandbox raises the bar
against accidents and naïve attacks; it does not replace trust.

~~`BOB_SANDBOX_LEGACY=1`~~ (retired in v0.9.0 TD-1) used to opt out of
the sandbox entirely and run the plugin in the parent process — surfaced
a CRITICAL log entry + flashy stderr WARNING on every run. The env var
is now ignored; plugins always execute in the spawn'd sandbox child.

## Rendering untrusted text

Finding messages interpolate values BOB reads from the system — file names,
unit names, process names, cron commands, package names, certificate subjects.
An attacker who can name a process or write a cron entry on the audited host can
therefore put arbitrary text into the report. Two separate defences apply, and
they are separate on purpose.

**Layer 1 — control characters, at construction.** Since **v0.14.1** every
finding's `message`, `detail` and `note` is stripped of ANSI escapes and control
characters in `Finding.__post_init__()`, the single point through which all
findings are built. That one guarantee reaches every output. (`cmd` keeps its
newlines — remediation blocks are legitimately multi-line — and loses everything
else.)

This is not cosmetic. A world-writable script in `/etc/cron.daily` whose
*filename* carried `\033]0;…\007` had the sequence rendered verbatim to the
operator's terminal: it rewrote the window title and corrupted the summary box.
With cursor-movement sequences the same vector can overwrite audit lines already
printed — that is, make the report lie about *other* findings, which matters
rather more in a security auditor than in most tools.

**Layer 2 — markup, at render time, per format.** Layer 1 removes control bytes;
it does not and cannot remove markup, because what counts as markup depends
entirely on where the text is going. Escaping at construction would corrupt the
terminal and the JSON, which need the characters as typed. Each writer therefore
escapes for its own format:

| Output | Treatment |
|---|---|
| Terminal, JSON | none needed beyond layer 1 — neither interprets markup |
| HTML | `html.escape(..., quote=True)` on every interpolated value |
| Markdown | `<` to an entity, `[` and `]` escaped so links and images do not render, `\|` so the table survives; `cmd` goes in a code span with a fence sized to its content |
| Slack | `&`, `<` and `>` escaped per Slack's own rules |
| CSV | a cell beginning with `=`, `+`, `-` or `@` is prefixed with a single quote, so content that merely passed *through* BOB cannot execute when the operator opens the export |
| HTML email report | `html.escape` plus `_safe_url`, which reduces `javascript:`, `data:` and `vbscript:` URLs to `#`. This is `bob/report_markdown.py`, reached by `--install-cron` when an address is given — the scheduled audit mails its report as HTML. **Not** the `-d` report, which this row named until v0.16.0: `-d` writes a plain-text `.log` and interprets no markup. |

**v0.15.0 found this layer missing in two writers.** The Markdown report escaped
only the table separator, so `<img src=x onerror=…>` executed in any renderer
that passes HTML through, `[click](javascript:…)` rendered as a live link, and
`![x](https://…)` made the auditor's own machine fetch a remote image on open.
The Slack payload was sent verbatim, where `<!channel>` notifies an entire
workspace and `<http://elsewhere|looks legitimate>` renders as a link whose
visible text is under the same control as its destination. Both are fixed; both
are pinned by tests. The lesson worth keeping is that layer 1's single choke
point was read, for a while, as covering more than it did.

## Environment variables

BOB reads the following environment variables. All are opt-in; none are
required for normal operation.

| Variable | Default | Effect |
|---|---|---|
| `BOB_SHARE` | unset | Override the auto-detected package data dir (`bob/data/`). Used by distro packagers when the data files ship outside the Python package tree. |
| `BOB_WEBHOOK_ALLOW_INSECURE=1` | unset | Allow `http://` webhook URLs (default rejects them). The audit payload leaks hostname + public IP + score + alerts in plaintext — only use on a trusted private network or for local lab testing. |
| ~~`BOB_SANDBOX_LEGACY=1`~~ | retired in v0.9.0 (TD-1) | Pre-v0.9.0, ran plugins in the parent process instead of the spawn'd sandbox child. Removed; the env var is now ignored. Plugins always execute in the spawn'd sandbox child. |
| `BOB_DEBUG=1` | unset | Diagnostics switch, two effects. (1) Prints the full Python traceback on `EXIT_ERROR=3` exits (since v0.6.1) — without it, errors print a one-line summary + the hint to set this variable. (2) Since **v0.13.3**, installs a real logging handler on the `bob` logger at DEBUG level, surfacing the internal `logger.debug` / `logger.warning` records that are otherwise swallowed (notably `_run()`'s per-subprocess failure trace). Useful for diagnosing crashes and checks that silently return nothing; never required in production. |
| `FORCE_COLOR=1` | unset | Force ANSI colour even when stdout is not a TTY. Added in v0.14.0, when colour became auto-detected (`--no-color` → `NO_COLOR` → `FORCE_COLOR` → `isatty()`) and redirected output stopped carrying escape codes. Documented in the v0.13.x end-of-life note above but missing from this table until v0.16.0. |
| `NO_COLOR` | unset | Disables all ANSI colour output, equivalent to `--no-color`. Follows the [no-color.org](https://no-color.org) convention: **any non-empty value** disables colour, an empty value is ignored. Honoured since **v0.13.3**. |

## Network surface

By default, BOB makes **two** outbound HTTPS calls:

  1. **Public IP lookup** at audit start (default providers: `api.ipify.org`,
     `ifconfig.me`, `icanhazip.com`). Used to classify the network context
     (local vs. public). Each provider has a 3-second timeout.
  2. **Webhook POST** if `--webhook=URL` is given. POST `application/json`
     payload to the user-supplied URL.

Both can be disabled with `--offline` (or `-o`). In `--offline` mode, BOB
makes **zero** outbound network connections. This is the recommended setting
for distro CI / build sandboxes / air-gapped environments.

On a Kubernetes node (since 0.25.0) BOB also connects to the host itself, on
127.0.0.1 only, with no credentials: the kubelet (10250, and its read-only port
10255) and, where it reads its port, the API server. These connections do not
leave the host and `--offline` does not turn them off. Since 0.31.0 a probe
goes only after BOB has checked the process holding the port; since 0.32.0 a
TLS probe sends no request before the certificate is verified.

No telemetry, no analytics, no automatic update check, no remote logging:
BOB never phones home.

## Data handling

  - **Reports**: Detailed `-d` reports are written to the user-configured
    log directory (default: `~/.local/share/bob/logs/`). File permissions
    are `0600` (owner-only; chowned back to `$SUDO_USER` when invoked under
    sudo, or `$DOAS_USER` under doas since 0.25.1). The report name is fully predictable (`bob_%Y%m%d_%H%M%S.log`)
    and the file is created as root under sudo, so since **v0.14.1** it is
    opened with `O_NOFOLLOW` and chowned through the descriptor already held
    (`os.fchown`) rather than by name: without that, anyone able to write in
    the target directory — reachable when an operator points `--output-dir`
    at a shared location — could pre-plant a symlink and have root truncate,
    then hand ownership of, an arbitrary file.
  - **Report writes are best-effort** (v0.14.1). The report is a side
    artifact and must never take the audit down with it: on the first I/O
    error the report disables itself, says so once on stderr, and the audit
    completes normally. Before v0.14.1 a full filesystem cost the entire
    run — exit 3 with no audit at all.
  - **Config**: `~/.config/bob/config.conf` is `0600` (owner-only).
  - **Baseline**: `~/.config/bob/last_baseline.json` is `0600`. Contains
    only finding keys, scores, and port lists — no secrets, no file
    contents, no PII other than the hostname.
  - **History**: `~/.config/bob/history.jsonl` is `0600`. One line per
    audit: timestamp + score + level. Rotated at 1000 entries.
  - **Beside each `-d` report** (v0.39.0) — three files, two levels of
    trust. The report and `<report>.state` (the run's baseline and history
    line, for `--manage-logs`'s comparison and history) are `0600`, owned by
    the report's owner, who can change both — so the comparison and history
    are only as trustworthy as the report. `<report>.note`, once someone
    annotates it, is root's, `0640`, in the report's group: the report's owner
    can read it, only BOB run as root changes its content; the directory's
    owner can still delete or replace the file, and a notes file not owned by
    root is said not to be BOB's. Both companions are written through a
    checked descriptor of the report's directory with no link followed, never
    listed, moved and deleted with the report. The notes journal records, for
    every action, the operator's account as the kernel's login uid names it
    (it survived sudo on the test host — measured; a session identity, not a
    proof of who typed) beside the `SUDO_USER`/`DOAS_USER` claim. Each line's
    digest covers the line without the note's text and salt — so the text's
    salted digest; a purge removes a note's text and salt from every line, not
    from copies made outside BOB (backups, snapshots). The journal is
    tamper-evident, not tamper-proof: its chained digests show a change made
    outside BOB, but they are no signature — root can recompute them, and on
    the test host root could rewrite its own login uid; lines removed from the
    end, or the file deleted by whoever owns the report's directory, leave no
    trace in the file itself.
  - **All state reads are bounded** (v0.14.1). Every state file, and the
    operator-supplied `--diff=PATH`, is read through
    `bob._atomic.read_text_capped()`, which refuses anything that is not a
    regular file and caps the read. Before that, a path resolving to a
    character device (`--diff=/dev/zero`, or `ignore.yml` symlinked to it)
    exhausted memory, and a FIFO blocked the process **forever** — a cron
    job that hangs instead of failing, on every subsequent run.

When BOB is invoked via `sudo` (or `doas`, since 0.25.1), files in `~/.config/bob/` are automatically
chowned back to `$SUDO_USER` (since v0.3.6) or `$DOAS_USER` so they remain readable/editable
without sudo afterwards. Since 0.26.1 nothing BOB writes there as root goes through a
symlink to somewhere outside the user's home — the history, baseline, recurrence
counters, configuration, ignore list, log directory and `-d` report alike. Every write
goes through a descriptor of its directory, checked first: a directory under the
user's home that resolved outside it (a symlinked `~/.config/bob`, `~/.config` or log
directory) is refused — nothing created, replaced, re-moded or handed over there — and
the refusal is said on stderr at the end of the audit; `--manage-logs` lists, deletes and
moves no report there. The file's own name is guarded as well: the history and the report
are opened with `O_NOFOLLOW`, the other state files renamed over their name. Every
hand-over goes through a descriptor opened with `O_NOFOLLOW`, checked the same way. A link that stays inside the
home is the user's own, and a run without `sudo` or `doas` is not judged. Before — every release
from 0.1.0 to 0.26.0, measured on ten of them — root followed such a link — writing to its target, re-moding it, creating it through a
dangling link and handing it to the invoking user, creating BOB's state files and report
in a linked directory and setting it to 0700 — so an account running as that user,
without root, could have had a file such as `/etc/shadow` or `/etc/ld.so.preload` handed
over by the next `sudo bob`, or `/etc` made unreadable to every other account.

A container that runs without root is read as root through its own process:
`/proc/<pid>/cwd` or `/proc/<pid>/root`, which resolve in that user's mount
namespace. Since 0.38.0 each such file is first opened with `O_PATH` — the file
itself is not opened — and checked through that descriptor: a regular file,
owned by the container's user, no larger than 1 MiB; only then is the same
object reopened for reading (`/proc/self/fd`, `st_dev`/`st_ino` compared).
0.36.0 and 0.37.0 opened it for reading first and refused it after: measured on
a Linux Mint 22.3 test host where unprivileged user namespaces are allowed, a
plain account — no Docker installed — that bind-mounted a device node over the
file and named a process like a Docker shim made `sudo bob` open that device.
The file's content stays the user's data: the checks say whose file it is, not
that what it holds can be trusted.

## Defense-in-depth recommendations (for packagers)

If BOB is packaged for a distro that supports MAC (AppArmor on Ubuntu/Debian,
SELinux on RHEL/Fedora):

  - BOB ships an AppArmor profile for the **scheduled-audit** unit only
    (`bob/data/apparmor/bob-audit`, since 0.57.0, B-055 step 5-C): attached
    best-effort (`AppArmorProfile=-bob-audit`) and in `complain` mode by
    default — enforce only after a per-distro `complain → aa-logprof → enforce`
    pass (field-validated enforce-clean on Linux Mint 22.3). No profile is
    shipped for the interactive `sudo bob` audit. Under SELinux `targeted`
    (measured on Fedora 44, enforcing) both the interactive audit
    (`unconfined_t`) and the scheduled unit (`unconfined_service_t`) run
    unconfined with no AVCs; BOB ships no SELinux policy module and runs within
    the host's existing SELinux context.
  - A profile that also confines the interactive audit belongs in `complain`
    mode first; `enforce` once a full audit logs no denial. Such a profile
    MUST allow read on `/etc/`, `/proc/`, `/sys/`, `/var/log/`,
    `~/.config/bob/`, `~/.ssh/`; the capabilities `setuid` and `setgid`
    (since 0.45.0 root gives up its rights to the calling account); the exec
    of the calling account's `sudo` or `doas` for `--fix --apply`; and the
    exec of the system tools BOB invokes, spanning firewall, systemd/journal,
    audit framework, MAC policy, kernel hardening, antivirus, rootkit
    scanning, NTP, Secure Boot, package manager — `bob/checks/` names each
    one it runs. A representative sample: `ufw`, `ss`, `iptables`, `ip6tables`, `nft`,
    `systemctl`, `journalctl`, `openssl`, `smartctl`, `fwupdmgr`,
    `aa-status`, `sestatus`, `mokutil`, `bootctl`, `sysctl`, `ip`,
    `swapon`, `timedatectl`, `chronyc`, `rkhunter`, `chkrootkit`,
    `clamscan`, `freshclam`, `aide`, `auditctl`, `fail2ban-client`,
    `postconf`, `snap`, `dpkg`, `apt-cache`.
  - Network outbound (HTTPS) must be allowed for the public IP lookup
    and webhook delivery, unless deployments rely exclusively on
    `--offline` mode.
  - Recommend installing BOB with `pipx` (default upstream install path) so
    it lives in `~/.local/pipx/venvs/bodyguard-of-bits/` rather than a
    shared system Python environment.

### Running as root: the package and its interpreter must be root-owned

When BOB runs as root (`sudo bob`), the root process imports and runs BOB's own
code before and during collection. Dropping to the calling account does not undo
this: a Python module, or the interpreter itself, installed where an unprivileged
account can write it is root's code the moment that install is launched with
`sudo`. This is a deployment precondition BOB cannot enforce on its own.

  - On a multi-user host, install BOB from a system package, or in a virtual
    environment owned by root, so that neither the package, its interpreter or
    venv, nor any entry on its import path is writable by an unprivileged
    account.
  - A `pip --user` install, a writable virtual environment, or a development
    checkout in a user's home is fine for an unprivileged audit or a single,
    fully trusted account, but must not be the code run by `sudo bob`.
  - This mirrors the plugin and rollback trust boundary: the code root runs is
    trusted; what it reads from the host is not.

## What static package scanners report

Scanners that read the published package without running it (PkgRadar, for
one) report patterns in BOB's code. Those reported so far, each read in the
code, are false positives; they are kept, with a comment at the line:

  - **"Dynamic dangerous import"** — `__import__("os")` in `bob/_sandbox.py`
    (reported on 0.45.1): it runs in BOB's own process before any plugin
    code, and returns the `os` already loaded; no plugin can reach it.
  - **"base64 decode combined with exec/subprocess"** — `bob/config_files.py`
    (reported on 0.46.0): the text of a configuration file crosses between
    root and the screen as base64 because JSON carries no raw bytes; once
    decoded it is checked by its own tool (`sshd -t`, `testparm`…) and written
    as a file, never executed. The same on 0.49.0 for
    `bob/config_rollback.py`: the former text of an sshd file is kept in
    root's rollback state (a 0600 JSON file) as base64 and given back as a
    file; its subprocesses are `systemctl`, `systemd-run` and the timer's
    launcher (BOB's own `fire`, run with `python -I`), their arguments fixed or
    a hexadecimal token — nothing decoded is run. And for `bob/ssh_keys.py`: base64 is the very form of an SSH
    key (`ssh-ed25519 AAAA…`), decoded to check the key's type, compute its
    SHA256 fingerprint and read, in an OpenSSH private key, its cipher and its
    public key (both in clear); its subprocesses are `ssh-add -l` and, since
    0.50.0, `ssh-add -L` (the agent's public keys, offered to allow).
  - **"Credential file access"** (`.ssh/`): BOB reads `~/.ssh` on purpose —
    the SSH checks and, since 0.47.0, the key panel of `--manage-config`. In
    the locales and `bob/data/ssh_directives.json`, `.ssh/` is text: messages
    and the defaults of directives (`IdentityFile ~/.ssh/id_ed25519…`). It
    reads key files as the calling account, sends none of them anywhere, and never
    reads a passphrase (`ssh-keygen` asks it itself).

A finding not listed here is worth a report (see *Reporting a vulnerability*).

## Disclosure policy

  - Coordinated disclosure preferred.
  - Embargo length: 30 days from acknowledgement to public fix, extensible
    by mutual agreement.
  - Credit: reporters are credited in the changelog unless they request
    anonymity.

## Acknowledgements

Cryptography or security researchers who have reported vulnerabilities to
BOB will be listed here.

*(none yet — be the first)*

---

© 2026 Cédric Clauzel
