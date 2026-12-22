<p align="center">
  <img src="https://raw.githubusercontent.com/Masbateno/bodyguard-of-bits/main/assets/logo_bob.png" alt="BOB — Bodyguard Of Bits" width="180">
</p>

*[Lire en français](README_FR.md)*

# BOB — Bodyguard Of Bits

![License](https://img.shields.io/badge/license-MIT-green)
![Release](https://img.shields.io/badge/version-0.58.0-brightgreen)
![PyPI](https://img.shields.io/pypi/v/bodyguard-of-bits?label=pypi&color=blue)
![Downloads](https://img.shields.io/pypi/dm/bodyguard-of-bits?label=downloads&color=blue)
![CI](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/tests.yml/badge.svg)
![Integration](https://github.com/Masbateno/bodyguard-of-bits/actions/workflows/integration.yml/badge.svg)
![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)
![Platform](https://img.shields.io/badge/platform-Debian%20%7C%20Ubuntu%20%7C%20Mint%20%7C%20Kali%20%7C%20Fedora%20%7C%20openSUSE%20%7C%20Alpine%20%7C%20Raspberry%20Pi-informational)
![Python](https://img.shields.io/pypi/pyversions/bodyguard-of-bits)

> [!NOTE]
> **eMudhra / emSign certificate incident (October 2026): BOB's release chain checked on 23 October 2026.**
> No difference found between the 105 releases published on PyPI (and the 104 wheels built by piwheels)
> and the source tagged in this repository; BOB is published with no stored PyPI token.
> What was checked, and what it does not cover: [SECURITY.md](SECURITY.md#release-chain-check-emsign-ca-incident).

**Linux hardening auditor for sysadmins who read the output.**

BOB is a CLI security audit and hardening tool for Linux systems. It runs 57 check sections across 6 score domains, maps findings to CIS benchmark sections when applicable, and shows not just *what* is wrong — but *why it matters* and *how to fix it with concrete commands*.

---

## Who it's for

- Sysadmins running periodic hardening reviews
- Power users who want more than a score and a list of flags
- Anyone tired of noisy, unactionable audit tools

BOB is not a scanner. It does not exploit, probe, or guess. It deterministically evaluates your configuration against CIS benchmarks and established best practices.

---

## Why BOB?

Lynis and OpenSCAP are solid, well-established tools — if you need broad compliance coverage or formal certification workflows, they're the right choice.

BOB serves a different purpose: **practical hardening for sysadmins who need to act on findings, not file them**. Every warning comes with a plain-language explanation (`--explain`) and, when one exists, a ready-to-run remediation command. The security score is context-aware — a machine directly exposed to the internet is held to a stricter standard than one behind NAT. Output is structured to be read in a terminal, not archived.

If you already run Lynis, BOB is not a replacement — it's a different lens, one that tells you what to do next.

---

## What BOB is — and is not

**BOB is** a hardening auditor. It evaluates configuration hygiene against CIS benchmarks and established best practices, **modulated by the active audit profile and detected network context**. The score reflects *configuration hygiene under the stated assumptions* — not an absolute security verdict.

**BOB is not:**

- a vulnerability scanner — it does not probe CVE databases, fingerprint software versions for known exploits, or test exploitation paths (use OpenVAS, Nessus, etc.);
- a threat-modeling engine — it does not enumerate attacker paths, test reachability from outside the host, or simulate compromise scenarios (use external scanners, red-team tooling, security teams);
- an autonomous verdict system — a clean score means *"hygienically configured for the chosen profile in the detected network context"*, not *"impossible to compromise"*. Human interpretation is required to translate the verdict into operational risk.

**Concrete consequences:**

- A 10/10 score on a desktop in a LAN does **not** mean a 10/10 on the same host moved to a public cloud — re-audit with the appropriate profile.
- A finding flagged as `improvement` rather than `action` reflects the network context (e.g. SSH password auth is acceptable hygiene on a LAN-only host, but should be tightened before exposing the host directly to the internet).
- The audit profile (`server` / `desktop` / `workstation` / `container`) encodes the threat model. Changing profile changes the verdict — that is the design.
- BOB's network-context detection (NAT / public IP / interface state) is **heuristic**, not active reachability probing. It tells you what BOB infers from the local system, not what an attacker would observe from outside.
- The score is an index built from BOB's rules (points per finding, ceilings, the six domains averaged), not a measured probability of compromise: two scores compare only at the same profile and the same scope. `--check` and `--skip` narrow the scope, and `--target` refuses them.
- The correlations flag the combinations of findings BOB knows (six rules, listed in [README_TECH](DOCUMENTS/README_TECH.md)), not every attack that combines several weaknesses.

A pure CIS-strict mode (no contextual modulation) is on the roadmap.

---

## Install

> **Safety**: BOB is audit-only. An audit executes only read-only commands (`ss`, `dpkg-query`, `systemctl status`, `sysctl -n`, `ufw status`, etc.) and writes only to `~/.config/bob` and its log directory. System changes happen only through explicit commands: `--install-completion`, `--install-cron`, and `--fix --apply`, and through the wizards' actions, each confirmed on the screen (since 0.46.0, `--manage-team` runs the team group's commands through your own sudo or doas). The `--fix --apply` mode prompts before each remediation, and only for commands BOB can run unattended — a diagnostic like `smartctl -a` is shown, never executed. Adding `--yes` skips the prompts: no one reads each command before it runs, which BOB says before the first one, and the journal of fixes records each command as run without confirmation. An audit takes from a few seconds to a few minutes depending on the host, and **reports its own duration** since v0.16.4, so you need not take that on trust.

### Prerequisites

`pipx` (the isolated Python app installer):

```bash
sudo apt install pipx && pipx ensurepath
```

> Open a new terminal after `pipx ensurepath` so the `PATH` change takes effect.

### Install BOB

```bash
pipx install bodyguard-of-bits
```

> **Required next step** — enable `sudo bob` + tab-completion by running `--install-completion` once (see [below](#enable-sudo-bob--bash-completion)). BOB also prints this reminder at the end of every audit until it is done.

> **On a Raspberry Pi?** See the [Raspberry Pi guide](DOCUMENTS/RASPBERRY_PI.md) — install and usage specifics, the boot-partition credential checks, and exactly what was validated on a real Pi Zero W.

---

## Enable `sudo bob` + bash completion

pipx installs the `bob` binary into `~/.local/bin/`, which is **not** in sudo's restricted `PATH`. Run `--install-completion` once with the absolute path — it installs the bash completion script and offers the symlink `/usr/local/bin/bob` → your `~/.local/bin/bob`, made through your own sudo once you confirm (since 0.54.0; a `/usr/local/bin/bob` that is a program is never replaced):

```bash
sudo ~/.local/bin/bob --install-completion
source /etc/bash_completion.d/bob
```

After this step, `sudo bob` works normally and `bob --<TAB>` completes options.

---

## After a major OS upgrade

A major distribution upgrade (a new Ubuntu, Mint or Fedora release) can swap the
system Python for a newer version and drop the old one. pipx ties each app to the
Python it was built with, so afterwards every pipx app — BOB included — fails to
start with `ModuleNotFoundError: No module named 'bob'`. Rebuild every pipx venv on
the new interpreter:

```bash
pipx reinstall-all
```

Use `reinstall-all`, **not** `pipx upgrade-all`: the latter cannot run inside the
broken venvs (their Python is gone). Your `/usr/local/bin/bob` symlink, bash
completion, config and history are untouched.

---

## Uninstall

```bash
sudo bob --manage-cron                    # first, delete any scheduled audit
sudo rm -f /usr/local/bin/bob /etc/bash_completion.d/bob
pipx uninstall bodyguard-of-bits
```

Your settings, ignore list, baseline, history and reports stay in `~/.config/bob/`
and in the report directory (`~/.local/share/bob/logs/` by default) until you delete them.

---

## Quick start

```
sudo bob                          # full audit (server profile, or desktop when a display manager is active)
sudo bob --verbose                # add CIS refs and remediation commands per finding
sudo bob --french                 # French output
sudo bob -d                       # save the full report to a log file
sudo bob --profile workstation    # workstation profile (SAVED as your default)
sudo bob --check ssh,hardening    # run only selected sections (see bob --check=list)
sudo bob --format json > out.json # machine output
bob --explain ssh.password_auth   # explain a finding (no sudo)
```

---

## Sample output

An excerpt of a real run on a Linux Mint 22.3 test host (BOB 0.38.0, run as root; the `desktop` profile chosen automatically). `⋮` marks lines left out; the header box also leaves out the logo and some rows.

```
$ sudo bob

ℹ [INFO] Desktop environment detected — using the 'desktop' profile (it reports a missing backup, auditd rules, AppArmor without an enforcing profile and SSH password logins as INFO, among others). Override with --profile server.
╔══════════════════════════════════════════════════════════════════════════════╗
║                            — Bodyguard Of Bits —                             ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  BOB 0.38.0  │  Linux hardening auditor                                      ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  System        : 🌿  Linux Mint 22.3                                         ║
║  Kernel        : 7.0.0-43-generic                                            ║
║  UFW           : 0.36.2                                                      ║
╚══════════════════════════════════════════════════════════════════════════════╝

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━ SYSTEM HARDENING ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━


┌──────────────────────────────────────────────────────────────────────────────┐
│  SYSTEM HARDENING ANALYSIS                                                   │
└──────────────────────────────────────────────────────────────────────────────┘

ℹ [INFO] Reverse path filtering in loose mode (rp_filter=2) — consider switching to strict mode (=1)
⚠ [WARNING] ICMP redirects accepted — risk of routing table manipulation
ℹ [INFO] Martian packet logging disabled — spoofed packets will not be logged
✔ [OK] ICMP broadcast echo is ignored
✔ [OK] SYN flood protection active (tcp_syncookies=1)
✔ [OK] IP source routing disabled (accept_source_route=0)
⚠ [WARNING] IPv6 ICMP redirects accepted — router impersonation attack possible on the local network
ℹ [INFO] ICMP redirect sending is on (send_redirects=1)
✔ [OK] Hard link protection enabled (fs.protected_hardlinks=1)
✔ [OK] Symbolic link protection enabled (fs.protected_symlinks=1)
✔ [OK] FIFO protection enabled (fs.protected_fifos=1)
✔ [OK] Regular-file protection enabled (fs.protected_regular=2)
⋮

╔══════════════════════════════════════════════════════════════════════════════╗
║  Security score : ≤ 7/10                                                     ║
║  Hardening gap : ✖ HIGH at best  (raised by posture: firewall inactive)      ║
║  Visibility : 1 section(s) not fully read — the score is a ceiling           ║
║  Network context : IPv4 behind NAT, public IPv6 (router filter unverified)   ║
║  Audit profile : Desktop                                                     ║
║  Duration : 57.1 s                                                           ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ✖ Action required                                                           ║
║    ✖  UFW firewall is disabled. Your machine is currently unprotected.       ║
║       → sudo ufw allow 22/tcp && sudo ufw --force enable                     ║
║       [CIS:4.1.3]                                                            ║
║       ? bob --explain firewall.inactive                                      ║
⋮

  Domain Scores
  ────────────────────────────────────────
  Firewall & Network  ≤ 3/10  ███░░░░░░░
  Exposure & Services   9/10  █████████░
  Access Control       10/10  ██████████
  System Hardening      7/10  ███████░░░
  Health & Resilience   8/10  ████████░░
  Detection Tools          —  reported, not scored
```

Each item of the *Action required* list shows a CIS reference when one applies, a remediation command when one exists, and an `--explain` hint linking to the longer rationale.

---

## Security checks — 57 check sections, 6 score domains

| Area | What it covers |
|------|----------------|
| **Firewall** | UFW rules, firewalld zones, iptables/nftables (when UFW is not running), IPv6 consistency, port exposure, routing beside UFW (FORWARD rules, `ip_forward`) |
| **SSH** | sshd_config hardening — PermitRootLogin, key strength, timeouts, forwarding |
| **Kernel hardening** | sysctl parameters (incl. `fs.protected_*`), kernel attack surface (unprivileged eBPF, perf events, user namespaces), kernel-reported CPU vulnerabilities and IOMMU, kernel modules, Secure Boot, firmware/microcode |
| **Boot & storage** | GRUB password/config permissions, mount options (nodev/nosuid/noexec), LUKS disk encryption, core-dump policy, kexec/kernel lockdown, `/proc` hidepid |
| **Services** | 39 known services with risk classification; Docker firewall bypass detection; CUPS print-service network exposure |
| **File permissions** | SUID/SGID audit, file capabilities, sensitive files, sudoers, polkit rule permissions; world-writable and unowned files (`--exhaustive`) |
| **User accounts** | Expired accounts, password policy and hashing algorithm, login.defs, PAM, account lockout (pam_faillock), su restriction (pam_wheel / su mode / BusyBox su), home and `.netrc` permissions, duplicate UIDs |
| **System updates & detection** | pending updates (apt, dnf, zypper, pacman, apk), package authenticity (signature / repository checks), system crypto policy, package-file integrity (`--exhaustive`), auditd rules, Fail2ban, ClamAV, AppArmor/SELinux, AIDE/Tripwire integrity, rkhunter, SMART, firmware/microcode |
| **Operations** | Log rotation, UFW log analysis (repeated blocked attempts, port scans), auth.log analysis, NTP sync, TLS cert expiry, systemd timers, Samba, cron jobs, backup (Timeshift included) |
| **Network** | Public IP context, network type detection (server/LAN/VPN), GeoIP optional |
| **Docker / Podman** | Daemon hardening, privileged containers, sensitive mounts |
| **Kubernetes node** | Kubelet and API server asked without credentials once their certificate is verified, authorisation mode, broad `cluster-admin` bindings, pod capabilities, sensitive hostPath mounts, host namespaces |

---

## CIS benchmark mapping

242 entries: **91 CIS Ubuntu 22.04 · 7 CIS Docker 1.6 · 7 CIS Kubernetes 2.0 · 1 CIS Red Hat 8/9 · 136 best-practice**, plus **339 cross-benchmark citations** on 95 keys (CIS Debian 12/13 and CIS Ubuntu 24.04/26.04 — 26.04 since 0.40.0, Level 1 only, as ComplianceAsCode publishes it), sourced from [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) so every control number is verifiable rather than invented.

Each finding with a formal CIS code displays `[CIS:X.Y.Z]` inline in the summary box.  
Full reference text is shown in `--verbose` mode.  
`--explain KEY` returns the WHY, the HOW, the CIS section, and an **Also cited in** block naming the same control's number in every other benchmark that covers it. `--explain list` and the wizard group all keys as a folder tree — CIS distribution → benchmark version → type.

---

## --explain

```
bob --explain                     # interactive TUI — ↑↓/jk PgUp/PgDn g/G to navigate, Enter to view, l to switch language
bob --explain ssh.password_auth   # direct lookup
bob --explain list                # list all explainable keys
```

No sudo required. Fully offline — no external calls or data collection.

---

## Audit profiles

| Profile | Use case |
|---------|----------|
| `server` | Default — every finding at its full severity. Used when no profile is set, unless BOB finds an active display manager: it then picks `desktop` and says so in an INFO line |
| `desktop` | Relaxed for personal machines — extends `server` and downgrades 38 findings to INFO, among them SSH password authentication and forwarding, automatic updates, a missing backup, auditd, AppArmor without an enforcing profile, Secure Boot, and the freshness of rootkit / ClamAV / file-integrity scans |
| `workstation` | First-class business-tier profile since v0.8.1 (no longer an alias to `desktop`) — keeps backup / auditd / AppArmor (no profile loaded, none enforcing) findings at WARN while relaxing the same SSH / clamav / rootkit / file-integrity ergonomics as `desktop` |
| `container` | Extends `desktop` and skips 17 host-level sections: sysctl hardening, kernel modules and kernel hardening, Secure Boot, Raspberry Pi, auditd, suid_audit, Docker-in-Docker, disk and memory, fail2ban, ClamAV, NTP, MAC policy, backup, and the intrusion-detection and integrity tools (rootkit, file integrity) |

```
sudo bob --profile workstation
```

User-defined profiles: `~/.config/bob/profiles/`

---

## Output formats

```
sudo bob                          # terminal (default)
sudo bob --format json            # JSON
sudo bob --format csv             # CSV
sudo bob --format markdown        # Markdown
sudo bob --html                   # standalone HTML report
sudo bob --output-dir /var/reports --format json
```

---

## Automation

**Cron scheduling:**
```
sudo bob --install-cron           # interactive wizard
sudo bob --bob-tui                # every wizard in one menu (F2-F8, Ctrl+G, Esc)
sudo bob --manage-config          # SSH, Bash, APT, Samba, CUPS, kernel, GRUB: edit/delete, checked first, copies
bob --manage-services             # systemd services: seen; started, stopped, at boot (asked, your sudo)
sudo bob --manage-cron            # manage installed jobs
```
Jobs live in `/etc/cron.d/bob-{name}` — or, since 0.53.0 on a host run by systemd, in a hardened systemd timer, `/etc/systemd/system/bob-audit-{name}.timer` ([AUTOMATION.md](DOCUMENTS/AUTOMATION.md)). Email notification on exit code > 0.

**Webhooks** (generic JSON or Slack):
```
sudo bob --webhook https://hooks.slack.com/...
```

**Score history and trends:**
```
sudo bob --history                # sparkline of past scores
```

**Diff mode:**
```
sudo bob --diff                   # show only changes since last baseline
```

**Score breakdown:**
```
sudo bob --breakdown              # full score computation path (-B shorthand)
sudo bob -B
```

**Watch mode:**
```
sudo bob --watch=60               # rerun every 60 seconds
```

---

## Custom services

Drop a `.json` file — a JSON array of service entries — into `~/.config/bob/services.d/` to extend the service registry:

```json
[
  {
    "id": "my_app",
    "label": "My App",
    "packages": ["my-app"],
    "services": ["my-app"],
    "ports": ["9000/tcp"],
    "risk": "medium"
  }
]
```

An entry BOB cannot use is skipped and the rest of the file still loads; set `BOB_DEBUG=1` to see why an entry was skipped.

---

## SUID whitelist

On Kali and other security-focused distributions, legitimate tools ship with the SUID bit set. Declare approved basenames or glob patterns in `~/.config/bob/config.conf` to suppress them from the "unexpected SUID" warning:

```
# ~/.config/bob/config.conf
suid_whitelist = kismet_cap_*, my_enterprise_tool
```

Patterns are matched against the binary basename using `fnmatch`. Suppressed binaries are reported as INFO so the whitelist is always visible.

---

## Exit codes

> **Stable public API** — these codes will not change within a major version.

The code reflects the *findings*, not the score:

| Code | Constant | Meaning |
|------|----------|---------|
| `0` | `EXIT_OK` | Clean audit — no alerts, no warnings |
| `1` | `EXIT_WARNINGS` | Warnings detected (improvements suggested) |
| `2` | `EXIT_ALERTS` | Alerts detected — action required |
| `3` | `EXIT_ERROR` | Technical error (CLI parsing, IO, internal) |
| `4` | `EXIT_TARGET_MISSED` | `--target N` specified and score < N, **or anything could not be read** (v0.16.2, widened from "is an upper bound"): a score nothing verified cannot satisfy a gate, so it fails closed |

Note that `3` is a **technical error**, not a bad score: a failing audit never
exits 3. Use `--target N` if you want a score threshold to gate CI. It needs a full
audit: `--target` with `--check` or `--skip` is refused before anything runs (v0.52.0).

---

## Requirements

- Python 3.10+
- Root (`sudo`)
- `ss`, `systemctl` — standard on most Linux systems

Optional: `geoip2` for IP geolocation (`pipx inject bodyguard-of-bits geoip2`)

---

## Distribution support

| Tier | Distros | Status |
|------|---------|--------|
| **Tier 1** (validated on real hardware) | Linux Mint 22.3, Debian 13, Ubuntu Server 26.04, Fedora 44 Server, openSUSE Leap 16, Alpine 3.24 (OpenRC, no systemd), Kali Rolling | Full feature set, each stress-tested on a real machine across the v0.20.x–v0.22.x cycles — exhaustive multi-angle passes covering firewalld and SELinux (Fedora, openSUSE), AppArmor (Kali), socket-activated services, cross-distro updates, and remediation round-trips. Mint and Debian are daily-driven; the rest are dedicated test machines — Ubuntu 26.04 on Python 3.14, Fedora 44 (SELinux enforcing, firewalld), openSUSE Leap 16 (zypper, SELinux), Kali Rolling (AppArmor, no-security-channel updates; also exercised in CI on every PR) |
| **Tier 2** (validated in CI on every PR) | Debian 12, Ubuntu 22.04/24.04 · **Debian Bookworm arm64** (emulated) | CI runs a smoke + offline audit on every PR — on these, and since 0.28.2 on a container of each Tier 1 release too (Debian 13, Ubuntu 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24, Kali Rolling); no locale sentinels, no Python tracebacks, and the arm64 job additionally asserts that x86 firmware concepts degrade and that the Raspberry Pi section fires. Earlier releases were also hand-audited on throwaway VMs (Fedora 43, openSUSE Leap 15.6, Alpine 3.22) — that pass is where the v0.17.1 and v0.18.0 defects were found — but those OS families are now covered by real hardware in Tier 1, so the per-release VM pass has been retired |
| **Tier 3** (works, not validated on hardware) | Other Debian/RHEL/SUSE/Arch-family Linux · **Raspberry Pi OS** (Bookworm, arm64) | Best-effort; checks degrade gracefully. The Raspberry Pi *section* is covered by the arm64 CI job above; the *board* has been audited once on physical hardware (a Pi Zero W, trixie, v0.18.1) — see below |

**Raspberry Pi** is recognised as of v0.17.0. BOB reads the board name from the device tree and reports what a PC does not have: provisioning credentials left on the FAT boot partition — the Imager's `userconf.txt` on Bookworm, and on trixie the cloud-init seed, whose `user-data` holds the account's password hash and `network-config` the Wi-Fi key, on a filesystem that carries no ownership of its own — the first-boot `ssh` marker, and the distribution's historical `pi` account when it can actually log in. x86 firmware concepts degrade instead of deducting: microcode is not applicable, and Secure Boot reports that no UEFI was found rather than claiming a BIOS the board does not have. BOB does **not** test whether the `pi` account still has the default password: that needs `crypt`, which Python removed from the standard library in 3.13. The section was field tested on emulated `aarch64` (qemu-user): the board is read from the device tree, the boot partition resolves to Bookworm's `/boot/firmware`, the imager's yescrypt hash is recognised, and the `--fix --apply` round trip removes the file and clears the finding. Emulation is not hardware, and it is not silently equivalent either — `setrlimit(RLIMIT_AS)` returns success and applies nothing under qemu-user, which is how the plugin sandbox was caught claiming a memory cap it never got. An arm64 job runs on every PR: it refuses to pass unless `uname -m` really says `aarch64`, then asserts the audit exits cleanly, that microcode degrades, that no UEFI is not announced as a BIOS, and that the Raspberry Pi section fires on a simulated board. **v0.18.1 is the first release audited on a physical Pi** — a Zero W on Raspbian 13 trixie — and it found what emulation never could: the boot-partition check was looking for a file trixie no longer writes, while the cloud-init seed next to it held the sudo account's current hash, and SSH brute-force detection was blind to OpenSSH ≥ 9.8. One board is not a matrix: reports from other models are still worth more than any number of emulated runs.

Pending updates are read through the host's package manager — apt, dnf, zypper, pacman or apk. Pending security updates cost 2 points where the manager can tell a security fix from a regular update (apt with a `-security` suite, dnf, zypper). pacman, apk and a rolling apt distribution with no `-security` suite (Kali) cannot, so there BOB reports the pending packages as INFO and says it cannot classify them, rather than reading "no security update" as "up to date". The unattended-upgrades check is apt-only; on Linux Mint, the Update Manager's own automation (`mintupdate-automation upgrade enable`) counts as automatic updates too, since 0.38.0. CIS Ubuntu 22.04 references are still emitted when the underlying control (sysctl flags, SSH config, file permissions) is OS-agnostic. Since 0.42.0 the screen cites the host's own benchmark when a citation exists for it — CIS Ubuntu 24.04 on Linux Mint 22, read from `/etc/os-release` — and the CIS Ubuntu 22.04 reference otherwise.

**Remediation commands are chosen for your package manager** since v0.17.0. Before that every "install this" finding read `sudo apt install …` on every host, and the package names were Debian's — `sudo dnf install auditd` installs nothing, because Fedora calls it `audit`. The names were measured in containers rather than recalled, and where BOB has no measured name for your manager it says so instead of inventing a command: an instruction that installs nothing is worse than an admission, because you have no reason to doubt it.

The same release fixed a query that answered yes to everything on the whole RPM family. `rpm -q nosuchpackage` prints *"package nosuchpackage is not installed"* on **stdout** and exits 1; BOB counted any output as proof of installation, so on Fedora, RHEL and openSUSE every package read as installed — including names that exist nowhere. The visible effect was an audit reporting on services that were not there, and a microcode verdict of "OK" that had checked nothing. **If you run BOB on an RPM-based distribution, v0.17.0 is not optional.**

The same release stopped BOB reading Debian's filenames to decide. `/etc/pam.d/common-password` is Debian's name for the PAM password stack, and the password-policy check deducted a point on every Fedora, RHEL, openSUSE and Arch host having read nothing — Fedora's `system-auth` carries `pam_pwquality.so` on line 13. Alpine, which has no PAM at all, now gets "could not establish" rather than a deduction, and the score says it is a ceiling.

---

## See also

- [Tutorial — getting started](DOCUMENTS/TUTORIAL.md)
- [Raspberry Pi guide](DOCUMENTS/RASPBERRY_PI.md)
- [Full technical reference](DOCUMENTS/README_TECH.md)
- [Changelog](CHANGELOG.md)
- [Backlog — open items by severity, and an annex on running as root (B-055)](BACKLOG.md)
- [Developer guide](DOCUMENTS/README_DEV.md)
- [Automation guide](DOCUMENTS/AUTOMATION.md)
- [The journal of `--fix --apply`, and how a falsification shows](DOCUMENTS/FIX_JOURNAL.md)
- [Team perimeters: who is expected to do what with BOB, and what is written when someone steps outside](DOCUMENTS/AUTOMATION.md#team-perimeters)

---

## License

MIT — see [LICENSE](LICENSE).

---

## Contributing

Issues and pull requests are welcome at [github.com/Masbateno/bodyguard-of-bits](https://github.com/Masbateno/bodyguard-of-bits/issues). For substantial features, opening an issue first to discuss scope is appreciated.

---

© 2026 Cédric Clauzel
