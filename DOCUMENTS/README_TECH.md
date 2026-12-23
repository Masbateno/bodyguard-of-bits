<p align="center">
  <img src="https://raw.githubusercontent.com/Masbateno/bodyguard-of-bits/main/assets/logo_bob.png" alt="BOB — Bodyguard Of Bits" width="180">
</p>

*[Lire en français](README_TECH_FR.md)* · *[Vue d'ensemble](../README.md)*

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

BOB is a Linux hardening auditor for sysadmins and power users. It runs 57 check sections across 6 score domains, maps findings to CIS benchmarks when applicable, and provides clear explanations with ready-to-run remediation commands.

---

## Features

### Core audit

- **ASCII banner** with system information — distro, host, kernel, the firewall tools' versions (UFW, firewalld, iptables, nftables), init system, user, date
- **Firewall status check** — UFW, firewalld (default zone and its target) or a raw nftables/iptables default-deny ruleset: active/inactive, default incoming policy; a firewalld default zone whose target is ACCEPT is an ALERT −3, like UFW's ALLOW default (v0.24.2); no active firewall at all caps *Firewall & Network* at 3/10, as an inactive UFW does (0.26.0), while a firewalld that `firewall-cmd` cannot query is reported as not established, neither alerted nor capped; on Alpine, awall is named as the front-end with its enabled policies (banner and firewall section), and "awall installed, no policy enabled" is said as such, with no `ufw` to install beside it (0.26.0)
- **UFW rule analysis** — duplicate rules, unrestricted `allow from any`, IPv6 consistency; run only while UFW is active (0.26.0: before, a host without UFW was told "No duplicate UFW rules detected")
- **Contextual scoring** — network context detection (direct public IP or an active DDNS client vs NAT); penalties are heavier on internet-exposed machines — a public IP or DDNS (an uncovered open port goes 1 → 2 points; a high/critical exposed service 2 → 3); firewall inactive caps the Firewall & Network domain at 3/10 — the global score is a weighted average of the domains, and the risk level gets a floor (wording corrected in v0.38.0: measured, a host with UFW inactive scored 7/10 under `--check=updates`); behind a NAT, the attack-surface line is a neutral ℹ, no longer a green check: the host carries no public address, and the router's forwards, DMZ, UPnP and IPv6 are not checked from it (v0.38.0)
- **Security score** 0–10 with its level, shown as *Hardening gap* since v0.42.0 (the `risk` field of the JSON and CSV outputs): LOW / MEDIUM / HIGH / CRITICAL; findings split into *Action required* / *Possible improvements* / *Normal configuration*
- **Audit profiles** — `server` (default), `desktop`, `workstation`, `container`; active profile shown in the summary box. **v0.8.1 BREAKING**: `workstation` is no longer an alias for `desktop` and ships its own business-tier overrides (backup / auditd / mac_policy kept at WARN while desktop relaxes them to INFO)
- **CIS compliance mapping inline** — each finding shows its CIS code `[CIS:X.Y.Z]` in the summary box; full reference text in `--verbose` mode — since v0.42.0 the host's own benchmark when a citation exists for it (read from `/etc/os-release`: Linux Mint 22 → CIS Ubuntu 24.04), the primary reference otherwise; 242 entries (92 formal CIS, 136 best-practice, 7 Docker, 7 Kubernetes)
- **6 thematic group headers** — output organised into: FIREWALL & NETWORK / EXPOSURE & SERVICES / ACCESS CONTROL / SYSTEM HARDENING / HEALTH & RESILIENCE / DETECTION TOOLS
- **`--target N`** — score target (1–10); shown in the summary box; returns exit code 4 when score < target, **and since v0.16.2 whenever anything could not be read** — a score nothing verified cannot satisfy a gate (CI-ready). v0.16.0 said "whenever the score is an upper bound"; that stopped covering the case where blindness removes a whole scoring domain, which is the least trustworthy run of all

### Network & firewall

- **39 known network services** detected with UFW exposure analysis and two-axis risk context (exposure + threat) for critical and high-risk services; installed but inactive CRITICAL/HIGH services emit ⚠ + risk context block; the block of a service that does not run says so on its level line, on screen and in the report (v0.38.0)
- **Services panorama** — compact table of all 39 known services after the audit: SERVICE / STATUS / PORT(S) / SCOPE; non-installed services shown dimmed. Since v0.35.0 SCOPE names, in one word, the widest reach the services section concluded for the service's ports (anyone, unfiltered, accepted, unsettled, LAN, one host, this host, denied, no listener; “not examined” for an installed service with no reach recorded — not examined by the section, its port listening or none declared —, “—” for a service not installed, and nothing else); it was a ✔ for any raw exposure but open-to-everyone, a port no firewall filtered included. States come from systemd, or — since v0.18.0 — from OpenRC on hosts without it (Alpine, Gentoo, Devuan), where `rc-service status` exit codes are read and existence is settled by `/etc/init.d/<name>`, so a probe that could not run is never read as a stopped daemon. A service **enabled but not running** is reported and scored like its mirror, *running but not enabled*
- **iptables/nftables audit** — when UFW is inactive: detects active backend (iptables vs nftables); checks INPUT and FORWARD default policies, the loopback rule and the ESTABLISHED/RELATED rule: INPUT accepting everything — by its policy, or (v0.25.0) by a first rule that accepts all behind a DROP policy — → ALERT −3 pts, with no command (which rule to keep is the operator's); an nftables ruleset that filters no inbound traffic, or no firewall backend at all → WARN −3 pts; FORWARD policy ACCEPT, no loopback rule or no ESTABLISHED/RELATED rule → WARN −1 pt each. Since v0.31.0 the per-port verdict follows a destination NAT to the port it reaches (forms it cannot follow keep the cautious reading; the forwarded path and the backend are not weighed per port) and weighs the IPv4 legacy filter, raw, mangle and security tables beside nftables; since v0.32.0 the IPv6 legacy tables enter the IPv6 port verdict too (shown in the ports section, not scored). A ruleset BOB could read only in part is reported as not established — INFO, the score an upper bound — not as a missing firewall (v0.30.0). Since v0.34.0 an ICMP or ICMPv6 rule that names a message type no longer leaves a port's verdict unknown (neighbour-discovery types aside); an IPv6 port accepted under a drop policy that admits no neighbour discovery is not established rather than open (whether it is reached depends on neighbour state); and IPv6 NAT redirections enter the IPv6 port verdict (a `dnat` to another address is not followed: not established)
- **Docker analysis** — iptables bypass detection and list of ports exposed by running containers
- **Container hardening** (`docker_hardening`) — running containers of every runtime root can ask, Docker and podman (since v0.33.0 each one, deduplicated, no longer Docker alone when both are present): a privileged container → WARN −1 pt; a runtime socket mounted in a container → WARN −1 pt; containers running as root, host network mode, userns-remap not configured (Docker) → INFO. A runtime that does not answer, and rootless podman containers (seen from /proc, by user; nothing is run as that user), are said and not examined — INFO, the score an upper bound (v0.33.0). Since v0.34.0, accounts in the `docker` group (its member list and the accounts whose primary group it is) → WARN −2 pts while a system Docker socket (`/run/docker.sock`, `/var/run/docker.sock`) owned by the group with group write has a listener (the `__SO_ACCEPTCON` flag in `/proc/net/unix`) — Docker's documentation calls the group root-level; with the socket file left and no listener → INFO; the socket's state unreadable → INFO, the score an upper bound. Since v0.35.0 the −2 needs a root process among the holders of the listening socket (`/proc/*/fd`) — holding its descriptor, which is not proof that this process serves the connections: a listener held by root and another account counts, a cautious choice, not measured; a non-root listener → INFO; the `lxd` group is read the same way against LXD's socket (`/var/snap/lxd/common/lxd/unix.socket`, `/var/lib/lxd/unix.socket`) → WARN −2 pts — LXD's documentation calls that access full; with the docker group already counted, the lxd group is said without a second −2 (the same power counts once per host, decided by the score engine after the profile and `--ignore`: a waived docker group leaves the lxd group counted); system accounts in either group (uid below 1000, a shell that allows no login) are counted and named apart. Since v0.35.0 too, a dockerd that only systemd's `docker.socket` would start is not asked (asking started it, measured) → INFO, the score an upper bound while Docker containers run, counted from their containerd shims; a rootless dockerd, and containers containerd runs as root outside Docker and Kubernetes → INFO, the score an upper bound. Since v0.36.0 each rootless container — podman's (its `conmon`, a `podman exec` session's own conmon no longer counted as one more container) and a rootless dockerd's (its shim) — is examined from the OCI `config.json` its runtime keeps, read as root through `/proc/<pid>/cwd` (Docker: the bundle lives in rootlesskit's mount namespace) or `/proc/<pid>/root` (podman, `-b`), opened without following a final symlink and kept only as a regular file the container's user owns, under 1 MiB; nothing is run as the user. Its wider shapes are named — privileged, `CAP_SYS_ADMIN`, the host's network (rootlesskit's own for Docker, the host's for podman), the host's PID namespace, host paths mounted — INFO, no point (measured on both runtimes: each shape tried stayed within its user's rights), and the score is no longer an upper bound for them — the lifting rests on the runtime itself (shim, conmon) running as the user, which BOB checks and which bounds every container process to that user's rights, not on interpreting every OCI field; one whose configuration cannot be read stays unexamined. A rootless Docker container is named (v0.37.0) from its dockerd's `<data-root>/containers/<id>/config.v2.json` — data root from `--data-root`, the user's `daemon.json`, `$XDG_DATA_HOME/docker` or `~/.local/share/docker`, each measured — read like the OCI configuration (the user's regular file, no final symlink, ≤ 1 MiB), kept only when its ID is the shim's and its name one Docker could give; otherwise the short ID. A stopped system dockerd (no root `dockerd`, nothing listening on its socket) with no root shim left is not asked → INFO, no upper bound (v0.36.0; it read as a runtime that did not answer). Incus is read as LXD (v0.36.0): the `incus-admin` group against `/var/lib/incus/unix.socket` → WARN −2 pts — Incus's documentation calls local access full — counted once with the docker and lxd groups; the `incus` group (`/var/lib/incus/unix.socket.user`, a project of each member's own) → INFO, not counted. Limits: ACLs and a TCP-listening dockerd are not read; the fix (`gpasswd -d`, members of the group's list only) is never run unattended by `--fix`; a rootless container's configuration file is looked at before root opens it (v0.38.0): `O_PATH`, then only a regular file of the user, ≤ 1 MiB, reopened through `/proc/self/fd` and checked to be the same inode — 0.36.0-0.37.0 opened it first, and the path runs through the user's own mount namespace, so a plain account that bind-mounted a device node over it made BOB open that device as root (measured on Linux Mint 22.3 with unprivileged user namespaces allowed). Limit: a plain account can make a process look like a rootless container's shim — it can only add a line under its own name, never hide one
- **Routing beside UFW** (`firewall_drivers`) — beside an active UFW: an ACCEPT rule in INPUT that another tool left → WARN −2 pts (one that reaches only the loopback is skipped; one that admits only established traffic, or a packet mark no new packet can carry → INFO); nftables running in parallel → WARN −1 pt; an ACCEPT rule in FORWARD → WARN −1 pt each, unless a routing mechanism runs — a `dockerd` running as root (v0.35.0: a rootless one routes nothing through the host, measured), a WireGuard interface (v0.32.0: no longer when they are only installed or configured), a libvirt network that routes (v0.31.3), a Kubernetes node, LXD or Incus running with a bridge of its own (v0.36.0: Incus sets both forwarding knobs for its NAT bridge, measured; the rule rests on the daemon and its bridge, whatever the bridge's NAT setting — BOB does not check that traffic is routed) — and then, since v0.33.0, still −1 for a rule naming an interface that does not exist and that no running mechanism owns (another interface of the same rule does not excuse it), or carrying MicroK8s' comment while MicroK8s does not run; a rule naming only existing interfaces BOB cannot attribute stays excused; and, with or without UFW, `ip_forward` enabled with no routing mechanism → WARN −1 pt. When WireGuard is the only routing mechanism detected and the kernel has forwarded no IPv4 datagram since boot (`Ip: ForwDatagrams`), an INFO says so, without a point or a command (v0.34.0; the count is host-wide and, in a network namespace, starts with it). Since v0.36.0 IPv6 forwarding is read too — `net.ipv6.conf.all.forwarding`, the knob that routes (measured: the per-interface ones alone do not) — and judged as IPv4's: excused by a running mechanism, said without a point for an idle WireGuard client (`Ip6OutForwDatagrams`), otherwise WARN −1 pt (INFO under the desktop and workstation profiles, as for IPv4); a host forwarding both families without a mechanism loses a point for each — two forwarding mechanisms, two different traffics routed
- **Virtualisation analysis** — detects active hypervisors (libvirt/KVM, VirtualBox, VMware, LXD/LXC, Incus — since v0.36.0, and an LXD bridge left without its daemon no longer names LXD) and Snap network packages that may create bridge interfaces and bypass UFW. Since v0.31.3 libvirt is said while one of its networks is NAT or routed — the modes libvirt writes firewall rules for — read from its state files (see `firewall_drivers`), not because `virsh`, `libvirtd` or a `virbr*` interface exists. Since v0.35.0 what libvirt's own rules admit towards the VMs is read — `LIBVIRT_FWI` (iptables) or chain `guest_input` of `table ip libvirt_network` (nftables); since v0.36.0 both, per bridge (measured on Debian 13: an empty `LIBVIRT_FWI` stayed in iptables after a switch to nftables and hid the rules — a bridge both backends name is open only if both admit new connections): a network whose accept requires established/related traffic (NAT) → INFO; one that admits new connections (routed) → WARN, no point, naming its bridge and subnet; rules unread → INFO
- **Listening ports analysis** — unified single-pass; system ports reported once; UDP ports above 32767 (kernel-assigned, usually client sockets) not judged but named, with their holder, since v0.42.0 — they were dropped without a word until then; NetBIOS handled with contextual warning
- **DDNS / external exposure detection** — detects active DDNS clients (ddclient, inadyn, No-IP, DuckDNS); extracts configured domain; crosses with unrestricted UFW ALLOW rules to identify internet-exposed ports
- **Exposure classification** per service: `open to internet` / `local network only` (or `the single host X` when the rule names one address — v0.24.1) / `blocked by UFW` / `no rule`; on a firewalld or raw nftables/iptables host the port is attributed to that filter, not to a missing UFW rule. Since v0.31.0 the UFW rules are read as UFW applies them — rules naming no port, the first rule that matches, each rule for its own source and family, the default incoming policy for what the rules leave. Since v0.31.3 an admission limited to an interface (`allow in on cali+`) counts only when a client from the network can arrive on that interface — one holding an address on a network (not link-local, a prefix shorter than /32 or /128) or a route to one (a default route, or any route shorter than /32 or /128), read with `ip` — an estimate, not a reachability analysis; the services, ports and IPv6 sections all read it so (measured on a MicroK8s node with the rules MicroK8s documents: Samba and Nextcloud had read "open to the internet", ALERT −2 each, while only SSH answered from the LAN). Interfaces that cannot be read keep every rule. A classification, not a reconstruction of UFW: a refusal limited to an interface, and destination constraints, are not modelled, so it can overstate an exposure, never understate it. Since v0.32.0 a port nothing listens on is "not listening" (INFO) when the listening ports could be read, whether a rule admits it or none names it (a rule that refuses it still reads blocked); when they could not, the rule decides, as before. A listener bound to 127.0.0.1 with `route_localnet` enabled or unreadable is not established — INFO, the score a ceiling (v0.30.0)
- **IPv6 consistency check** — detects IPv6 listeners not covered by a matching UFW v6 rule; conflict detection when IPv6 is disabled globally but listeners are present; link-local/ULA-only addresses downgraded to INFO (still named reachable from the LAN, UFW not filtering them — v0.24.1); on a host without UFW the listeners are attributed to the filter that governs them, with no claim about which address families a raw ruleset covers (v0.24.1); with UFW set to IPV6=no, BOB reads the IPv6 INPUT policy — UFW then drops all IPv6, so the listeners are reported blocked, not exposed (v0.24.2); under firewalld the default zone's target decides for IPv6 as for IPv4 (v0.24.2); dual-stack sockets (`*:port`) count as IPv6 listeners, and under UFW's default deny or reject a listener with no rule of its own is covered unless a rule naming no port admits it (v0.31.0); a port with any rule of its own still reads covered, even when that rule refuses only some sources — except at UFW's default allow, where such a port with no rule admitting it from any address is weighed as uncovered (v0.31.2); on a raw nftables/iptables host with IPv6 listeners, the IPv6 families are read (v0.27.0): IPv6 accepted by default with a global address → WARN −2 pts, refused by default → INFO, refused in part → not established, INFO; behind an IPv4 NAT with a public IPv6 address, an IPv6 listener the host's rules leave reachable or unweighed makes the score a ceiling, since the router's IPv6 filter decides and cannot be read from the host (v0.31.1); with UFW's IPv6 off, the count of unreachable IPv6 services includes the internal ones BOB never advises opening (avahi…) (v0.38.0)
- **UFW logging level check** — `off` → ALERT −2 pts (no visibility into blocked traffic); `low`/`medium` → OK; `high`/`full` → INFO
- **Port exposure grouping** — groups exposed listening services by interface scope and risk level; system daemons on known OS ports classified separately from user-space apps
- **CUPS print service** — flags a CUPS daemon listening beyond localhost (`Listen`/`Port` on a non-loopback address) → WARN −1 pt; the fix removes exactly the `Listen`/`Port` lines BOB read, keeps a `Listen localhost:<port>` and restarts CUPS through the host's init system (v0.25.0 — `cupsctl --no-remote-any` exited 0 and changed nothing on a hand-written `Listen`); `Browsing On` (network printer advertisement) → INFO; localhost- or socket-only reads OK; no `cupsd.conf` → not audited (v0.21.0)

### System hardening

- **Network & filesystem sysctls** — rp_filter, ICMP redirects (IPv4 accept/send, IPv6 accept), source routing, SYN cookies and `fs.protected_hardlinks`/`symlinks`/`fifos`/`regular` → WARN −1 pt each when weakened (rp_filter and send_redirects relaxed to INFO by the desktop/workstation profiles); log_martians and ICMP broadcast echo → INFO. Automatic updates belong to the updates audit, AppArmor/SELinux to the MAC policy audit. Since v0.31.0 the redirect, source-route and log_martians knobs are read per interface and on conf/default, as the kernel combines them with conf/all; the redirect fixes set each named interface and persist conf/all and conf/default; since v0.32.0 `send_redirects` is INFO, without points, when none of the interfaces it is on forwards (the kernel then sends no redirect)
- **SSH security audit** — full `sshd_config` analysis (12 directives with value rules — X11Forwarding and AllowTcpForwarding not reported under `DisableForwarding yes`, which overrides them (v0.34.0; `sshd -T` still prints them at yes); AllowTcpForwarding absent from sshd_config — OpenSSH's default, yes — said as an INFO without a point, written `yes` WARN −1 (v0.36.0) — plus AllowUsers/AllowGroups/DenyUsers/DenyGroups access lists and weak Ciphers/MACs/KEX); private key audit (type, size, passphrase); host keys: a DSA key (v0.33.0) or an RSA key below 2048 bits (v0.32.0) that sshd serves under the effective sshd_config → WARN −1 pt, one it does not serve → INFO, and with sshd_config unreadable → INFO, the score an upper bound; `authorized_keys` inspection; `~/.ssh/config` client-side check; `known_hosts` entry count; distro-aware install hints; `Include`d drop-ins parsed in order. `Match` blocks (v0.37.0, measured with `sshd -T -C`): read to the next `Match` or the end of their file; `Match all` is a block every session matches, not a return to the global settings — its value beats the global one wherever it stands, and a later block's value for that key is never applied (sshd keeps the first matching block's), so it is weighed as the effective setting, without a global command, which would change nothing; each block's settings are laid over the global ones and weighed on the same scale, a weakened key costing once whichever blocks reopen it, the message naming the block (no command: the edit is in that block); `PermitRootLogin` counts only in a block whose criteria can match root (`User`/`Group` criteria read with negation, the account's real groups); a block that reaches no account → INFO; an `Include` inside a block is followed (v0.38.0): what it brings belongs to that block, the first value winning across the file boundary, a `Match` inside the included file needing both criteria, the same file included in two blocks belonging to both (measured with `sshd -T -C`); an included file that cannot be read keeps the score a ceiling; a setting an earlier block certainly takes first — every keyword of the earlier block present in the later one with a list inside it (addresses by range, users, groups, hosts and ports by pattern), no negation in the earlier block — is left out and said (`ssh.match_block_shadowed`, v0.38.0, 13 configurations measured); any other overlap is still counted, an error on the side of a deduction too many — since v0.41.0 with what `sshd -T -C` says beside it: BOB asks sshd for connections the block takes (its entries, the edges of its address ranges, what the earlier block leaves out) and shows the one where the block's value applies (`ssh.match_block_probe_applies`), or says that none of those tried got it, which proves nothing (`ssh.match_block_probe_unproven`); sshd's answer never removes the deduction — a measured case (`Address 192.0.2.0/24,!192.0.2.5` then `192.0.2.0/25`) gets the later value only from 192.0.2.5. **Remediation targets the file sshd reads first** (11 directives): `/etc/ssh/sshd_config.d/00-bob-hardening.conf` when `sshd_config` includes that directory (it sorts before cloud-init's `50-cloud-init.conf`, and sshd keeps the first value it reads), otherwise the *top* of `sshd_config` — never appended, where a trailing `Match` block would capture it. Every earlier assignment of the directive is deleted first (any case, space or `=`), so a fix is idempotent; `sshd -t` must accept the result before the restart (`systemctl` with the distribution's unit name, `rc-service` on OpenRC); the commands run under GNU and BusyBox `sed` alike (v0.24.1, measured on Debian, Fedora with SELinux enforcing, and Alpine)
- **Sensitive files & sudoers** — permissions audit on `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `/etc/group`, `/etc/sudoers`; SSH host private key permissions; `NOPASSWD:ALL` detection across sudoers and sudoers.d, and doas `permit nopass` rules (v0.21.3) → WARN −2 pts; since v0.27.0 a passwordless rule scoped to a command that is root anyway — a shell, an interpreter, `find` or `tar`, an editor, a pager, a command whose arguments are left free, one that writes a protected file, or a binary another account can change — → WARN −2 pts, counted once beside a `NOPASSWD:ALL` (since v0.35.0 decided by the score engine after the profile and `--ignore`: a waived `NOPASSWD:ALL` leaves these rules counted); `Defaults` are read in their scope (v0.28.0), aliases, command patterns, netgroups and host names resolved (v0.29.0–v0.30.0), and a scope BOB cannot resolve leaves the rule undecided, INFO, the score an upper bound
- **SUID/SGID audit** — root-owned SUID and SGID binaries outside the expected set (whitelistable in `config.conf`) → WARN −1 pt. Since v0.18.0 each one is also **attributed to its package** (`dpkg -S`, `rpm -qf`, `pacman -Qo`, `apk info --who-owns`): a root-owned SUID binary that **no package ships** is its own finding → ALERT −2 pts — the shape a left-behind privilege escalation takes. A query that answers about itself rather than the file (a locked database, a missing manager) produces no finding, so it never becomes an accusation
- **System updates audit** (cross-distro since v0.19.0) — pending security packages (−2 pts flat) via the host's package manager: `apt-get -s dist-upgrade`, `dnf updateinfo --security`, or `zypper list-patches --category security`; `pacman`/`apk` have no security channel so every pending package is a regular INFO. Absent `unattended-upgrades` combined with pending security updates (−1 pt compound, apt only); regular updates → INFO only; the remediation command is per-manager; Linux Mint's Update Manager automation counts as automatic updates (v0.38.0): both its marker `/var/lib/linuxmint/mintupdate-automatic-upgrades-enabled` and its timer's link under `timers.target.wants/` (what `mintupdate-automation upgrade enable` writes, measured) → OK, no point; one alone is not counted
- **System umask audit** — reads umask from `/etc/login.defs`, PAM, `/etc/profile`, shell RC files, and current process; a group-writable umask `002` → WARN −1 pt; a world-writable `000` → ALERT −2 pts; conflicting definitions across sources → INFO
- **Secure Boot** — UEFI state via `mokutil --sb-state` / `efivars` / `bootctl`; disabled → INFO on every shipped profile (on server by design — VMs, cloud, custom kernels; desktop and workstation relax the check's WARN to INFO since v0.8.1 — NVIDIA drivers, dual boot, custom kernels); Setup Mode (no Platform Key enrolled: any bootloader runs) → WARN −1 pt on the server profile, INFO on desktop/workstation; no UEFI or unknown → INFO
- **Firmware & microcode audit** — `fwupdmgr` pending device firmware; CPU microcode package (Intel/AMD); WARN −1 pt if absent or outdated; an fwupd that errors or does not answer leaves the score a ceiling, not "no update pending" (v0.31.0)
- **GRUB bootloader** — `grub.cfg` permission audit: world/group-readable → WARN −1 pt, escalated in wording when a `password_pbkdf2` hash is present (an offline-crackable secret exposed) or the file is writable; no GRUB superuser password → INFO; no GRUB config at all (a non-GRUB boot such as a Raspberry Pi) → INFO, never a false finding (v0.21.0, CIS 1.4.1)
- **Mount hardening** — effective `nodev`/`nosuid`/`noexec` on `/tmp`, `/var/tmp`, `/dev/shm` read from `/proc/self/mounts`: a separate mount missing `nodev`/`nosuid` → WARN −1 pt; missing only `noexec` → INFO; a scratch area that is *not* its own mount is INFO, never penalised — the CIS "must be a separate partition" trap is deliberately avoided (v0.21.0, CIS 1.1); `/proc` without `hidepid` → INFO, never scored (v0.24.0)
- **Disk encryption (LUKS)** — reports whether the root filesystem is on a LUKS/dm-crypt device, walking the device-mapper stack so LVM-on-LUKS is recognised, not just a bare crypt mount; profile-gated and never binary: an unencrypted root → WARN −1 pt on desktop/workstation (portable, physically exposed), INFO on a server (remote-unlock tooling needed, locked-rack threat model), not-applicable in a container, unknown when the root device cannot be resolved; BOB never enables encryption — a destructive, one-way operation (v0.21.0). Since v0.25.0, with the root encrypted, the other local filesystems on a block device and the swap on disk are resolved the same way (zram, `/boot`, the EFI partition, snaps, ISO images and removable media skipped): data or swap in clear → `disk_encryption.data_unencrypted`, WARN −1 pt on desktop/workstation, INFO on a server; a loop, RAID or ZFS volume is reported undecided, never counted as encrypted
- **PAM account lockout** — flags a missing `pam_faillock` (or legacy `pam_tally2`) in the auth stack: WARN −1 pt on a server, INFO on desktop/workstation (where mass account lockout is itself a DoS lever); complementary to fail2ban (network layer) — faillock covers local logins, su and sudo; an unreadable/absent PAM stack reads unknown, not clean; BOB never auto-edits PAM (v0.21.0, CIS 5.3.2)
- **polkit authorization** — a polkit `.rules`/`.pkla` file (or its `rules.d` directory) writable by a non-root user is a direct privilege-escalation path, since polkit evaluates its rules as root → WARN −1 pt with a `chown`/`chmod` fix; a legacy `.pkla` granting `ResultAny=yes` → INFO; the rules' JavaScript is deliberately not parsed for over-broad `YES` returns (a false-positive machine) (v0.21.0)
- **Core dumps** — `kernel.core_pattern`, systemd-coredump `Storage=`, and `hard core 0` limits; reports whether crash dumps could persist a privileged process's memory (written to disk / piped to a handler such as apport / handled by systemd-coredump) or are disabled; INFO-only, no deduction (v0.21.0)
- **kexec / kernel lockdown** — reads `kernel.kexec_load_disabled` and `/sys/kernel/security/lockdown`: kexec locked, or lockdown in `integrity`/`confidentiality`, → OK; otherwise → INFO; an interface absent on a kernel built without it reads as unknown; INFO-only (v0.21.0)
- **Kernel hardening** — ASLR, `kernel.yama.ptrace_scope` and `fs.suid_dumpable` → WARN −1 pt each when weakened; `kptr_restrict`, `dmesg_restrict` → INFO; unprivileged eBPF, `perf_event_paranoid` and user namespaces → INFO-only, reported as state, never as a fix (v0.24.0)
- **MAC policy (AppArmor / SELinux)** — no MAC, AppArmor off in the kernel, inactive or without profiles, SELinux disabled, nothing enforcing → WARN −1 pt; profiles in complain mode → INFO. The desktop profile's INFO for AppArmor without profiles or with none enforcing comes from `desktop.conf` since v0.35.0 (it was a branch on the profile's name), so a custom profile that extends desktop inherits it
- **Kernel modules** — risky filesystem or network modules currently loaded → WARN −1 pt; the USB storage driver (usb_storage) has its own finding since v0.31.1 → WARN −1 pt on a server, INFO on a desktop or workstation; installed-kernel cleanup with a profile-aware retention policy; **module blacklist** (v0.22.0, INFO) — rarely-needed modules neither loaded nor kept from loading by modprobe.d (CIS 3.4); a reboot pending → INFO: the running kernel is not the newest installed (dpkg; rpm since v0.35.0 — since v0.36.0 any package that provides `kernel`, by the module directory it installs, whose name is `uname -r`: openSUSE's `kernel-default` too; since v0.37.0 also by `/boot/vmlinuz-<release>`, where openSUSE Leap 15.6 puts the image), or `/run/reboot-required` exists, with the packages it lists (v0.35.0; its absence is not read as no reboot needed)
- **User accounts** — a non-root UID 0 → ALERT (up to −3 pts); empty passwords → ALERT (up to −2 pts); expired accounts → INFO. v0.24.0: `su` restriction (pam_wheel, `su`'s own file mode, BusyBox `su` which ignores PAM) → WARN −1 pt, scored only when root has a usable password; interactive homes writable by every account (`o+w`) or owned by another account → WARN −1 pt; `.netrc` accessible to group or others → WARN −1 pt; legacy `.rhosts`/`.shosts`/`.forward` and duplicate UIDs or user names → INFO
- **Password policy** — no `pam_pwquality`/`pam_cracklib`, or a weak `minlen` → WARN −1 pt (INFO under the desktop/workstation profiles); password aging → INFO; a weak hashing algorithm (MD5/DES/bigcrypt) in `login.defs` or any `pam_unix` stack → WARN −1 pt (v0.24.0); BusyBox `passwd`, which reads neither, is reported as built-in
- **Root PATH** (v0.22.0) — root's configured PATH (`ENV_SUPATH`, sudoers `secure_path`): a world-writable component → WARN −2 pts (v0.27.0); an empty, `.` or relative component → WARN −1 pt; with neither, a component writable by a group other than root's → INFO
- **Privileged `/dev` nodes** (v0.22.0) — world access on `/dev/mem`, `/dev/kmem`, `/dev/port` or raw block devices, stat-only → INFO
- **File capabilities** (v0.24.0) — `security.capability` read directly on the SUID scan roots: a root-equivalent capability on a binary outside the grants measured on real distributions → WARN −1 pt; any other capability → INFO. On an RPM host (v0.25.0) the package database decides (one `rpm -qf` for all files): a file no package owns, or carrying more than its package ships, is not a known grant whatever its name, and the detail says which
- **CPU security** (v0.24.0) — the kernel's own verdict in `/sys/devices/system/cpu/vulnerabilities`: "Vulnerable" → WARN −1 pt; mitigated-but-SMT-exposed, "Unknown", mitigation-disabling boot switches and an inactive IOMMU (x86) → INFO; a kernel that reports nothing (ARMv6) → INFO, not blindness
- **Package authenticity** (v0.24.0) — written-down switches that disable package authentication (apt `trusted=yes`/`AllowUnauthenticated`, dnf/zypper `gpgcheck=0`, pacman `SigLevel Never`/`Optional`, apk `allow-untrusted`) → WARN −1 pt, worded per manager (apt authenticates its signed index, not each `.deb`)
- **Crypto policy** (v0.24.0) — crypto-policies' *applied* policy: `LEGACY` → WARN −1 pt; a weakening module, a dated or unknown policy, configured ≠ applied → INFO; no crypto-policies on the host → INFO
- **`--exhaustive` sweeps** — **package integrity** (v0.23.0: `rpm -Va` / `debsums -c` / `apk audit` / `pacman -Qkk`; since v0.42.0 `dpkg --verify` when debsums is not installed — the same 21 differing files measured on Linux Mint 22.3 with either; the packaged files the verifier does not compare are counted and named, INFO — on Debian those with no recorded digest since v0.43.0, on rpm hosts since v0.45.0 those with no digest or excluded by their package (`%verify(not md5)`: 3 files in a Fedora 44 container, none in a Leap 16.0 one; on real hosts 1288 on Fedora 44 and 1312 on Leap 16.0, nearly all SELinux policy modules); since v0.46.0 a changed documentation, licence or readme file is listed like any other on rpm hosts, as debsums does) and **world-writable & unowned files** (v0.24.0: a whole-filesystem `find`, latent paths behind untraversable directories reported apart); both INFO-only, bounded, and a sweep that could not finish is never "clean"
- **TLS/SSL certificate expiry** — scans Let's Encrypt, `/etc/ssl/private`, nginx/apache2/postfix config files; expired → ALERT −2 pts; ≤7 d → ALERT −2 pts; ≤30 d → WARN −1 pt; total capped at −4 pts; broken symlinks handled
- **Systemd timers security** — curl/wget piped to a shell in ExecStart → WARN −2 pts; world-writable scripts in ExecStart → WARN −1 pt; user-created root timers without `User=` → INFO
- **Service hardening (`systemd-analyze security`)** — surfaces the systemd exposure score of running services (NoNewPrivileges, ProtectSystem, capability bounding, namespacing…); INFO-only summary (counts by predicate + least-hardened running services + pointer to `systemd-analyze security <unit>`), **no deduction** — a high default exposure is the normal state of a Linux host, not a chosen misconfiguration (v0.13.0); since v0.35.0 every running unit rated UNSAFE or EXPOSED is named, not only the five least hardened
- **Container security posture** — when BOB runs *inside* a container, reads the container's own isolation from kernel interfaces (capability bounding set → privileged / CAP_SYS_ADMIN detection, seccomp mode, user namespace mapping, writable rootfs); the whole section is suppressed on a non-container host. the fast-follow promised in v0.13.0 landed in **v0.15.4**, validated against four real podman containers: privileged −3, CAP_SYS_ADMIN −2, seccomp switched off −1. Runtime defaults (writable rootfs, root without a user namespace) stay INFO — an operator choice is penalised, an editor default is not (v0.13.0, teeth v0.15.4)
- **Kubernetes node** (v0.25.0) — runs where a kubelet runs (upstream `kubelet`, MicroK8s' `kubelite`, k3s) and audits the node, with no cluster credentials. Containers are read through `ctr` (`microk8s.ctr` while MicroK8s runs — since v0.31.3, a `kubelite` process; on a running k3s server, since v0.31.3, the `ctr` beside the binary it runs, on k3s's own socket — `k3s` itself is outside sudo's PATH on Kali, measured; else `k3s ctr`, `ctr`), else `crictl` (CRI-O): every Linux capability in a container's bounding set, in a pod outside `kube-system` → WARN −1 pt; a sensitive hostPath mount (`/`, `/etc`, `/root`, `/var/lib/kubelet`, a container runtime's socket) outside `kube-system` → WARN −1 pt; a pod in the host's network, PID or IPC namespace → INFO; `kube-system` pods with those rights listed, not deducted (INFO). The kubelet is asked from the host itself on 127.0.0.1 with no credentials: `GET /pods` 401 → OK, 403 → INFO; `POST /run` (create) and `GET /exec` (get) for an upper-case namespace and pod name that cannot identify a valid pod — either one authorised → ALERT −3 pts, whether or not the reads are allowed; pod specifications readable and no command endpoint shown to be authorised → WARN −1 pt; a 405 (debugging endpoints off) or a 5xx is not an authorisation; the read-only port 10255 answering → WARN −1 pt. Reachability from the network is not tested. Since v0.31.0 a probe goes only after BOB checks, from /proc, every process holding the socket — a recognised kubelet or API-server name and all four UID fields 0, read from the initial namespaces with `CAP_SYS_PTRACE`; otherwise no probe, and the score is a ceiling. Since v0.32.0 no HTTPS request is sent before the certificate is verified (the read-only port 10255 is plain HTTP and is still asked): the kubelet's and the API server's certificates are checked during the TLS handshake against the distribution's authority (MicroK8s `certs/ca.crt`, k3s `server/tls/server-ca.crt`, since v0.37.0 a k3s agent's `agent/server-ca.crt`, a kubeadm kubelet's own `kubelet.crt`) — the chain, not the server name; an authority unknown or unreadable, or one that does not sign the certificate presented, → no HTTPS request, INFO, and the score is a ceiling. Since v0.28.0 the API server is weighed where BOB reads its arguments — MicroK8s' arguments file (since v0.31.3, only while MicroK8s runs: the file of an installed, stopped MicroK8s had raised AlwaysAllow beside a running k3s, measured), and since v0.31.3 a k3s server under systemd, from the `Running kube-apiserver` line it logged to the journal (its port from `/etc/rancher/k3s/k3s.yaml`): `--authorization-mode=AlwaysAllow` → ALERT −2 pts; an anonymous namespace listing answered 2xx → WARN −1 pt; under RBAC, `cluster-admin` bound to `system:authenticated`, `system:unauthenticated`, `system:serviceaccounts` or `system:anonymous` → ALERT −3 pts; an API server not read (a k3s server started by hand, kubeadm) is said (INFO) and the score is a ceiling; since v0.37.0 a k3s agent's is named on the node it runs on (the `ServerURL` k3s keeps in `agent/etc/k3s-agent-load-balancer.json`; INFO, a ceiling). Measured on MicroK8s and k3s
- **Systemd socket units** — flags `.socket` units that are still active while their backing service is gone (masked / not-found) or that are in a failed state — a listening socket with no working consumer, usually the leftover of a removed/renamed package; marks ones bound to a non-loopback address. Empty-trigger systemd internals are never flagged. **v0.15.4**: an orphan bound to a non-loopback address deducts −1 — the port answers and then fails the connection; the same breakage on loopback stays INFO (v0.13.1, teeth v0.15.4)
- **Cloud context (host-side)** — only on a cloud instance (conservative detection: a SMBIOS/DMI-identified provider, or cloud-init corroborated by an on-link metadata route — a bare cloud-init install on a Proxmox/VMware/homelab VM is *not* treated as cloud): surfaces host-visible cloud exposure — instance metadata service reachable on-link (IMDSv2 reminder), world-readable persisted user-data — strictly host-side, no cloud API/credentials. **v0.15.4**: world-readable user-data deducts −2 (cloud-init writes it 0600, so any other mode is a choice). IMDS reachability stays INFO: whether IMDSv2 is enforced is a property of the instance's metadata options and cannot be read from the host (v0.13.1, teeth v0.15.4)

### Detection & monitoring

- **UFW log analysis** — only where UFW is installed (0.26.0); with UFW inactive, an empty log is INFO, not OK; parses `/var/log/ufw.log` and, since v0.27.0, its rotated files until the period is covered, or the systemd journal when there is no file, over a configurable period (`--log-days=N`, default 7 days); total blocked attempts, top source IPs with geolocation, top targeted ports, attempts on installed service ports. Repeated blocked attempts (more than 10 from one source on one port within 60 s) → WARN −1 pt for each public source and port over TCP; a private source, or UDP, → INFO. Since v0.27.0, port scans (one source on 10 distinct ports within a minute, or 25 within ten) → WARN −1 pt for a public source, without a second point when that source is already charged for repeated attempts; a private source → INFO. A blocked packet never reached a service, so BOB reports the measurement, not a brute-force attack; the detailed report states the criterion in the section title and in its "none" line, read from the detector's constants (v0.38.0)
- **SSH auth.log analysis** — parses `/var/log/auth.log`; brute-force detection (≥50 failed attempts across the whole analysed period, all sources combined → WARN, no deduction); last successful logins; top failed-login sources
- **IP geolocation** — source IPs enriched with country and operator via GeoIP2 (optional, `python3-geoip2` + GeoLite2 database); private ranges identified as local network; results cached per session
- **IoT/local source dominance** — detects when a single private IP accounts for ≥ 70 % of all blocked UFW traffic over ≥ 50 log entries (INFO, no deduction — usually benign mDNS/SSDP/UPnP noise); typical of LAN-scanning IoT devices
- **NTP time synchronisation** — systemd-timesyncd, chronyd, or ntpd; WARN −1 pt if disabled or not synchronised
- **Fail2ban intrusion prevention** — installation, service status, active jails, SSH jail detection; WARN −1 pt if inactive or no jails; a file-backed SSH jail is credited only on evidence that sshd's messages reach its file — on a host with no systemd journal (OpenRC), the jail's own `Total failed` count, and a jail whose file lacks the latest SSH session's line while another log file holds it is said blind, with a `logpath` override (0.26.0, measured on Alpine with syslog-ng); an OK resting on partial evidence — that count, or the sampled file of 0.24.4 — is followed by an INFO saying what it rests on, and carries it in `qualified_by` (0.26.0: the reason was in the OK's detail, which the terminal never prints); since v0.34.0, bans per active jail — now and since fail2ban started, without the addresses — as INFO
- **Rootkit & integrity scan** — rkhunter/chkrootkit detection; WARN −1 pt for outdated database (≥7 days), missing or stale scan (>30 days)
- **Linux Audit Framework (auditd)** — installation, service status, loaded rules, coverage of `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`; WARN −1 pt each for inactive service, no rules, uncovered sensitive files (server and workstation profiles; INFO on desktop; skipped in a container — until v0.33.0 workstation got INFO for the last two, against its own profile file)
- **File integrity monitoring (AIDE/Tripwire)** — installation, database existence, last check recency; WARN −1 pt if no database or no recent check (>30 days)
- **Backup** — a known backup tool installed with a configuration artefact or a running unit → OK; installed only → INFO; none → WARN −1 pt, INFO under the desktop profile, which softens it in its file (skipped in a container). Until v0.33.0 the WARN went to the server profile only, so workstation, whose file keeps it, and any custom profile got INFO. Timeshift counts as active when a schedule is enabled and, when its snapshot directory can be listed, it holds a snapshot (v0.31.4) whose newest is no older than twice the longest enabled period (v0.33.0: older, Timeshift counts as installed only, and the age is said); the snapshot count, the newest one and the paths excluded from every snapshot (v0.32.0, not in BTRFS mode, where Timeshift does not apply them) are reported as INFO, without points; each Timeshift line opens with its mode, rsync or BTRFS (v0.35.0); in BTRFS mode the snapshots, subvolumes nothing mounts between Timeshift's runs, are listed read-only with `btrfs subvolume list -a` on a mount of the backup device (v0.37.0; before, unread, and a schedule alone counted Timeshift as active)
- **Samba security audit** — SMB1 protocol (ALERT −2 pts); null passwords (ALERT −3 pts); server signing disabled (WARN −1 pt); guest-writable/readable shares; dedicated `samba` domain. smb.conf is read as samba reads it (v0.28.0); since v0.36.0 a synonym sets the parameter it stands for and the last assignment wins whatever its spelling (`min protocol`, `protocol`, `directory`, `public`, `writeable`/`writable`/`write ok` inverted onto `read only` — measured with testparm), and a share declared after `[global]` takes the `guest ok` and `read only` written there
- **ClamAV antivirus audit** — installation, virus database freshness via mtime (WARN/ALERT based on age), daemon status, last scan date parsed from standard log paths; clamd's local socket reachable by every local user (any of them can send SHUTDOWN) → WARN −1 pt, with no command — which clients keep access is the operator's call (v0.25.0); when the configuration that names the socket refuses SHUTDOWN (`EnableShutdownCommand false` or `no`, ClamAV 1.5 — Ubuntu 24.04's package writes false; measured: an unprivileged SHUTDOWN got COMMAND UNAVAILABLE), INFO without a point (v0.37.0); the last scan is the last one found in the logs BOB reads, and the text says so (v0.38.0)
- **SMTP local exposure** — detects MTA (Postfix, Exim, Sendmail) listening on all interfaces vs localhost only; WARN −1 pt when publicly exposed
- **Signal correlation engine** — 6 compound-risk rules (root+no-fail2ban, password-auth+brute-force, root+password, NOPASSWD+SUID, security-updates-pending+no-fail2ban, logging-off+no-fail2ban+no-auditd); evaluated post-audit on active ALERT+WARN findings. Scenarios BOB recognises, not an analysis of attack paths: a combination no rule names is not reported
- **Recurring finding tracker** — consecutive-audit appearance counter per ALERT/WARN key; stored at `~/.config/bob/recurrence.json`; shown under a finding as `↩ N×`: present in N audits in a row, this one included (the count restarts when the finding is gone from one audit)
- **Desktop application detection** — known GUI apps (Steam, Discord, Zoom, Signal, Slack, Telegram, Chromium, Firefox, Thunderbird, Wireshark…) running as processes; INFO findings, no deduction

### Output & UX

- **Bilingual interface** — auto-detected from `$LC_ALL`/`$LC_MESSAGES`/`$LANG` (POSIX); falls back to English when locale is `C`/`POSIX` or unsupported. Override with `--french` / `--english` (or `--lang=fr` / `--lang=en`)
- **Colour handling** — auto-detected since v0.14.0: ANSI is emitted only when stdout is a terminal, so redirecting to a file or a pipe is clean without any flag. `--no-color` (or `NO_COLOR=1`) forces it off; `FORCE_COLOR=1` forces it on for `less -R` or a deliberately coloured log
- **Fix mode** — interactive section after the summary; each automatable fix requires `[y/N]` confirmation; `--fix` alone shows a preview without executing; `--fix --apply --yes` confirms them all and lists the applied commands at the end (on screen); since v0.46.0 it first says what is lost — no one reads each command before it runs — the risk, how to avoid it and what `-y` does not get round, and the journal of fixes records each command as run without confirmation. **Only a command BOB can run unattended is counted as automatic**: `cmd_type="fix"` (a diagnostic like `smartctl -a` is not a remediation), no shell operators, no interactive editor. Everything else appears under its own heading with its command shown but not run — the count above the prompt is a promise BOB can keep, since v0.17.1. Install commands carry `-y`, because a fix that stops to ask cannot be applied by a mode whose whole point is not asking. Since v0.18.0 the sysctl hardenings are applied **by BOB's own code, not by a shell**: set, persisted with exactly one line per key, then **read back** before BOB claims anything — the one-liner on screen is unchanged for a human to paste. Two unattended applications are refused outright because they can take a remote host away from you — a default-deny firewall policy (`iptables -P INPUT DROP` and its `ip6tables`, `-nft`, `-legacy` and `nft … policy drop` spellings) — and a fix that grants access (`ufw allow`) always runs before one that withdraws it (`ufw enable`); after a `ufw enable` that exited 0, BOB asks `ufw status` with the fix's own `sudo -n` (v0.38.0): still inactive → not applied, not read → outcome unknown — measured on Linux Mint 22.3, `ufw enable` without `--force` under SSH printed "Aborted", exited 0 and stayed inactive
- **`--explain KEY`** — structured per-finding explanation (WHY IT IS A RISK / HOW TO FIX / CIS reference); 242 explainable keys across 62 prefixes; 124 of them render a section per profile — 73 with prose written for it, the rest with a note derived from the profile file — and 118 apply equally to every profile; interactive TUI; no root required; the per-key view adds an **Also cited in** block listing the same control's number in every other benchmark that covers it; `--explain list` and the wizard group all keys as a three-level folder tree — CIS distribution (CIS Ubuntu, CIS Debian, CIS Docker, CIS Red Hat, Best practice) → benchmark version (Ubuntu 22.04/24.04, Debian 12/13) → type section — and each CIS family shows a link to its online CIS benchmark page
- **Domain scores** — per-domain 0–10 sub-scores, one per on-screen group (Firewall & Network / Exposure & Services / Access Control / System Hardening / Health & Resilience / Detection Tools); global score = mean of active domain scores (a domain becomes active as soon as any check from it emits `OK`, `WARN`, or `ALERT` — `INFO`-only domains are left out of the mean and shown with their reason instead of a score: "reported, not scored" since v0.25.0, "no action needed" before; `OK` was added to the active set in v0.4.6 to fix a scoring inversion after remediation); tool caps prevent double-penalty (rootkit, ClamAV, file integrity each capped at 1 pt deduction); bar chart after audit; included in JSON output and webhook payload
- **Webhooks** — `--webhook URL` POSTs audit result as JSON; generic and Slack formats (auto-detected by URL); `--webhook-format=auto|generic|slack`
- **`--html` HTML export** — self-contained HTML file (no JS, no external resources); colored score circle; ALERT/WARN/INFO/OK badges; deductions table; XSS-safe
- **`--format=FORMAT`** — unified output flag: `json | json-full | csv | markdown | html`; legacy flags kept as silent aliases. Since v0.18.0 the CSV's last column is `key`, the finding's stable identifier — the same one `--explain`, `--ignore` and the JSON carry; the fifteen columns before it keep their positions
- **`--check LIST` / `--skip LIST`** — run only named checks (`--check=ssh,firewall`) or exclude them (`--skip=clamav,rootkit`); mutually exclusive; `--check=list` prints all 67 section names — the 57 filterable, plus the 10 always-on ones it also lists
- **`--output-dir PATH`** — override report save directory for the current run, not confined to your home (run with `sudo`, the report is written there and handed back to you, as asked); no persist
- **Comparative report** — baseline saved after each audit (`~/.config/bob/last_baseline.json`); next run shows score delta, alert/warn changes, new/closed ports, started/stopped services; new and resolved ALERT+WARN finding keys tracked separately. A file that is not a BOB baseline (no `timestamp` and `score`) is refused by name rather than compared against as a baseline of zero
- **Score history** — `--history` displays last N audit scores as a sparkline (▁▂▃▄▅▆▇█) with dates; automatic 1000-entry rotation. A line whose score or timestamp BOB cannot read is skipped, never repaired into a figure it did not measure. Since v0.30.0 each score keeps the mark the terminal gave it — `≤` for a ceiling, `~` for a span — and a line written before 0.30.0, which did not record it, shows `?`; no trend arrow is drawn beside such a score or against it, nor for a partial run (`--check`/`--skip`, since v0.28.0)
- **Ignore list** — `--ignore KEY` adds a finding key to `ignore.yml`; `--show-ignored` runs the audit and displays suppressed findings in grey alongside the normal output (it is not a listing command); silences matching findings without scoring
- **`--diff` mode** — runs audit silently and displays only the baseline delta (score, alerts, warnings, info)
- **`--breakdown` / `-B`** — runs audit silently and displays the full score computation path: all deductions (key · domain · points · context), tool caps, engine cap, raw score, per-domain scores with progress bars, domain-average override, final score color-coded by severity
- **Plugin check API** — drop a Python file in `~/.config/bob/checks.d/` to add a custom audit check; fail-safe (exceptions never abort the audit); ANSI-sanitized

### Automation

- **Detailed report** — timestamped log file with ASCII art header, system info, findings, and recommendations; created with `-d`; filename: `bob_YYYYMMDD_HHMMSS.log`. Each finding carries its explanation, its command (`→` fix, `?` check) and its key — unconditionally, and under `-q` too, since an archive cannot be re-run with `-v`
- **`--manage-logs`** — interactive UI to list, preview, and delete saved report files; scrollable preview with full/summary toggle, and ←/→ to the older/newer report without leaving it (0.32.0). Opens on a folder picker (📁) of every tracked log directory — the current one and any previous ones, kept until you explicitly forget one so a directory change never loses sight of old reports; pick a folder to browse its reports. Since 0.39.0 the preview shows, above the report and apart from it, its notes (dated, author recorded through sudo, edits kept, withdrawn or purged — a root-owned journal, written by `sudo bob`, whose chained digests show a change made outside BOB; tamper-evident, not tamper-proof), the comparison with the previous report of the same host (as `--diff` says it) and that host's history (as `--history` draws it), from a state file written beside each `-d` report; `#` numbers the lines. Since 0.40.0 it opens on two choices — the audit reports, and the journal of `--fix --apply` (every command launched, its operator, finding, exact command and outcome; notes added, never edited; chained, `chattr +a`, a witness line in the system log read back — a falsification is shown with what the system log recorded; `bob --fix-journal` in text, exit 0/2/4; [FIX_JOURNAL.md](FIX_JOURNAL.md)) — and `b` shows a report's score computation as `--breakdown` printed it. Details: [AUTOMATION.md](AUTOMATION.md#report-preview-viewer)
- **`--install-cron`** — opens `--manage-cron`'s list on a new job since v0.44.0 (`n` there makes another) — schedule wizard: name the job, choose schedule type (daily / specific days / custom cron expression), set time and optional email, then pin the audit's profile, language and outbound-probe stance (v0.16.1 — a cron runs as root, so without these it would read root's saved profile and cron's bare `$LANG`); MTA auto-detection (Postfix, Exim, msmtp, ssmtp) — warns when no `sendmail` found; natural-language preview; resulting command line shown before writing; curses TUI with plain fallback; named cron jobs in `/etc/cron.d/bob-{name}`, or — BusyBox crond, no `/etc/cron.d` — a marked block of `/etc/crontabs/root` (0.26.0); **0.53.0** on a host run by systemd, a hardened systemd timer and service instead (`/etc/systemd/system/bob-audit-{name}.{timer,service}`), cron kept — and said — for a schedule `OnCalendar` cannot say exactly
- **`--manage-cron`** — looping TUI: list installed cron jobs, create one with `n` (v0.44.0: `--install-cron` merged in), edit schedule or notification email, delete; email address book accessible from the menu even without any cron installed; **0.53.0** each job marked `[cron]` or `[systemd timer]` on a systemd host, and a cron job moved to a hardened timer on request (option 3 of its menu), its cron line removed last

---

## Detected services

| Service                          | Default port         | Risk     | Context                                                                              |
|----------------------------------|----------------------|----------|--------------------------------------------------------------------------------------|
| SSH Server                       | 22/tcp               | Critical | Heavily targeted by automated scanners; full shell access if compromised             |
| VNC Server                       | 5900/tcp             | Critical | Often unencrypted, weak auth; equivalent to physical machine access                  |
| Samba (Windows file sharing)     | 445/tcp, 139/tcp     | Critical | LAN-only by design; ransomware vector (EternalBlue/WannaCry) if exposed              |
| FTP Server                       | 21/tcp               | Critical | Unencrypted protocol; credentials and files transmitted in plain text                |
| MySQL / MariaDB                  | 3306/tcp             | Critical | Password auth, CVE history; full database exfiltration if exposed                    |
| PostgreSQL                       | 5432/tcp             | Critical | Configurable auth; RCE possible via pg_execute_server_program                        |
| Redis                            | 6379/tcp             | Critical | No auth by default historically; documented RCE — actively exploited                 |
| Cockpit (web admin)              | 9090/tcp             | High     | Web admin interface; full system control if compromised                              |
| WireGuard VPN                    | 51820/udp            | High     | Intentional internet exposure; full internal network access if keys stolen           |
| Home Assistant                   | 8123/tcp             | High     | Controls physical devices (locks, alarms); local network access via automations      |
| Nextcloud                        | 80/tcp, 443/tcp      | High     | Personal file server; full file/contact/calendar access if compromised               |
| Mosquitto (MQTT)                 | 1883/tcp, 8883/tcp   | High     | No auth by default; anyone can control IoT devices if exposed                        |
| Apache Web Server                | 80/tcp, 443/tcp      | Medium   | Standard web exposure; risk depends on hosted content                                |
| Nginx Web Server                 | 80/tcp, 443/tcp      | Medium   | Standard web exposure; risk depends on hosted content                                |
| Jellyfin                         | 8096/tcp             | Medium   | Media library access; no critical system data                                        |
| Plex Media Server                | 32400/tcp            | Medium   | Media library access; no critical system data                                        |
| Samba NetBIOS (nmbd)             | 137/udp, 138/udp     | Medium   | Name service and browsing, no file access; answers whoever can reach it              |
| Transmission (web UI)            | 9091/tcp             | Medium   | Download control; file access limited to torrent directory                           |
| qBittorrent (web UI)             | 8080/tcp             | Medium   | Download control; file access limited to torrent directory                           |
| Gitea                            | 3000/tcp             | Medium   | Git forge; disable public registration if not needed                                 |
| Avahi (local network discovery)  | 5353/udp             | Low      | LAN-only mDNS; no data access, discovery only                                        |
| CUPS (network printing)          | 631/tcp              | Low      | Listens on localhost by default; negligible if not exposed                           |
| Syncthing                        | 8384/tcp, 22000/tcp  | Medium   | Web UI on localhost by default; sync port may be internet-facing                     |
| Telnet Server                    | 23/tcp               | Critical | Cleartext protocol; credentials and traffic fully visible on the network             |
| RDP / xRDP                       | 3389/tcp             | Critical | Remote desktop; targeted by brute-force and BlueKeep-type exploits                  |
| MongoDB                          | 27017/tcp            | Critical | No auth by default in older versions; full DB access if exposed                      |
| Elasticsearch                    | 9200/tcp             | Critical | No auth by default; REST API exposes full index data                                 |
| Memcached                        | 11211/tcp+udp        | Critical | No auth; used in DDoS amplification attacks if internet-facing                       |
| SMTP / Postfix                   | 25/tcp               | High     | Open relay risk; spam source or pivot if misconfigured                               |
| NFS Server                       | 2049/tcp+udp         | High     | LAN-only by design; full filesystem access if exposed without auth                  |
| Jenkins                          | 8080/tcp             | High     | CI/CD console; RCE risk via script console; admin panel often unauthenticated        |
| OpenVPN                          | 1194/udp             | Medium   | Intentional internet exposure; full internal network access if keys stolen           |
| Squid Proxy                      | 3128/tcp             | Medium   | Open proxy risk if not restricted; can expose internal services                      |
| Vaultwarden Password Manager     | 8000/tcp, 3012/tcp   | High     | Holds every credential on the host; exposure turns one breach into all of them        |
| Authelia (SSO/auth proxy)        | 9091/tcp             | High     | Guards every service behind it; a bypass here bypasses all of them                    |
| Caddy Web Server                 | 80/tcp, 443/tcp      | Medium   | Public by design; automatic TLS, but any vhost misconfiguration is internet-facing     |
| AdGuard Home (DNS sinkhole)      | 53/udp, 53/tcp, 3000/tcp | Medium | Open DNS resolver risk if exposed; the admin UI on 3000 is a separate exposure         |
| Ollama (local LLM)               | 11434/tcp            | Medium   | Unauthenticated API by default; exposure grants model and prompt access to anyone      |
| Tailscale VPN                    | 41641/udp            | Low      | WireGuard mesh; the port is the encrypted transport, not an administrative surface     |

> **ℹ Note on service coverage:** Detection and classification for the following services has been validated through real-world testing: SSH, Samba, Avahi, CUPS, Redis, WireGuard, Docker, Mosquitto, Syncthing, Nginx. Other services are implemented but not yet validated by a formal test protocol. If you run one of these services and notice incorrect behaviour, please open an issue on GitHub.

---

## Requirements

- Linux — the platform badge covers eight names, on three different kinds of evidence:
  - **daily-driven**: Linux Mint 22.3, Debian 13.4.0
  - **real hardware** (stress-tested across the v0.20.x–v0.22.x cycles): Ubuntu Server 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24 (OpenRC, no systemd — what the OpenRC support was written against), Kali Rolling — plus the two daily-driven hosts above; see the support-tier table in the main README
  - **CI-validated** (containers, every push to `main` or `unstable` and every pull request to `main`): Debian 12/13, Ubuntu 22.04/24.04/26.04, Kali Rolling, Fedora 44, openSUSE Leap 16, Alpine 3.24 · Debian Bookworm arm64 (emulated). Earlier releases were also hand-audited on throwaway VMs (Fedora 43, openSUSE Leap 15.6, Alpine 3.22, v0.17.1/v0.18.0) — since retired, those families are now on real hardware above
  - **Raspberry Pi**: audited on real hardware for the first time in v0.18.1 — a Pi Zero W (ARMv6, 426 MB) on Raspbian 13 trixie. Full audits took 71–108 s. The pass found BOB's SSH brute-force detection blind on OpenSSH ≥ 9.8 and the boot-partition check looking for the wrong provisioning file; both are fixed and replayed on the board. It is one board and one OS release, not a matrix
- Python 3.10+
- `ss` recommended (`iproute2` package) — available by default on modern systems
- `python3-geoip2` + GeoLite2 database recommended for IP geolocation (optional): `sudo apt install python3-geoip2 geoip-database`
- `docker` CLI for Docker analysis (optional)

---

## Installation

### Prerequisites

- Linux — the platform badge covers eight names, on three different kinds of evidence:
  - **daily-driven**: Linux Mint 22.3, Debian 13.4.0
  - **real hardware** (stress-tested across the v0.20.x–v0.22.x cycles): Ubuntu Server 26.04, Fedora 44, openSUSE Leap 16, Alpine 3.24 (OpenRC, no systemd — what the OpenRC support was written against), Kali Rolling — plus the two daily-driven hosts above; see the support-tier table in the main README
  - **CI-validated** (containers, every push to `main` or `unstable` and every pull request to `main`): Debian 12/13, Ubuntu 22.04/24.04/26.04, Kali Rolling, Fedora 44, openSUSE Leap 16, Alpine 3.24 · Debian Bookworm arm64 (emulated). Earlier releases were also hand-audited on throwaway VMs (Fedora 43, openSUSE Leap 15.6, Alpine 3.22, v0.17.1/v0.18.0) — since retired, those families are now on real hardware above
  - **Raspberry Pi**: audited on real hardware for the first time in v0.18.1 — a Pi Zero W (ARMv6, 426 MB) on Raspbian 13 trixie. Full audits took 71–108 s. The pass found BOB's SSH brute-force detection blind on OpenSSH ≥ 9.8 and the boot-partition check looking for the wrong provisioning file; both are fixed and replayed on the board. It is one board and one OS release, not a matrix
- pipx *(isolated Python app installer)*:

```bash
sudo apt install pipx && pipx ensurepath
```

> Open a new terminal after `pipx ensurepath` to activate the PATH.

### Install

```bash
pipx install bodyguard-of-bits
```

### Enable sudo + bash completion

pipx installs the binary in `~/.local/bin/`, which is not in sudo's restricted PATH.
`--install-completion` installs the bash completion script and offers the symlink `/usr/local/bin/bob` → your `~/.local/bin/bob`: since 0.54.0 BOB shows the command and runs it through your own sudo or doas once you confirm (root no longer makes it), and never replaces a `/usr/local/bin/bob` that is a program:

```bash
sudo ~/.local/bin/bob --install-completion
source /etc/bash_completion.d/bob
```

After this step, `sudo bob` works normally and `bob --<TAB>` completes options.

---

## Uninstall

```bash
pipx uninstall bodyguard-of-bits
```

---

## Usage

```bash
# Standard audit
sudo bob

# Audit in French
sudo bob --french

# Verbose mode — technical details and port table
sudo bob -v

# Detailed mode — generate a full report file
sudo bob -d

# Fix mode — preview available fixes (dry run, nothing is executed)
sudo bob -f

# Fix mode — apply all corrections without confirmation (--apply is required)
sudo bob -f --apply -y

# No-colour output (useful for pipes and redirection)
sudo bob -n > audit.txt

# Analyse logs over 14 days instead of 7
sudo bob --log-days=14

# Delete the saved configuration (asks first)
sudo bob -r

# Quiet mode — no output, use exit code to detect issues
sudo bob -q; echo $?   # 0=clean, 1=warnings, 2=alerts, 3=error

# Skip external IP lookup (air-gapped or restricted machines)
sudo bob --offline
sudo bob -o

# Show version (no sudo required)
bob -V

# Show help (no sudo required)
bob -h

# Manage saved report files interactively
sudo bob --manage-logs

# Set up an automated audit (schedule wizard)
sudo bob --install-cron

# List, edit or delete installed cron jobs
sudo bob --manage-cron

# Install bash completion and create sudo PATH symlink (run once after pipx install)
sudo bob --install-completion
```

> Email notifications need a working sendmail-compatible mail transport — BOB recognises Postfix, Exim, msmtp and ssmtp. See [AUTOMATION.md](AUTOMATION.md) for a step-by-step Postfix configuration (installation, SMTP relay, sender rewriting, testing).

Options can be combined:

```bash
sudo bob -v -d --fix
```

---

## Saved configuration

`~/.config/bob/config.conf` (mode `0600`) holds the audit profile, the webhook URL and format, the SUID whitelist and the log directories chosen through `--manage-logs`. Nothing else is stored in it (BOB's other state files sit beside it: `last_baseline.json`, `history.jsonl`, `ignore.yml`, `recurrence.json`, and `emails` — the address book of the cron notifications); **service ports are not saved and never were** — BOB reads each service's own configuration files at audit time (`sshd_config`, `nginx.conf`, `smb.conf`, …) and falls back to the well-known port when no directive is found. Earlier revisions of this page described a prompt that offered to remember a non-standard port; no such prompt exists in the code.

To delete the saved configuration and start from defaults (asks for confirmation):

```bash
sudo bob --reconfigure
```

---

## Plugin checks — `~/.config/bob/checks.d/*.py`

BOB supports custom audit checks written in Python. Drop a `*.py` file under `~/.config/bob/checks.d/` and BOB picks it up at the next run. Each plugin is executed inside a **sandboxed subprocess** (introduced in v0.7.0 T3) — RLIMIT_AS 256 MiB, a 5 s wall-clock timeout, RLIMIT_CPU 10 s, restricted import allowlist, denied filesystem writes, blocked reads on sensitive paths (`/etc/shadow`, `~/.ssh/id_*`, `/dev/mem`, …). A misbehaving plugin **cannot** abort the audit, and any output is ANSI-sanitised.

> **Threat model note:** in-process Python sandboxing is defence-in-depth, not a hard security boundary (PEP 416 consensus). BOB ships no MAC profile yet (the `debian/apparmor.d/bob` this note named until 0.52.0 was installed by nothing; see SECURITY.md); since 0.44.0 a plugin runs as the calling account, not as root. See SECURITY.md → "Plugin checks" section.

### Contract

Each plugin file must expose a function:

```python
def run_check(t=None) -> CheckResult:
    ...
```

`t` is the bound i18n callable (rarely needed in a plugin — write your messages in English directly). The return value is a `bob.scoring.CheckResult`. Optionally, define a module-level `CHECK_NAME` to override the section title in the report.

### Minimal working example

Save this as `~/.config/bob/checks.d/motd_check.py`:

```python
"""Check that /etc/motd contains a banner."""
from pathlib import Path
from bob.scoring import CheckResult

CHECK_NAME = "MOTD BANNER CHECK"

def run_check(t=None) -> CheckResult:
    result = CheckResult()
    motd = Path("/etc/motd")
    if motd.exists() and motd.read_text().strip():
        result.ok(message="Custom MOTD banner present")
    else:
        result.info(
            message="No MOTD banner configured",
            key="custom.motd_empty",
        )
    return result
```

### Result methods

`CheckResult` exposes the same emit methods used by built-in checks:

- `result.ok(message=...)` — green checkmark, no score impact
- `result.info(message=..., key=...)` — neutral notice, no deduction
- `result.warn(message=..., key=..., nature=...)` — yellow warning, no deduction
- `result.alert(message=..., key=..., nature=...)` — red alert, no deduction
- `result.warn_with_deduction(key, message=..., points=...)` / `result.alert_with_deduction(key, message=..., points=...)` — a warning or an alert that removes `points` from the score; `warn` and `alert` take no `points` argument

Use `key=` so your finding can be silenced with `bob --ignore custom.my_key` if needed. Choose `key` strings under a `custom.*` prefix so they cannot collide with BOB's built-in keys (the `KNOWN_PREFIXES` invariant of `tests/test_explain_naming_convention.py` rejects unknown prefixes for built-in EXPLAIN_KEYS but not for plugin output).

### What plugins CANNOT do

Inside the sandbox child:

- No subprocess (`subprocess.run`, `os.popen`, `os.exec*` — all stripped or denied).
- No filesystem writes (`open(... 'w')`, `os.write`, `Path.write_*`, `pathlib.Path` write methods are monkey-patched).
- No reads on `/etc/shadow`, `~/.ssh/id_*`, `/dev/mem`, `/proc/kcore`, similar sensitive paths.
- No `__import__` of arbitrary modules — only an allowlist (bob.scoring, pathlib, json, etc.).
- No network I/O.

If a plugin attempts any of the above, it raises in the sandbox child, the parent records a WARN finding under one of nineteen `plugin.sandbox.*` keys (`error`, `rejected`, `crashed`, `timeout`, `syntax_error`, `unreadable`, `bad_payload`, `bad_return`, `no_result`, `missing_run_check`, `runner_error`, `serialize_failed`, `privilege_drop_failed`, `not_run_link`, `not_run_not_regular`, `not_run_replaced`, `not_run_outside_home`, `not_run_unopened`, `too_big`) — an `--ignore plugin.sandbox.error` suppresses one of them, not plugin failures in general, and the audit continues unaffected.

**Since v0.45.0, `sudo bob` splits: root no longer runs the audit.** With an account behind sudo or doas, the parent stays root and keeps the collection and a few checked operations (the journal of fixes, the team journal, reading a member's sudo or doas rules, a sysctl fix for an account whose rules give it everything); for a collection it runs, by name, one from a closed list (the `from_system` snapshots and the few system reads measured outside them — `bob/_collector.py`); the child becomes that account and does everything else: analysis, score, screens, reports, history, network. The child sends root nothing but a name and checked plain arguments; the snapshots travel root → child only. While it serves the child, root's input is `/dev/null`: no root process reads the terminal the child holds (measured under a real sudo on Fedora 44: before this, root's collections inherited it). `--fix --apply` runs in the child: each command through the person's own sudo (`sudo -v` once in the foreground, then `sudo -n` in a process group of its own — a new session loses sudo's ticket, measured; with doas, each command in the foreground, so that doas can ask for the password — whether it asks again depends on its rules; on Alpine 3.24, `doas -n` was refused after a successful doas, and a command past its time limit cannot be stopped by BOB), the journal of fixes written by root on request, each field checked, who acts read by root; a sysctl fix BOB makes itself only for an account whose sudo rules give it everything. Measured on the real Fedora 44: the same score, exit code and findings as 0.44.0, normal and `--exhaustive`. Without an account behind root (a root login, cron), nothing splits.

**Since v0.46.0, the screens split too** (B-055 step 4). `--team`, `--manage-team`, `--journals`, `--team-journal`, `--install-cron` / `--manage-cron`, `--manage-logs`, `--manage-config` and `--bob-tui` run as the account behind sudo or doas; root serves them operations from the same closed list. A screen's question (the team's perimeter, a confirmation) is asked by root and put to the person by the child, in its own screen — on stderr when there is none; the answers are replayed to root, which writes nothing before the last one. What root writes, it writes from an intention it checks: a team command; a scheduled job by its key (root builds the paths, the script and the log folder itself); a note on a report found in a declared folder; a copy found by its name; a reload only after a write in the same session, with root's own command. The child is the person: root takes its requests within that list, never its statements as measures — an exit code it reports is written as reported. The text of a system file edited from `--manage-config` is the one exception: root takes it only for an edit it began, once. What the person does as themselves — their reports, their address book, their own `~/.bashrc` — the child does, and root writes its trace after checking it. Measured with keyboard scenarios on a real Alpine (doas), Linux Mint (sudo, Python 3.12) and Fedora 44 (sudo, SELinux enforcing), with an account in no administration group: the same screens, files, owners, modes, SELinux labels and journal lines as 0.45.1. `--install-completion` (its completion file; since 0.54.0 the `/usr/local/bin/bob` link is made by the account, through its own sudo or doas), `--log-max-size` and `--reset-baseline` still run as root (SECURITY.md).

**Since v0.53.0, a scheduled audit splits too** (B-055 step 5). The script `--install-cron` writes marks the run `BOB_SCHEDULED=1`; an audit so marked, started as root with no account behind it, splits with the system account `bob-audit` as its child (`bob/audit_account.py`): its own group, never the team's, a shell that refuses a login, `/var/lib/bob/audit` 0700 its own. Before reading any setting the child points the paths its modules computed from root's home at import at its own (`audit_account.rehome`; a guard finds any it misses). It mails its own report (`bob/cron/_mail.py`), once its exit code is known. An account that does not fit keeps the audit root, which says why on stderr and in the report. `--install-cron` offers the account's creation (`bob/cron/_account.py`); root tells the child only which of its own `config.conf` and `ignore.yml` exist, never their content (`audit_account.root_settings`). Measured end to end in a Debian 13 container: the same findings, score and alerts in JSON as the root audit of the same host, the files in `/var/lib/bob/audit` owned by the account, `sendmail` run as the account once per address. The child is served the collections only (`_collector.collections()`, `split(identity, served)`): found designing the team's summary, the screens' writes were served to it too, and `team.gate()` lets a session without a login through; measured, a scheduled audit asks for no other operation. The team's daily summary (`bob/team_mail.py`) is prepared by root, then handed to sendmail by `bob-audit`, whose split root serves `team_mail.reported` only (scope `team_summary`): accepted for a mail of root's own plan, once, its outcome and reason from closed sets, written with `reported: bob-audit`; a mail never reported is written `unreported`. Measured in Debian 13: `sendmail` run as `bob-audit`, the journal's line written by root. The immediate mails stay root's.

**Since v0.53.0, a scheduled audit is a hardened systemd timer** (B-055 step 5, block B; `bob/cron/_timer.py`). On a host run by systemd, `_io.install_job` writes `bob-audit-<slug>.service` (`Type=oneshot`, `ExecStart=` the same `/usr/local/bin/bob-<slug>`, `SuccessExitStatus=1 2`, the lines of `_timer.HARDENING`) and `bob-audit-<slug>.timer` (a `# BOB timer` header carrying the name, addresses and schedule `--manage-cron` lists, `OnCalendar=`, no `Persistent=`), then `daemon-reload`, `enable --now` and `is-enabled`, each `systemctl` given 120 s (a `daemon-reload` took more than 30 s on a busy Ubuntu Server, measured); a failure removes both units and the script. `_timer.oncalendar` translates the wizard's five fields, or returns None where cron's semantics differ (a restricted day of the month and day of the week: cron's "or", systemd's "and"; a stepped day of the week; anything malformed) — those stay in cron, `kept: untranslatable`. A job already in cron moves on request only: `_io.to_timer(key)`, root's operation `cron.to_timer` (scope `cron`), the timer written, enabled and read back before the cron line goes, and taken back (`_timer.withdraw`) when the cron line cannot go — both said active if that fails too; traced `cron_to_timer` in the cron journal. The hardening keeps fourteen capabilities, each measured needed on a real Mint 22.3, Fedora 44 or Ubuntu Server 26.04 (the set checked on real Debian 13 and Leap 16 too) by removing it and comparing the audit's JSON to a bare unit run just before and after (the measures and what each capability reads: `DOCUMENTS/AUTOMATION.md`); `PrivateTmp`, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome` and `ProtectKernelModules` broke the audit or the mail and are left out. `systemd-analyze security`: 5.0 MEDIUM (bare 9.4 UNSAFE). The team's summary unit (`team_mail._timer_text`) takes the same lines plus `TEAM_CAPS`. `systemd_hardening` leaves out the unit the audit runs in (`_own_unit`, from `/proc/self/cgroup`) and says so (`systemd_hardening.own_unit`). Tests never reach the host's systemd: `tests/conftest.py` points `UNIT_DIR` at a temporary folder and makes `_systemctl` fail the test.

**Since v0.44.0, a plugin does not run as root.** When BOB runs as root, the sandbox child gives up root before it reads the plugin: it becomes the account behind `sudo` or `doas`, else the owner of the plugin file (read on the very file descriptor the source is then read from). Root's own root-owned plugin keeps root. If the change of account cannot be made, the plugin is not run and `plugin.sandbox.privilege_drop_failed` says why. Measured on a test host: a plugin taken from the calling user's directory reported its own user id as 0 under 0.43.0, and as that user's under 0.44.0. **Nor is it opened through a link:** root never follows a symbolic link to read a plugin. A plugin that is a link, or that resolves outside the calling user's home (through a linked directory), is skipped; the child opens it without following the last component, accepts a regular file only, only the one the parent resolved, and only inside the calling user's home — otherwise the plugin is not run and `plugin.sandbox.not_run_*` says why. Parent and child look at the file before opening it: an `O_PATH` descriptor first, the checks on it, then the same file reopened for reading through `/proc/self/fd` — a plugin swapped after the checks for a link, a FIFO or a device is never opened by root. Install a plugin as a file, not as a link.

---

## Example output

Example (trimmed for readability):

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                         ██████╗   ██████╗  ██████╗                          ║
║                         ██╔══██╗ ██╔═══██╗ ██╔══██╗                         ║
║                         ██████╔╝ ██║   ██║ ██████╔╝                         ║
║                         ██╔══██╗ ██║   ██║ ██╔══██╗                         ║
║                         ██████╔╝ ╚██████╔╝ ██████╔╝                         ║
║                         ╚═════╝   ╚═════╝  ╚═════╝                          ║
║                                                                              ║
║                           — Bodyguard Of Bits —                              ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  BOB 0.58.0  │  Linux hardening auditor                                     ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  System        : Ubuntu 24.04 LTS                                            ║
║  Host          : my-machine                                                  ║
║  UFW           : 0.36.2                                                      ║
║  User          : alice                                                       ║
║  Date          : 17/05/2026 10:00                                            ║
╚══════════════════════════════════════════════════════════════════════════════╝

┌──────────────────────────────────────────────────────────────────────────────┐
│  FIREWALL STATUS                                                             │
└──────────────────────────────────────────────────────────────────────────────┘

✔ [OK] UFW is installed
✔ [OK] UFW firewall is active
✔ [OK] Default policy: incoming connections blocked (recommended)

┌──────────────────────────────────────────────────────────────────────────────┐
│  UFW RULES ANALYSIS                                                          │
└──────────────────────────────────────────────────────────────────────────────┘

✔ [OK] No duplicate UFW rules detected
✔ [OK] No 'allow from any' rule without port restriction detected
✔ [OK] IPv6 configuration consistent with UFW rules

┌──────────────────────────────────────────────────────────────────────────────┐
│  NETWORK SERVICES ANALYSIS                                                   │
└──────────────────────────────────────────────────────────────────────────────┘

  ▶ SSH Server
    ┄ Risk context — CRITICAL
    Exposure : Heavily targeted by automated scanners and brute-force attacks
    Potential threat   : Full shell access to the machine, privilege escalation

✖ [ALERT] Port 22/tcp — open to internet — no source restriction in UFW

  ▶ Nginx Web Server
✔ [OK] Service active and set to start automatically at boot
⚠ [WARNING] Port 80/tcp — open to internet — no source restriction in UFW

  ▶ Redis
    ┄ Risk context — CRITICAL
    Exposure : No authentication by default historically, very frequently misconfigured
    Potential threat   : Read/write access to all data, remote code execution (RCE)

✔ [OK] Service active and set to start automatically at boot
ℹ [INFO] Port 6379/tcp — covered by default deny policy (no explicit UFW rule needed)

┌──────────────────────────────────────────────────────────────────────────────┐
│  SERVICES PANORAMA                                                           │
└──────────────────────────────────────────────────────────────────────────────┘

  SERVICE                           STATUS         PORT(S)               UFW
  ────────────────────────────────  ─────────────  ────────────────────  ───
  SSH Server                        ACTIVE         22/tcp                ✖
  Nginx Web Server                  ACTIVE         80/tcp, 443/tcp       ⚠
  Redis                             ACTIVE         6379/tcp              ✖
  ...

┌──────────────────────────────────────────────────────────────────────────────┐
│  LISTENING PORTS ANALYSIS                                                    │
└──────────────────────────────────────────────────────────────────────────────┘

ℹ [INFO] Internal system port — no risk: 53/udp (DNS)
ℹ [INFO] Port 25/tcp — bound to localhost only — no external exposure
✔ [OK] All ports listening on 0.0.0.0 are covered by a UFW rule

┌──────────────────────────────────────────────────────────────────────────────┐
│  UFW LOG ANALYSIS                                                            │
└──────────────────────────────────────────────────────────────────────────────┘

  Period analysed : 7 day(s) — 7 day(s) of logs available

✔ [OK] No public source triggered a finding and no recognised attack pattern was found in the analysed events — 47 blocked attempt(s) with a destination port over 7 day(s)
ℹ [INFO] Top source IPs : 203.0.113.42 (US, Virginia) — 18 attempt(s)
ℹ [INFO] Top targeted ports : 22/tcp — 31 attempt(s)

╔══════════════════════════════════════════════════════════════════════════════╗
║  Security score : 6/10                                                       ║
║  Hardening gap : ✖ MEDIUM                                                    ║
║  Network context : 🌐 Exposed to internet                                    ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ✖ Action required                                                           ║
║    ✖  Port 22/tcp — open to internet — no source restricti…                  ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  ⚠ Possible improvements                                                     ║
║    ⚠  Port 80/tcp — open to internet — no source restricti…                  ║
╠══════════════════════════════════════════════════════════════════════════════╣
║  Score breakdown                                                             ║
║    -2  SSH Server 22/tcp exposed to internet                                 ║
║    -1  Nginx Web Server 80/tcp exposed to internet                           ║
║    -1  SSH Server 22/tcp exposed to internet                                 ║
╚══════════════════════════════════════════════════════════════════════════════╝

  Corrections are needed. Address items marked 'Action required' first.
```

---

## Report files

With `-d`, a timestamped report is created in a configurable directory (prompted on first use, saved to `config.conf`):

```
bob_20260517_100000.log
```

The report opens with a 62-char ASCII art header and contains: system information, all timestamped findings, complete listening port list, detailed log analysis (top IPs with geolocation, top ports, bruteforce, hits on installed service ports), risk context for critical/high services, score summary.

---

## Options reference

| Option                  | Description                                                        |
|-------------------------|--------------------------------------------------------------------|
| *(no option)*           | Standard audit                                                     |
| `-v`, `--verbose`       | Show technical details (port table, per-port exposure)             |
| `-d`, `--detailed`      | Generate a full report file                                        |
| `-q`, `--quiet`         | Suppress all output — use exit code to detect issues               |
| `-f`, `--fix`           | Preview available fixes (dry run — nothing is executed)                           |
| `-y`, `--yes`           | Apply every fix unasked — no one reads each command first; said before the first one, and written to the journal of fixes (requires `--fix --apply`) |
| `-r`, `--reconfigure`   | Delete the saved configuration and exit (asks first)               |
| `-n`, `--no-color`      | Force ANSI colour off (colour is auto-detected from the TTY)       |
| `--format=FORMAT`       | Unified output flag: `json \| json-full \| csv \| markdown \| html` |
| `--json`                | Export summary as JSON (alias for `--format=json`)                |
| `--json-full`           | Export full audit details as JSON (alias for `--format=json-full`)|
| `-e`, `--explain=KEY`   | Print structured explanation for a finding key (`--explain list` shows all) |
| `-B`, `--breakdown`     | Silent audit — show full score computation path (deductions, tool caps, domain scores, final) |
| `-D`, `--diff`          | Silent audit — show only the baseline delta                        |
| `-w`, `--webhook=URL`   | POST audit result as JSON to URL after each audit                  |
| `--webhook-format=FMT`  | Webhook payload format: `auto` (default), `generic`, or `slack`   |
| `--log-days=N`          | Analyse logs over N days (default: 7)                              |
| `-o`, `--offline`       | Skip external IP lookup and webhook call (no HTTP calls)           |
| `--exhaustive`          | Also run slow full-coverage checks held out of the default run: package integrity, world-writable and unowned files |
| `-m`, `--manage-logs`   | Interactive UI to list, preview, and delete saved report files     |
| `-c`, `--install-cron`  | Set up a scheduled audit (cron wizard: daily, chosen days or a cron expression); since v0.44.0 opens `--manage-cron` on a new one |
| `--install-completion`  | Install bash completion and create sudo PATH symlink               |
| `-p`, `--profile=NAME`  | Audit profile: `server` (default), `desktop`, `workstation`, `container` |
| `--check=LIST`          | Run only these checks (comma-separated); `--check=list` shows every available name |
| `--skip=LIST`           | Skip these checks (comma-separated; mutually exclusive with `--check`) |
| `--target=N`            | Score target (1–10): gap, success or ceiling; exit 4 if unmet — or if the score could not be verified |
| `--min-level=LEVEL`     | Only show findings at or above `warn` or `alert` (the run context is unchanged) |
| `--apply`               | Execute fixes interactively (requires `--fix`)                     |
| `--output=FORMAT`       | Alias of `--format` (not to be confused with `--output-dir`)       |
| `--output-dir=PATH`     | Save the detailed report to PATH (overrides the saved config)      |
| `--html`                | Long-form alias of `--format=html`                                 |
| `--watch[=N]`           | Re-run the audit every N seconds (default 60) — Ctrl+C to quit     |
| `--history`             | Show the score history sparkline and recent table, then exit       |
| `--fix-journal`         | Print the journal of `--fix --apply` and whether it was changed outside BOB, then exit (0 intact, 2 falsified, 4 not demonstrated) |
| `--team [ACTION]`       | Team perimeters (0.43.0): show the declaration and your perimeter; `init`, `grant ACCOUNT ATTR`, `revoke ACCOUNT ATTR`, `remove ACCOUNT`, `group NAME` (0.46.0: the team's group under another name than `bob`) (root). An action outside the declared perimeter is asked again (`-y` does not answer) and written to the team journal; nothing is prevented; without a declaration nothing changes |
| `--team-journal`        | Print the team journal (actions outside a declared perimeter, unattributed actions, changes to the declaration), then exit (0 intact, 2 broken, 4 unreadable) |
| `--journals [ACTION]`   | What BOB records, whoever acts (0.43.0): journals `team`, `cron` (scheduled audits, address book), `admin` (configuration, deleted reports, changes of what is recorded); `on`/`off CAT` (root) for `cron`, `carnet`, `config`, `rapports` — the team journal and these changes are always written; `show NAME` prints one (exit 0/2/4); `max-size SIZE` (root, 0.44.0): every journal's ceiling, 8M by default, 64K to 16M — past it archived (`<name>.0001`) and chained, never cut |
| `--manage-team`         | The team on a full screen, like `--manage-logs` (0.43.0): the members and their attributes as boxes to tick, what is recorded — what `--team` and `--journals` do (the journals are read in `--manage-logs`), with the same checks, questions and traces; a numbered menu without a terminal ; **0.45.0** the team's notepads (`/var/lib/bob/notepads`, rights by POSIX ACLs BOB sets after a confirmation; editing through sudo, the editor as the caller); **0.50.0** `+` makes an account (B-064: `useradd -m`, or busybox's `adduser -D`; a password `passwd` asks on the terminal, an SSH key — the password field `*` —, or none; each command shown, run through the caller's own sudo or doas, the account read again, the team journal written by root) and the 🔐 row opens the **secret notepad** (B-047: a front to `pass` — one store, `/var/lib/bob/secret`, opened by ACLs to the holders of the attribute `secret`; entries encrypted for each holder's declared gpg key, `--team key`; the recipients file signed by a master; pass run on the terminal as the caller, never as root, with `vim -i NONE -n` or `nano -I` only; the team journal gets the action, never a secret) |
| `--bob-tui`             | The menu of every wizard (0.44.0): `--manage-team`, `--manage-cron`, `--manage-logs`, `--manage-config`, `--explain` (that order, F2 to F6, since 0.45.0 — in 0.44.0 F2 was `--manage-logs`, F4 `--manage-team`), and since 0.49.0 a sixth entry on F7 that runs an audit (its profile, sections, `--exhaustive` and language chosen; the exact command shown and confirmed, `sudo bob -d …` through the calling account's own sudo or doas; the audit on the terminal as on the command line; the report it wrote opened in `--manage-logs`'s preview; its fixes chosen and applied by `--fix --apply --fix-only=`, each command asked, a command in `&&` steps one step after the other; its reads run with `x` through the calling account's own sudo or doas; what is outside its automatic action says why), by the arrows and Enter, a digit, or F2-F8; `t` there (0.49.0) shows every key of every screen, under its wizard. From a wizard's first page, F2-F8 open another, Ctrl+G this menu, and Esc comes back to it; `q` there leaves BOB. Opens without root; on the screen that says a wizard needs root, `r` (0.45.0) relaunches the whole menu through sudo or doas on it, the menu running as the calling account since 0.46.0 (`sudo bob --bob-tui=SCREEN`, shown in full; sudo asks for the password). since 0.51.0 a seventh entry on F8, `--manage-services`. `--bob-tui=SCREEN` (team, cron, logs, config, explain, audit, services) opens on one wizard. **0.52.0** (B-085): under the art, the menu on the left and a summary of the host on the right (system and software, hardware, network, security), read as the calling account, what cannot be read said "not read" with why, the last audit's score dated (said when `--check`/`--skip` narrowed it or it came from another host); Tab moves between the columns, `r` reads it again (read once a session, a loading screen naming each step); too narrow for two columns, the summary comes below the menu (`bob/host_summary.py`). |
| `--manage-config`       | **0.45.0** (B-048) the configuration files of SSH, Bash, APT and Samba, server and client — SSH (`sshd_config` and its `Include`, `ssh_config` and its `Include`, the known hosts, your `~/.ssh/config`, `authorized_keys`, `known_hosts`; the keys listed — a public key shown, not edited; a private key never opened), Bash (your startup files `~/.bashrc`, `~/.bash_profile`, `~/.profile`…, edited as you; the system's `bash.bashrc`, `/etc/profile`, `profile.d`), APT (sources `.list` and deb822 `.sources`, preferences, `apt.conf.d`), Samba (`smb.conf` and its `include`) — on a full screen (F5): each file's lines with BOB's findings beside the lines they concern; `e` edits in your editor on a copy, the tool checks it (`sshd -t`, `ssh -G`, every line of a keys file by `ssh-keygen -l` — it exits 0 over a line it skips —, `bash -n` and `sh -n`, `apt-get … indextargets`, `apt-cache policy`, `apt-config` through `APT_CONFIG`, `testparm` and its warnings) and nothing refused is written — checked meaning the tool accepts the file (its syntax, what it reads), not that the service will then behave as wished; the file read again before the write (a change made in the instant between that reading and the write is not seen); owner, mode, SELinux context and ACL kept; copies (5 per file by default, `off`, the oldest removed, each traced) viewed, compared, restored; the reload proposed, never run without `y`; `d` deletes a drop-in — an apt source of `sources.list.d` (`.list`/`.sources`, from the files view or the sources entries) or an ssh drop-in of `sshd_config.d`/`ssh_config.d` (`.conf`) — never a main file (`sources.list`, `sshd_config`, `ssh_config`), which stays editable, a restorable copy kept first; `p` another main file for SSH or Samba, which the audit then reads too — and the screen says when the service itself reads another one (its systemd unit's `-f`, `$SSHD_OPTS` from its environment file included, or smbd's configuration-file option). The files are grouped: for SSH the server, the client, yours, who may log in, the keys apart. Team attributes `edit:ssh`, `edit:bashrc`, `edit:sources`, `edit:samba`; traces in the admin journal, category `fichiers`. Without a terminal, the files are listed only. **Since 0.47.0** (B-069) the SSH entry opens a menu: 1 the files, as above; 2 **your keys** (`~/.ssh`): type, size, SHA256 fingerprint (from the `.pub`, or from the clear part of an OpenSSH private key — a `.pub` that is not its key's is said), comment, passphrase or none, the files' dates (statx, said as the files': a key carries none), where each is named here, as read (an `IdentityFile` of your `~/.ssh/config` and its `Include`, one of ssh's default names, loaded in the agent, and apart, in this account's `authorized_keys`; a line BOB does not resolve, `%h` say, is said not compared), and, when BOB made it, what its register says — when, by whom, on which machine, what for (`~/.config/bob/ssh_keys.json`: a file of the account's, not a proof); never measured, and said: the servers where a key is installed, its last use; `n` makes a key (Ed25519 recommended, RSA 4096, ECDSA; `-sk` only when a FIDO device is seen), its name never over an existing file, its comment said public, then `ssh-keygen` runs on the terminal after BOB's pause line and asks the passphrase itself — never `-N`; on a key's sheet `c` its comment (`ssh-keygen -c`), `p` its passphrase (`ssh-keygen -p`) — both rewrite the key in place (measured), so its files are copied first into `~/.ssh/retired/<day>/`, the copy removed once the key reads back whole and said otherwise; an old PEM key is rewritten in OpenSSH's format, asked first — `a` the agent (`ssh-add -t` 1 h, 8 h or no limit; `-d`), `d` retires it into `~/.ssh/retired/<day>/`, nothing deleted, nothing revoked; on the keys list, `d` deletes the marked keys (multi-select) from `~/.ssh`, a restorable copy of the private key and its `.pub` kept in `~/.ssh/retired/<day>/` first, nothing revoked — distinct from the sheet's `d`, which only retires (moves) the files — each command shown in full (a question too long for the screen refused, never cut), confirmed, the key read again after; 3 **the keys allowed into this account** (`~/.ssh/authorized_keys`, line by line, options read, quoted ones included): `n` adds a key (once), `d` removes a line after its own confirmation and a second one, always, each change checked by `ssh-keygen -l` first, the former text kept as a copy, and refused when the file changed meanwhile or has hard links; 4 **this host's keys** (`/etc/ssh/ssh_host_*`): `d` deletes a host key — its private file, `.pub` and `-cert.pub` together, a restorable copy of each kept first, nothing revoked — which changes the host's SSH identity (clients that knew it warn until their `known_hosts` is updated). Choices 2 and 3 run as the calling account, no root; deleting a host key (choice 4) is root-served, gated on full sudo or doas like the other system writes; choice 1 is the files screen as in 0.46.0, where root installs a system file only for an edit it began. Measured on a real Alpine 3.24 (OpenSSH 10.3) and Fedora 44 (OpenSSH 10.2, SELinux enforcing: `~/.ssh` and `authorized_keys` labelled `ssh_home_t`). **Since 0.48.0** (B-070) 5 **the directives**: a base of 71 SSH directives (46 of `sshd_config`, 25 of `ssh_config`; 9 of them since 0.53.0, B-081: those that open an access or set a destination), each one's panel in two parts never mixed — general knowledge from OpenSSH's manual pages (what it does, why use it, its dangers, its values, whether its lines add up or the first wins), then what is measured on this host when the panel opens, as the calling account: the installed version (`sshd -V`, `ssh -V`), this version's default (`sshd -T -f /dev/null` with a throwaway host key in a private directory removed afterwards — without one an account other than root is refused —, `ssh -G -F /dev/null kb.invalid`, a host name that cannot exist), the value sshd applies (`sshd -T` on the main file; under `sudo bob`, measured by root on the main file of its own list — the child sends no path —, so that an included file only root reads, `50-cloud-init.conf` 0600 on Ubuntu's cloud images, is counted; a refusal said in sshd's words — OpenSSH 9.6 refuses while `/run/sshd` does not exist —, then the default recorded for the same version, said recorded), the lines that set it in the order sshd (ssh) reads them, each said winning, without effect (and which line comes first), adding up, in its block or `Match all`, a value sshd applies differently from the lines read said, a default that differs between the 11 distributions recorded on 5 December 2026 said, BOB's findings and the host's CIS reference; in a file's view, `i` and a line number open the panel of that line, with whether `sshd -t` (`ssh -G`) accepts that line alone, its words when it refuses — never for a `Match`, `Host` or `Include` line (`Match exec` would run its command). A directive outside the base keeps its measured part, its lines listed without a verdict. **Since 0.48.0** (B-071) `a` in the view of an sshd or ssh file: **the assisted edit**. For `sshd_config` and its drop-ins, a form by groups (who may log in, how, forwarding, limits, where sshd listens, logging): each field shows what this file says, what sshd applies (`sshd -T`) and this version's default, measured when the form opens (what could not be measured said above the fields, the field showing `—`), `i` its directive's panel; Enter changes a value (checked as typed: its values, a number, a time, a port; never a `#`, a quote or a line break), `d` takes the field's line out of the file. The text is generated keeping every line the form does not know — comments, `Include`, `Match` blocks (read only), other directives: a value changes on its own line, a new directive goes before the file's first `Match` (at the end, after a blank line, when there is none). The cryptographic lists are not offered (a list written freezes OpenSSH's defaults). `w` shows the difference, what will win (computed from the lines read: a drop-in read earlier that beats the change is said) and what may cut the access: no password, keyboard-interactive or key login left (GSSAPI and host-based logins are not counted), `AllowUsers`/`AllowGroups` leaving out the account acting or `DenyUsers`/`DenyGroups` taking it, keys only while that account has no key — refused; keys only while other accounts have none (root counts every account's keys, never reads them out) or whose keys could not be read, `PermitRootLogin no` for a root session, a port or an address changed — each asked apart. The write is the edit's path (root reads the file again and writes nothing if it changed since the form read it, `sshd -t`, a copy, the admin journal). sshd's reload arms a **timed rollback** first (and so does every sshd file written from `--manage-config`: `e`, a copy restored — decided with the user, 5 December 2026) — a systemd timer of its own (`systemd-run` with `OnStartupSec=`: a deadline fixed on systemd's clock — a relative `OnActiveSec=` timer was started over by every `daemon-reload`, measured on Ubuntu 26.04 where snapd runs them), a process of its own session without systemd (measured under OpenRC), so that a cut connection does not stop it —: unless the change is kept from a new connection (`y`), the former text comes back after 120 s (`t` on the home: 30 to 600 s), only into the file BOB wrote (the same device and inode, a link followed, its own owner, mode, SELinux context and ACL) and only while its text is still BOB's — read, then replaced: a change made in the instant between is not seen —, and sshd is reloaded; `n` gives it back at once. The reload declined, the file stays written, sshd is not reloaded and no rollback is armed — the screen says so. A rollback that cannot be armed (`systemd-run` refused, a full disk): BOB tries to give the former text back at once, sshd not reloaded; when that fails too, the screen says the new text stays; when the file changed meanwhile, that it is left as it is; either way what the file holds takes effect at the next reload or restart, without a rollback (decided with the user after the external review, 5 December 2026). The keep screen says that a reboot during the delay cancels the rollback. An sshd started by its socket reads the file at the next connection: the rollback is armed without a reload; while it is not running, `/run/sshd` does not exist and `sshd -t` refuses every text — the refusal says why, BOB does not create the folder. A rollback that wakes more than 40 minutes after it was armed (a suspended host) does not act, and says so in the journal; a host that reboots during the delay loses the timer, the state staying in `/var/lib/bob/rollback`. For an ssh file (`~/.ssh/config`, `/etc/ssh/ssh_config`), its `Host` blocks: one form per block (patterns, `HostName`, `User`, `Port`, `IdentityFile`, `IdentitiesOnly`), a new block placed before the first `Host *` or `Match` (else at the end). Measured on a real Ubuntu 26.04 (systemd 259, OpenSSH 10.2, sshd started by `ssh.socket`, through sudo) Linux Mint 22.3 (systemd 255: the deadline unmoved by three forced `daemon-reload`, the former text back on time) and Alpine 3.24 (OpenRC, OpenSSH 10.3, through doas): the whole session killed during the delay, the former text back at the time shown and sshd reloaded; `y`, `n`, the assisted form; under `sudo bob`, an included file 0600 root counted in what sshd applies. **Since 0.50.0** (B-077, B-078, B-079) Bash, APT and Samba open a menu too, their files first. **Bash**: 21 settings, each beside what bash applies for the calling account — a login shell and a terminal shell started with an emptied environment, bash's own trace (`-x`, a `PS4` naming file and line) telling which line set a value when it shows a command BOB reads as setting it (an assignment, `export`/`declare`, `unset`, `shopt`, `set -o`, `umask`, `ulimit`; otherwise the origin is said not attributed; as root bash ignores that `PS4`: the values measured, the lines not, said); the assisted edit writes your `~/.bashrc` or BOB's own `/etc/profile.d/bob.sh` (root's, 0644, made at its first write), a value changed on the last line setting it when it stands alone and nothing after sets it again, else added at the end; `PATH` and `PROMPT_COMMAND` shown, never written; right after the write a new login shell and a new terminal shell are started, and one that no longer starts (an error, or ten seconds without an answer) gives the former text back at once. **APT**: 30 settings of `apt.conf` beside `apt-config dump`, written in BOB's own `/etc/apt/apt.conf.d/99bob` (a later file setting the value again said first); the sources, each entry said read or not by apt (`apt-get indextargets`), switched on or off, an option that turns its signature check off taken out, its `signed-by` keyring chosen among `/etc/apt/keyrings` and `/usr/share/keyrings`; the pins in apt's order (a pin that names packages wins over every `Package: *` pin, wherever it is read; among `Package: *` pins the first that matches an index gives it its priority, a version taking the highest of its indexes'; among pins that name a package, the first that matches — measured, apt 2.8.4 and 3.0.4), BOB's in `/etc/apt/preferences.d/00bob`; after a write apt reads its configuration, sources and preferences again, the former text back at once when what it read no longer reads. **Samba**: 28 parameters of `[global]` and of the shares beside `testparm -s -v` (run as the calling account: a file that account cannot read makes testparm refuse — said, not measured; measured, testparm 4.19.5), written in place in `smb.conf`, a share made or removed; testparm on a copy shows what Samba will apply differently, loads the files again after the write (the former text back if it no longer does), then smbd's reload is proposed. In every panel, a value of a closed set, the line `i` or `a` opens and the keys to allow (`~/.ssh` and the agent's, `ssh-add -L`) are chosen in a list, never typed; Esc on a panel or a form opened from a file's lines comes back to that list, the file read again. **0.51.0**: **CUPS** — `cupsd.conf` and `cups-files.conf`, 11 directives each beside the line that gives it (the top level only, the last line winning; `Listen` and `Port` line by line), the text checked by `cupsd -t` on a copy, then the restart proposed (`cups.service` cannot reload). **The kernel** — 22 settings (sysctl) each beside its value in `/proc/sys` and the files applied at boot in systemd-sysctl's order; 11 modules beside their state (loaded, built in, kept out); an assisted edit of BOB's own `/etc/sysctl.d/99-hardening.conf` (checked by BOB, then every sysctl file applied again by `sysctl`, once proposed and confirmed, and the values measured again) and `/etc/modprobe.d/bob-blacklist.conf` (checked by `modprobe -C`); the kernels installed, an old one removed through the package manager — never the running one, none while the newest installed has not been booted, with apt simulated first (`apt-get -s purge`, without root) and refused if it would take another package. **GRUB** — `/etc/default/grub`, and `/etc/default/grub.d` where `grub-mkconfig` reads it; 9 settings and 11 hardening parameters of the kernel's command line beside `/proc/cmdline`; a value set by the shell or inside a block shown as written, never run, and left to `e`; a superuser and its password (typed twice, never shown, its digest by `grub-mkpasswd-pbkdf2`) in BOB's own `/etc/grub.d/01_bob_password` (root's alone, 0700), the scripts whose entries will then ask the password at every boot named first (measured: Debian's mark no entry unrestricted); a settings file checked by `sh -n`, a script also by `grub-script-check`; grub.cfg made again (`update-grub`, or `grub-mkconfig -o` on the grub.cfg the audit reads) only once proposed and confirmed. |
| `--manage-services`     | **0.51.0** (B-076) the services systemd knows, on a full screen (F8), read without root. By default the installed ones: a unit file owned by a package other than systemd's own (`dpkg-query -S`, `rpm -qf` or `pacman -Qo`), or by none (laid by hand); `v` goes to the next view, named on its label — the services one enables, disables or masks and whatever runs or failed, then every unit. `*` adds the service under the cursor to the calling account's own selection or removes it (★ in every view; kept in `~/.config/bob/services.conf`, the first view when not empty; a service systemd does not know there said absent). A service's sheet heads with what systemd says of it, as `systemctl status` does, then its package and what the audit knows of it, then one button a verb (start, stop, restart, reload, enable or disable at boot; a button that cannot act greyed, with why; masking never proposed); the same keys act on the service under the cursor in every view. Each command shown in full, asked (`y`), run through the calling account's own sudo or doas on the terminal; its effect read again from systemd (a code 0 proves nothing) and written by root to the admin journal (category `services`). Before a stop of ssh or of the network, a timer (`systemd-run`, outside the session) starts the service again after `--manage-config`'s rollback delay unless the stop is kept; a firewall, a display manager, journald, D-Bus or logind: what may follow said on a page of its own, then `x` and `y`. Team attribute `services`. **0.52.0** (B-084): F8 opens a menu, systemd or OpenRC, each said to manage this host or not; OpenRC's scripts take the same screens, read without root (`rc-status`, `rc-update show -v`, `rc-service NAME describe`; installed = a package other than OpenRC's own, asked of `apk info`); `b` enables in `default`, disable takes the script out of every runlevel it is in, a script of `sysinit` or `boot` warned apart; before a stop of ssh or the network a net is armed (`start-stop-daemon`, a shell of its own session that sleeps then starts the service), keeping the stop ends its process group once its token is found in its command line; a net that cannot be armed stops nothing, a stop that fails leaves the timer or net armed, said. A loading screen names each step while the list is read (B-083). Measured on Alpine. Without a terminal, the installed services are listed only. |
| `--log-max-size=SIZE`   | A retention threshold for the reports' folder (0.43.0; not a hard limit): `50M`, `500K`, `2G`, bytes or `off` (default). After each new report the oldest go first; never the newest nor a report with notes; each deletion in the admin journal; setting it warns that a low threshold limits the proof kept. Also `p` in `--manage-logs`'s folder list |
| `--ignore=KEY`          | Add a finding key to the ignore list and exit                      |
| `--unignore=KEY`        | Remove a finding key from the ignore list and exit                 |
| `--show-ignored`        | Display suppressed findings in grey alongside normal output        |
| `--reset-baseline`      | Delete the stored audit baseline and exit                          |
| `--test-email`          | Send a real test message through the cron mail transport and exit  |
| `--test-webhook`        | Send a test payload to the configured webhook and exit (no audit)  |
| `-C`, `--manage-cron`   | Interactive UI to list, create (`n`, v0.44.0), edit or delete installed cron jobs |
| `--lang=CODE`           | Interface language: `en`, `fr` (default: detected from `$LANG`)    |
| `--no-colour`           | Spelling alias of `--no-color`                                     |
| `--french`              | Switch interface to French                                         |
| `--english`             | Switch interface to English (symmetry with `--french`, v0.12.1)    |
| `-V`, `--version`       | Show version and exit (no sudo required)                           |
| `-h`, `--help`          | Show help and exit (no sudo required)                              |

---

## Files

| File                                     | Description                                                          |
|------------------------------------------|----------------------------------------------------------------------|
| `~/.local/bin/bob`                 | pipx entry point                                                     |
| `/usr/local/bin/bob`               | Symlink for sudo access (created by `--install-completion`)          |
| `/etc/bash_completion.d/bob`       | Bash completion (created by `--install-completion`)                  |
| `/usr/local/bin/bob-<name>`        | Wrapper script per installed job, `<name>` being the job name chosen at install time (created by `--install-cron`). `bob-nightly` is the pre-v0.12 fixed name, still recognised when reading existing jobs. |
| `/etc/cron.d/bob-{name}`           | Named system cron entry (created by `--install-cron`)                |
| `/etc/systemd/system/bob-audit-{name}.timer`, `.service` | The scheduled audit as a hardened systemd timer, on a host run by systemd (0.53.0) |
| `~/.config/bob/config.conf`        | User configuration (profile, webhook, log directory; permissions 600)|
| `~/.config/bob/services.d/*.json`  | User plugin directory — custom service definitions (see note below)  |
| `bob_YYYYMMDD_HHMMSS.log`          | Detailed report (created with `-d`, in the configured directory)     |

> **Plugin directory and `sudo`:** since v0.3.6 BOB resolves `~/.config/bob/` against the
> invoking user's home (via `SUDO_USER`, or `DOAS_USER` since 0.25.1), so plugins dropped in `/home/<you>/.config/bob/services.d/`
> are loaded correctly under `sudo bob`. Files written by BOB under sudo are auto-chowned back to the user.
>
> **Plugin file shape:** each `*.json` plugin file is a JSON array of service objects, or the wrapped form `{"schema_version": 1, "services": [...]}`.
> The contract is published as `bob/data/schemas/service.schema.json` (one entry, Draft 2020-12 JSON Schema),
> `services-list.schema.json` (the raw array) and `plugin-file.schema.json` (a plugin file, either form). See "Service plugin schema" below.
>
> **Future `.deb` packaging:** the system-wide directory `/etc/bob/services.d/` will be added as an
> additional load path (without removing the per-user one) for the standard Debian convention.

### Service plugin schema

The per-entry contract is `bob/data/schemas/service.schema.json` (Draft 2020-12, shipped with the package). The test suite validates the bundled `services.json` against it (`jsonschema` is a test-only dependency); at run time BOB checks user plugins in Python, as listed below. Both follow the same per-entry shape:

```json
{
  "id":         "myservice",
  "label":      "My Service",
  "packages":   ["mypackage"],
  "services":   ["myservice"],
  "ports":      ["8080/tcp"],
  "risk":       "medium",
  "detection": {
    "binary":       ["/usr/local/bin/myapp"],
    "snap":         ["myapp-snap"],
    "config_files": ["/etc/myapp/config.yml"]
  }
}
```

**Required fields:** `id`, `label`, `packages`, `services`, `ports`, `risk`. **Optional:** `detection`. `risk` ∈ `{"low", "medium", "high", "critical"}`. `config_key` is `"fixed"`, `"ask"`, `"auto"`, or a Python identifier. **Port range 1–65535** (strict).

**Checked by BOB at run time.** An entry that fails is skipped while the rest of the file still loads; the reason is logged, and only `BOB_DEBUG=1` shows it — a normal run is silent about a skipped entry:

- the required fields, `risk`, the port format and range;
- at least one port, or a `detection.config_files` entry to parse ports from — declaring neither is refused: its ports could never be determined;
- an `id` unique across the bundled services and every plugin (a duplicate is skipped).

**Checked by the schema only** (external validation — BOB does not reject these at run time):

- a service must be detectable: at least one of `packages`, `services`, or `detection.{binary|snap}` non-empty;
- an empty `detection: {}` block is refused (it adds no signal).

`config_key` was retired in v0.15.4. It is still accepted so existing `~/.config/bob/services.d/*.json` keep validating, but it is ignored.

**Plugin file shape.** A user plugin file under `~/.config/bob/services.d/*.json` may use either of two equivalent forms:

1. **Raw array** (legacy / current default) — a bare JSON array of service objects.
2. **Wrapped object** (forward-compat) — `{"schema_version": 1, "services": [ ... ]}`. The wrapper exists so future schema migrations can be gated explicitly via `schema_version`. Only `schema_version: 1` is accepted today; reserved fields like `metadata`, `disabled` are earmarked for future versions.

See `bob/data/schemas/plugin-file.schema.json` for the wrapper meta-schema. Validate externally with any JSON Schema 2020-12 tool (e.g. `check-jsonschema`, `ajv`).

**Schema scope.** The schema validates structure and syntactic shape. It does **not** enforce: cross-service uniqueness of `id` (runtime check) and the requirement that a service declare either a port or a config file to read one from (runtime check). A document that validates against the schema may still be rejected at load time if those runtime invariants are violated — the canonical source of truth remains `bob.registry.Service.from_dict()`.

---

## Environment variables

All are opt-in; none is required for normal operation.

| Variable | Effect |
|---|---|
| `NO_COLOR` | Any non-empty value forces colour off, like `--no-color`. An empty value is ignored ([no-color.org](https://no-color.org)). |
| `FORCE_COLOR` | Any non-empty value forces colour **on** even when stdout is not a terminal — for `bob \| less -R`, or to capture a coloured log on purpose. Added in v0.14.0 alongside TTY auto-detection. |
| `BOB_DEBUG` | Diagnostics: prints the full Python traceback on an `EXIT_ERROR` exit, and installs a real logging handler so the internal `logger.debug` / `logger.warning` records become visible (notably `_run()`'s per-subprocess failure trace). |
| `BOB_SHARE` | Overrides the auto-detected package data directory (`bob/data/`). For distro packagers shipping the data files outside the Python package tree. |
| `SSH_AUTH_SOCK` | Read, never set: the agent `--manage-config`'s key panel asks (`ssh-add -l`) and loads keys into (since 0.47.0). Absent — `sudo` removes it by default — the panel says the agent was not asked. |
| `VISUAL` | Read, never set: the editor of the secret notepad (`--manage-team`, since 0.50.0), before `EDITOR`. |
| `EDITOR` | Read, never set: the secret notepad's editor when `VISUAL` is unset; without either, the system's `editor`. Only vim and nano are run (`vim -i NONE -n`, `nano -I`, measured to keep no history); another is refused, the reason said. `sudo` removes both by default: the system's `editor` is then the one read. |
| `BOB_WEBHOOK_ALLOW_INSECURE` | Set to `1` to allow a plain `http://` webhook URL. Webhooks are HTTPS-only since v0.7.1 because the payload carries the host's findings; without this, an `http://` URL is refused with the reason. Documented in SECURITY.md's trust boundary as well |

Precedence for colour, first match wins: `--no-color` → `NO_COLOR` → `FORCE_COLOR` → `stdout.isatty()`.

---

## Exit codes

> **Stable public API** — these codes are part of BOB's contract. They will not change within a major version (no removal, no semantic shift). New codes may be added at the end if needed.

When using `--quiet`, the exit code tells you the audit result:

| Code | Constant | Meaning |
|------|----------|---------|
| `0`  | `EXIT_OK`            | Clean audit — no alerts, no warnings |
| `1`  | `EXIT_WARNINGS`      | Warnings detected (improvements suggested) |
| `2`  | `EXIT_ALERTS`        | Alerts detected — action required |
| `3`  | `EXIT_ERROR`         | Technical error (CLI parsing, IO, internal) |
| `4`  | `EXIT_TARGET_MISSED` | `--target N` specified and score < N, **or anything could not be read** (v0.16.2, widened from "is an upper bound"): a check could not read its input, so "at least N" was never established. A gate fails closed. |
| `130`| *(signal convention)* | Interrupted with Ctrl-C. Since v0.14.1 `main()` catches `KeyboardInterrupt` and prints one localised line instead of a Python traceback. Not a `bob.__main__` constant — it is the shell's `128 + SIGINT`. |

The constants are exposed in `bob.__main__` for programmatic access:

```python
from bob.__main__ import EXIT_OK, EXIT_WARNINGS, EXIT_ALERTS, EXIT_ERROR, EXIT_TARGET_MISSED
```

Example cron job — daily audit at 6am, email on issues:

```bash
0 6 * * * sudo bob --quiet -d || echo "bob exit $? on $(hostname)" | mail -s "UFW Alert" admin@example.com
```

---

## JSON output schema

> **Stable public API** — the structure produced by `--json` / `--json-full` (or `--format=json`) is part of BOB's contract. Backwards-compatibility rules:
>
> - Top-level keys never disappear, never get renamed, never change semantics within a given major `schema_version`.
> - New top-level keys MAY be added in any release; clients must ignore unknown keys.
> - Nested dicts follow the same rule (additions OK, removals/renames = breaking).
> - Breaking changes bump `schema_version` to a new major (`"2"`, `"3"`…).

### Schema versions

Schema **v3** is the only version emitted by `bob.json_output.build_json_data()`:

| Version | Status | Selection |
|---|---|---|
| **v3** | **Default and only schema since v0.12.0** | `--json` / `--json-full` |
| v2 | v0.7.0 schema — **retired in v0.12.0** (F9 count-key rename) | (no longer available) |
| v1 | Legacy v0.6.x schema — **retired in v0.9.0** | (no longer available) |

v1 (and its opt-in `--json-v1` flag) was retired in v0.9.0; **v2 was retired in v0.12.0** when F9 renamed the integer count keys `alerts`→`alert_count` and `warnings`→`warning_count` for symmetry with `info_count` — a breaking rename, so the major bumped v2→v3 rather than mutating v2 in place. Consumers pinned to v2 must re-pin to v3 and rename those two keys:

```bash
sudo bob --json | jq '.schema_version'   # → "3"
```

### v3 — Top-level keys (always present)

| Key | Type | Description |
|---|---|---|
| `schema_version` | string | `"3"` |
| `version` | string | BOB version producing the output |
| `host` | string | Hostname (`uname -n`) |
| `timestamp_utc` | string | UTC ISO 8601 timestamp (renamed from `timestamp` in v1) |
| `score` | int (0–10) | Overall security score |
| `score_max` | int | Always `10` |
| `risk` | string | **Effective** risk level (includes posture escalation): `"low"`, `"medium"`, `"high"`, `"critical"` |
| `network_context` | object | `{ "context": "local" \| "public" \| "ddns" }` in short mode (`"ddns"` is an upgrade of `"local"` applied when DDNS is active with an open unrestricted port, so exposure is scored at public weight); extended with `interfaces`, `connections_count`, `top_remote_ips` in `--json-full` |
| `public_ip` | string | Public IP (empty if behind NAT) |
| `alert_count` | int | Number of ALERT-level findings (renamed from `alerts` in v0.12.0) |
| `warning_count` | int | Number of WARN-level findings (renamed from `warnings` in v0.12.0) |
| `info_count` | int | Number of INFO-level findings (new in v2) |
| `profile` | string | The audit profile that produced this result (`server` / `desktop` / `workstation` / `container`). New in v0.14.1, additive within v3. Since v0.14.0 the profile changes finding severities, `warning_count` and therefore the exit code, so two payloads for the same host can legitimately disagree — this field is what explains the difference. |
| `duration_seconds` | float \| null | How long the audit took, in seconds, rounded to milliseconds. Measured from the moment the checks start — not from process entry, so it excludes argument parsing and the root check — with a monotonic clock, so a clock adjustment mid-run cannot make it negative. `null` when the run did not time itself. New in v0.17.1, additive within v3. |
| `degraded_sections` | array | Section names whose check raised and was degraded in place rather than aborting the audit (new in v0.14.1, additive within v3). Empty on a healthy run. Each also appears as a `<section>.unavailable` INFO finding. Lets a consumer tell "score 9 with every section evaluated" from "score 9 with two sections never run". |
| `score_is_upper_bound` | bool | **New in v0.16.0, narrowed in v0.16.2.** True when the score can only be *too high*: a check could not read its input, so the deductions it did not make are unknown rather than zero. Masking `/etc/ssh/sshd_config` removes four deductions and moves the score from 7 to **8** — up, on a host BOB can see less of. Since v0.16.2 this is **false** when blindness dropped a whole domain out of the average (`unscored_domains` non-empty): the denominator changed, so the score can move *down* too — masking `/etc/passwd` takes it from 7 to 6, and calling 6 a ceiling would claim a bound below the true value. **Gate on `score_is_uncertain`, not on this**: it is true whenever anything could not be read, in either direction. `score` stays an integer so existing consumers are unaffected. |
| `target` | int \| null | The `--target N` value for this run, or `null` when `--target` was not used. |
| `target_met` | bool \| null | Whether the target was met. `null` without `--target`. False also when the score could not be verified — the gate reads `score_is_uncertain`, not the score alone, so an unverifiable run fails closed. |
| `scope` | object | What `--check` and `--skip` took out of the run (v0.52.0). `check` and `skip`: the filters as given, sorted — prefixes, so `kernel` stands for `kernel_hardening` and `kernel_modules`, and a filter may match nothing. `sections_left_out`: the sections they took out, by name, sorted. `partial`: true when that list is not empty (`--skip=ports` names a section always read and takes nothing out). The profile's own choices are not filters (`domain_scores` gives them). A narrowed run's score averages only the domains read; `--target` refuses `--check` and `--skip`. |
| `scheduled_run` | object or null | Who a scheduled audit ran as (v0.54.0, additive within v3). `null` when the run is not a scheduled one — or BOB cannot tell: a script written before 0.53.0 carries no `BOB_SCHEDULED=1`. `{"ran_as": "bob-audit"}` when it ran as that account; `{"ran_as": "root", "why": …}` when it stayed root, `why` one of `absent`, `root` (the account has uid 0), `own_group`, `team_group`, `shell`, `home`, `home_state` (see `DOCUMENTS/AUTOMATION.md`). |
| `score_low` | int | Low end of the interval the true score lies in, given what could not be read. Equals `score` when nothing was blind. |
| `score_high` | int | High end of that interval. `score_low == score_high == score` on a fully readable run, so a consumer can use the pair unconditionally. |
| `unscored_domains` | array | Domains dropped from the score average because their input was unreadable. Non-empty means the denominator changed, so the score moved in an unpredictable direction rather than merely being a ceiling — this is what makes `score_is_upper_bound` false while `score_is_uncertain` stays true. |
| `unverified` | array | **New in v0.16.0.** The finding keys that mean a section could not be fully read (`ssh.config_unreadable`, `suid_audit.ok_partial`, …). Empty on a fully privileged run. Alert on `score_is_upper_bound` rather than counting this list: one unreadable section is enough to make the score a ceiling. |
| `deductions` | array | Score deductions (filtered: `points > 0`) |
| `domain_scores` | object | Per-domain sub-scores |
| `posture_escalation` | object | Posture-driven risk-level adjustment context (new in v2) |

### v3 — `posture_escalation` structure (new)

```json
{
  "applied":     false,
  "reason_key":  null,
  "score_level": "low"
}
```

| Field | Type | Description |
|---|---|---|
| `applied` | bool | `true` when the displayed `risk` was raised by a posture trigger |
| `reason_key` | string \| null | i18n key when applied, e.g. `"scoring.posture.firewall_inactive"` |
| `score_level` | string | The risk level computed from the score alone, before posture escalation |

Triggers (first match wins):

1. `firewall_inactive` → floor `high`
2. `iptables_input_accept` → floor `high`
3. `firewall_domain_score ≤ 3` → floor `medium`

Phase 1 (commit `e3d998f`) introduced the posture concept internally; v2 surfaces it in JSON so consumers can distinguish "low risk because clean" from "low risk dominated by good but non-firewall domains".

### v3 — `deductions[]` structure

```json
{
  "reason": "UFW logging is off",
  "points": 2,
  "key":    "firewall.logging_off",
  "template_vars": {}
}
```

The `key` field is a **stable dotted i18n key** (`<prefix>.<finding_id>`) — match on this rather than on the localized `reason` for stable client logic across locales. See the EXPLAIN_KEYS audit below for the convention.

### v3 — `domain_scores` structure

```json
{
  "firewall_network":  { "score": 10, "label": "Firewall & Network",  "deductions": 0, "active": true,  "reason": null },
  "exposure_services": { "score": 10, "label": "Exposure & Services",  "deductions": 0, "active": false, "reason": "not_installed" },
  "access_control":    { "score": 10, "label": "Access Control",       "deductions": 0, "active": true,  "reason": null },
  "system_hardening":  { "score": 9,  "label": "System Hardening",     "deductions": 1, "active": true,  "reason": null },
  "health_resilience": { "score": 10, "label": "Health & Resilience",  "deductions": 0, "active": false, "reason": "info_only" },
  "detection":         { "score": 10, "label": "Detection Tools",     "deductions": 0, "active": false, "reason": "not_installed" }
}
```

Domain keys are stable: `firewall_network`, `exposure_services`, `access_control`, `system_hardening`, `health_resilience`, `detection` (6 total — defined in `bob.domain_scores.DOMAINS`). **BREAKING in v0.20.0**: the score domains were realigned 1:1 with the six on-screen groups; the previous seven keys (`ssh`, `samba`, `file_perms`, `updates`, `hardening`, `disk`, `firewall`) are gone. Each entry has `score` (int 0–10), `label` (English display name), `deductions` (int — total points deducted in this domain, new in v2), and **`active` / `reason` (new in v0.12.1)**.

`active` (bool) is `true` when the domain contributed an actionable (OK/WARN/ALERT) finding — **only active domains are averaged into the global `score`**. When `active` is `false`, `reason` (string) explains why the domain was shown but not scored:

| `reason` | Meaning |
|---|---|
| `info_only` | The checks ran and produced only notices: they are reported and, by design, not scored — which does not mean nothing needs doing (shown as "reported, not scored" since v0.25.0). |
| `profile_skipped` | The active audit profile skips every section feeding this domain (e.g. `disk` under the `container` profile). |
| `filtered` | Excluded by a `--check` / `--skip` filter on this run. |
| `not_installed` | The checks ran and found the component absent. |
| `unreadable` | BOB could not read the input of the checks feeding this domain (v0.16.2); the domain is left out of the average. |

For an active domain, `reason` is `null`. This lets a consumer **reproduce the headline**: `score = round(mean(score for active domains))`, capped at 9 when any deduction exists (the F1 "10 means a flawless audit" rule — see v0.12.0).

### v3 — Full mode (`--json-full`) additional keys

| Key | Type | Description |
|---|---|---|
| `findings` | array | All findings with `{ key, level, message, detail, nature, cmd, note, template_vars, qualified_by }`. `detail` has been present since v0.8.1 and was missing from this list. **`qualified_by`** (new in v0.15.5, additive) holds the keys of findings from the same audit that qualify this one — for instance `ssh.config_newer_than_service`, which says the SSH findings describe the config file rather than the running service. A consumer matching on `key` alone cannot tell a qualified finding from an unqualified one; it is normally empty. |
| `services` | array | Installed network services with `{ name, installed, active, risk, ports }`. **`ports` is an object keyed by port number**, not a list: `{ "22": { "exposure": "open_world" } }`. |
| `open_ports` | array | Listening ports on `0.0.0.0` with `{ port, address, process }` (filtered) |
| `open_ports_all` | array | All listening ports, including localhost-bound (new in v2) |
| `firewall_drivers` | object | UFW bypass detection: docker, libvirt, nftables, ip_forward, etc. `libvirt_present` is true while a libvirt network routes through the host — one whose state file under /run/libvirt/network names a NAT, route or open forward and whose bridge exists (since v0.31.3; it was true as soon as libvirt was installed). `docker_present` is true while a `dockerd` runs as root (since v0.35.0; since v0.32.0 it was any `dockerd` process), `wireguard_present` while a WireGuard interface exists (since v0.32.0; they were true as soon as Docker or WireGuard was installed or configured). Named `firewall_stack` before v0.9.0; a consumer still reading the old name takes a `KeyError`. |
| `deductions_raw` | array | All deductions, including synthetic zero-point caps (new in v2) |
| `hardening` | object | Sysctl/AppArmor flags (only when hardening data is collected) |
| `ipv6` | object | IPv6 stack consistency (only when IPv6 data is collected) |

In full mode, `network_context` additionally carries `interfaces` / `connections_count` / `top_remote_ips` — an **additive** extension of the object, not a type swap.

### Retired schemas (v1, v2) — what changed vs current v3

v1 (v0.6.x, opt-in `--json-v1`) was retired in v0.9.0; v2 (v0.7.0) was retired in v0.12.0. Notable differences vs the current **v3** layout:

| Field | v1 | v2 | v3 (current) |
|---|---|---|---|
| `schema_version` | `"1"` | `"2"` | `"3"` |
| `timestamp` | present | renamed `timestamp_utc` | `timestamp_utc` |
| `alerts` / `warnings` | present (int counts) | present (int counts) | renamed `alert_count` / `warning_count` |
| `info_count` | absent | present | present |
| `network_context` | string in short mode; dict in full | always dict | always dict |
| `posture_escalation` | absent | present | present |
| `deductions_raw` / `open_ports_all` | absent | present (full only) | present (full only) |
| `domain_scores[d]` | `{ score, label }` | `{ score, label, deductions }` | `{ score, label, deductions, active, reason }` |

### Migration guide (→ v3)

For most consumers the migration is mechanical:

| If your older code reads… | …in v3 use |
|---|---|
| `data["alerts"]` (v1/v2 int count) | `data["alert_count"]` |
| `data["warnings"]` (v1/v2 int count) | `data["warning_count"]` |
| `data["timestamp"]` (v1) | `data["timestamp_utc"]` |
| `data["network_context"]` (v1 string) | `data["network_context"]["context"]` |
| `data["domain_scores"]["ssh"]["score"]` | unchanged |
| (anything else) | unchanged — v3 is additive beyond the renames above |

Pin to the current major explicitly:

```bash
sudo bob --json | jq 'if .schema_version == "3"
  then { alerts: .alert_count, warnings: .warning_count, score }
  else error("unsupported schema_version \(.schema_version) — expected 3")
  end'
```

### Stable matching example (locale-independent)

```bash
# Match a specific finding by key, regardless of locale and schema version
sudo bob --json | jq '.deductions[] | select(.key == "firewall.logging_off")'
```

The `findings[*].key` and `deductions[*].key` are part of the `--explain` key set — they will not change without a major schema bump.

### EXPLAIN_KEYS audit

As of v0.37.0, the `--explain` key set contains **242 keys** across **62 prefixes**. The canonical naming convention is enforced by `tests/test_explain_naming_convention.py`:

- **Pattern:** `<prefix>.<finding_id>` (single dot, snake_case)
- **Exceptions:** `file_perms.<path>.<finding_id>` (path-segment middles) and `services.{exposure,state}.<finding_id>` (two-tier taxonomy), both resolved by `bob.explain.normalize_key`
- **No removal:** once published, a key stays callable for the lifetime of the major `schema_version`
- **Aliases:** key renames go through `EXPLAIN_KEY_ALIASES` for backward compatibility
- **Additions:** new keys may be added in any minor release
- **Coverage guard:** every WARN/ALERT finding emitted by `bob/checks/*.py` must have an `EXPLAIN_KEYS` entry or be listed in `tests/test_explain_coverage.py::_KNOWN_GAPS` (currently empty — v0.8.0 drift batch backfilled 51 missing entries)

Prefix vocabulary (62 prefixes, alphabetically): `auditd, auth_log, backup, clamav, cloud_context, container_security, cpu_security, cron, crypto_policy, cups, ddns, disk, disk_encryption, docker, docker_hardening, fail2ban, faillock, file_capabilities, file_integrity, file_perms, firewall, firewall_drivers, firewall_iptables, firewall_rules, firmware, grub, hardening, ipv6, kernel_hardening, kernel_modules, kubernetes, log_rotation, logs, mac_policy, memory, mount_hardening, network_context, ntp, package_authenticity, password_policy, plugin, polkit, ports, prerequisites, raspberry_pi, risk, root_path, rootkit, samba, secure_boot, services, services_health, smtp, socket_units, ssh, ssl_certs, suid_audit, systemd_timers, umask, updates, user_accounts, virt`.

Adding a new prefix in a future release fails `TestExplainPrefixDiscipline::test_key_prefix_is_known` until the maintainer explicitly updates `KNOWN_PREFIXES` — surfacing the addition as a deliberate decision in code review.

Baseline history: v0.7.0 audit = 117 keys / 30 prefixes / 100 % naming conformance. v0.8.0 drift batch (this release) added 51 explain entries for previously-uncovered WARN/ALERT findings, introducing 15 new prefixes (`backup, ddns, docker, fail2ban, firewall_stack, iptables_nft, log_rotation, logs, mac_policy, network_context, ntp, ports, rootkit, services, smtp`).

---

## Python support policy

> **What is true today** (re-measured 2026-10-17). The rules written in v0.7.0 are kept below as written, with what has and has not happened since.

`pyproject.toml` requires Python **≥ 3.10**, and CI runs the full suite on **3.10, 3.11, 3.12, 3.13 and 3.14** (`tests.yml`; `publish.yml` repeats the same matrix before a release). The linters run on 3.12.

| Python | Status |
|---|---|
| 3.14 | ✅ supported, in CI (added in v0.7.0) |
| 3.13 | ✅ supported, in CI |
| 3.12 | ✅ supported, in CI (also runs the lint jobs) |
| 3.11 | ✅ supported, in CI |
| 3.10 | ⚠ **deprecated** (announced in 0.25.1), in CI — upstream end of life 2026-10-01 (PEP 619; 3.10.22 was the last release); **supported until 2027-04-01** |
| 3.9  | ❌ dropped in v0.2.3 |

The v0.7.0 text said BOB supports "the **N and N-2** versions". It does not: N being 3.14, N-2 is 3.12, and BOB supports five versions. What it actually does is test every CPython release from 3.10 up.

The Python 3.10 deprecation ladder written in v0.7.0:
- **Step 1** — 3.10 and 3.14 both in CI: ✓ done in v0.7.0.
- **Step 2** — announce the 3.10 deprecation in the changelog and the `--help` banner, in the next minor release: **not done** — no release since v0.7.0 announced it.
- **Step 3** — after the upstream end of life, in the minor release following the announcement: drop 3.10 from CI and raise `requires-python`. Not reached, since step 2 never happened.

**The rule since 0.25.1.** A Python version stays supported for **6 months after its official upstream end of life**. The deprecation is announced from the first release after that end of life — in the changelog, in `--help` and, when BOB runs on that version, in an INFO line at the start of the audit — and it is dropped (CI matrix and `requires-python`) only by a release labelled **BREAKING** — under the project's SemVer rule a minor bump while BOB is in 0.x, a major from 1.0 — the first such release after the 6 months; a patch release or an ordinary minor release never drops a Python version. The versions concerned and their dates live in `bob/_python_support.py`.

**For Python 3.10:** end of life 2026-10-01, announced in 0.25.1 (step 2 of the old ladder), supported until **2027-04-01**, dropped by the first BREAKING release after that date. Ubuntu 22.04 LTS ships 3.10 as its system Python (the one `pipx` uses), with standard support until May 2027, and `ubuntu:22.04` is in BOB's distro CI matrix: on that release, BOB after the drop needs another Python (22.04 also packages 3.11).

## Packaging (since v0.4.2)

The repository ships everything a distro maintainer needs to package BOB:

- **`man/bob.1`, `man/bob.conf.5`, `man/bob-profile.5`** — manual pages.
- **`SECURITY.md`** — threat model + vulnerability disclosure policy.
- **`debian/`** — Debian source package, one binary package `bob` (since 0.53.0; `debhelper-compat (= 13)`, `pybuild-plugin-pyproject`). CI builds it on Debian 13 at every push — its test phase runs the suite — checks it with lintian (no error), installs it and runs an audit from it. From 0.6.0 to 0.52.0 it built no package at all, and nothing built it to notice.
- **No MAC profile yet.** Until 0.52.0 `debian/apparmor.d/bob` was described here as a shipped profile: nothing installed it, and it described 0.4.2. It is removed in 0.53.0; a profile for scheduled audits is planned (B-055, step 5).
- **`packaging/rpm/bob.spec`** — Fedora / RHEL RPM spec built on `pyproject-rpm-macros`. Targeted at Fedora COPR for the initial distribution.

Packaging contributions welcome — see `SECURITY.md` for the disclosure process if you find a security-relevant issue in the package itself.

---

## Important note

BOB is an audit and diagnostic tool, not a security shield. It analyses your configuration and flags problems — but it does not apply corrections automatically without your consent, and it cannot detect everything. Some software like Docker can bypass UFW by manipulating iptables directly: bob detects this specific case and flags it, but other similar vectors exist that fall outside the current scope of the project. In short: bob helps you see more clearly — it does not replace good general security hygiene.

---

## License

MIT License — © 2026 Cédric Clauzel. See `LICENSE` for details.

---

## Author

Cédric Clauzel

---

© 2026 Cédric Clauzel
