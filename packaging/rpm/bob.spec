%global pypi_name bodyguard-of-bits

Name:           bob
Version:        0.59.0
Release:        1%{?dist}
Summary:        Linux hardening auditor with CIS benchmark mapping
License:        MIT
URL:            https://github.com/Masbateno/bodyguard-of-bits
Source0:        https://github.com/Masbateno/bodyguard-of-bits/archive/v%{version}/%{pypi_name}-%{version}.tar.gz

BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-setuptools
BuildRequires:  python3-pip
BuildRequires:  pyproject-rpm-macros
BuildRequires:  python3-pytest

# Runtime suggestions / soft dependencies
# Note: BOB reads `ufw status`. firewalld is NOT a substitute and is not
# auto-detected. Users on Fedora typically need to install ufw explicitly
# (available in standard repos).
Recommends:     ufw
Recommends:     iproute2
Recommends:     systemd
Suggests:       fail2ban-server
Suggests:       rkhunter
Suggests:       clamav
Suggests:       audit
Suggests:       aide
Suggests:       smartmontools
Suggests:       fwupd
Suggests:       apparmor
Suggests:       apparmor-utils

%description
BOB (Bodyguard Of Bits) audits a Linux system against a curated set of
hardening checks (firewall, SSH, kernel sysctl, services, file permissions,
MAC policy, auditd, …) and reports findings with severity levels.

BOB is audit-only: it does not modify system state without explicit user
confirmation. A --fix mode prompts before each remediation; --offline
disables all outbound network calls for air-gapped environments.

This package ships the audit pipeline, the CLI and the curses screens in
one binary, as the Debian source in debian/ does.

# ---------------------------------------------------------------------------
# Build & install
# ---------------------------------------------------------------------------

%prep
%autosetup -n %{pypi_name}-%{version}

%generate_buildrequires
%pyproject_buildrequires

%build
%pyproject_wheel

%install
%pyproject_install
%pyproject_save_files bob

# Man pages
install -D -m 0644 man/bob.1         %{buildroot}%{_mandir}/man1/bob.1
install -D -m 0644 man/bob.conf.5    %{buildroot}%{_mandir}/man5/bob.conf.5
install -D -m 0644 man/bob-profile.5 %{buildroot}%{_mandir}/man5/bob-profile.5

# SECURITY.md to the docdir
install -D -m 0644 SECURITY.md       %{buildroot}%{_docdir}/%{name}/SECURITY.md

%check
# Smoke test: BOB imports cleanly and version is correct.
%{python3} -c "import bob; assert bob.__version__ == '%{version}', bob.__version__; print('bob v' + bob.__version__ + ' OK')"
# Full test suite (pyflakes-clean except 1 intentional noqa)
%{python3} -m pytest tests/ -q

# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------

%files -n %{name} -f %{pyproject_files}
%license LICENSE
%doc README.md README_FR.md SECURITY.md SECURITY_FR.md
%doc DOCUMENTS/README_TECH.md DOCUMENTS/README_TECH_FR.md
%{_bindir}/bob
%{_mandir}/man1/bob.1*
%{_mandir}/man5/bob.conf.5*
%{_mandir}/man5/bob-profile.5*

# ---------------------------------------------------------------------------
# Changelog
# ---------------------------------------------------------------------------

%changelog
* Fri Dec 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.59.0-1
- Firewall managed in --manage-config (B-126): nftables (8th managed tool) and
  ufw (9th). The rollback mechanism, until now a file's bytes, is generalized to
  a live firewall state: before any apply BOB captures the current
  nftables/iptables ruleset (or ufw's on/off state), arms a restore on a
  session-surviving systemd-run timer, applies, and either you keep it or it
  reverts by itself. nftables: a closed catalogue of five audit-aligned rules,
  file edit validated with nft -c -f, live load under the ruleset rollback,
  refused when firewalld is active or the ruleset is managed by iptables-nft.
  ufw: a command tool, Space switches enable/disable, a applies default deny
  incoming or logging, each under the armed rollback with SSH allowed first.
  Field-tested on a real Linux Mint host with a VPN kill-switch.
- Jump from a finding to its fix (B-124): in the audit TUI a WARN/ALERT finding
  opens --manage-config's assisted editor on the directive that fixes it.
- Restore a managed file to what the package shipped (B-125): o on a system file
  tells you offline whether it drifted and restores through the safe path.
- Fixes: eviction journaled before the unlinks (B-120); journald oldest-entry
  read bounded by a timer (B-122).
- Not BREAKING: management actions only — no JSON-schema, CSV-column,
  finding-key, EXPLAIN_KEYS, domain-key, section-name or exit-code change.

* Tue Dec 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.58.0-1
- Delete configuration drop-ins and SSH keys (user and host) from the wizards,
  a restorable copy kept first. From --manage-config and the SSH-keys wizard,
  d now deletes files BOB previously only listed or edited: config drop-ins
  (sources.list.d, sshd_config.d/ssh_config.d), your own keys in ~/.ssh, and
  host keys (ssh_host_* in /etc/ssh) as a group. A restorable copy is written
  before any unlink; the leaf is unlinked through its parent directory's
  descriptor, never following a symlink.
- Deleting root's files (drop-ins, host keys) is served by the root collector
  and gated like the other root writes: the caller's own sudo/doas must grant
  everything (0.55.0 full-sudo), the path must pass safe_path, and the team
  config_delete gate applies. Deleting your own keys is not root-served.
- Not BREAKING: a delete is a management action, not an audit check — no
  JSON-schema, CSV-column, finding-key, EXPLAIN_KEYS, domain-key, section-name
  or exit-code-meaning change.

* Sun Dec 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.57.0-1
- First audit (B-119): on a machine's very first audit (no history/baseline yet)
  the summary ends with one dim line pointing to bob --bob-tui and
  bob --explain <key>; shown once, interactive only, no score/finding change.
- Score framing (B-115): the scope pointer prints under the score box next to
  the number; a detection domain at 10/10 gains a dim note that 10/10 means no
  defect measured, not full detection coverage.
- Scheduled audit / AppArmor (B-055 step 5-C): ships an AppArmor profile
  (bob/data/apparmor/bob-audit) for the scheduled-audit unit, attached
  best-effort (AppArmorProfile=-bob-audit); complain by default,
  enforce-validated on Linux Mint 22.3.
- SELinux (B-055 step 5-D): measured on Fedora 44 (targeted, enforcing) the
  audit runs unconfined (unconfined_t / unconfined_service_t, zero AVCs); no
  SELinux module shipped, stated in SECURITY.md.
- Not BREAKING: no JSON-schema, CSV-column, finding-key, EXPLAIN_KEYS or
  exit-code-meaning change.

* Sun Dec 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.56.1-1
- CUPS (B-116): a <Location> directive whose argument is separated by a tab
  rather than a space (Allow<TAB>from all, Require<TAB>all granted) is now read;
  such a block was previously seen as empty and its open access missed.
- World-writable sweep (B-117): --exhaustive no longer descends into selinuxfs;
  the kernel nodes it exposes under /sys/fs/selinux were reported as
  world-writable findings on SELinux hosts (Fedora, openSUSE).
- doas (B-118): permit nopass rules are now read from /etc/doas.d/*.conf
  drop-ins as well as /etc/doas.conf, and the finding names the file; an
  unreadable drop-in is declared as a blind spot rather than passed over.
- No finding key added or removed; no JSON-schema or CSV-column change.

* Sat Dec 19 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.56.0-1
- CUPS (B-112), BREAKING for scores on the hosts it concerns: a <Location>
  block whose own directives grant access to everyone with no authentication
  (Require all granted, Order allow,deny with Allow all and no Deny, or Order
  deny,allow with nothing denied) is now read. On a cupsd listening beyond
  localhost it is a new WARN (cups.location_open_exposed, -1); localhost-only an
  INFO note. AuthType and Satisfy are folded in; a partial Deny, or an auth
  scheme, reads "unknown", not open. BOB does not resolve the effective access
  across overlapping Locations and <Limit> scopes.
- Team (B-114): bob --team init, the one command that creates the authority, is
  refused unless the caller has full sudo or doas rights; a direct root login
  bootstraps as before.
- Plugins (B-068): a plugin is validated and run from one hardened descriptor
  (digest re-checked by the worker), bounded to 64 KB, no longer re-read by name
  between validation and launch.
- Config screens (B-113): a change needing a reboot or an initramfs rebuild is
  marked as such, apart from a reload.
- Docs: SECURITY states that under sudo bob the package and its interpreter must
  be root-owned.
- Two finding keys added (cups.location_open_exposed, cups.location_open_local),
  none removed; no JSON-schema or CSV-column change.

* Sat Dec 19 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.55.0-1
- Security (sudo bob), BREAKING on the hosts it concerns: the configuration
  screens' root reads and writes of system files now need the caller's own
  sudo or doas to grant everything. An account allowed only sudo bob could
  have root write a chosen file (/etc/bash.bashrc, /etc/profile.d, APT
  sources) and read any listed system file (a GRUB password hash, APT proxy
  credentials); both are now refused, "try again" told apart from "may not".
  A direct root login is unaffected.
- Hardening: the child of sudo bob is no longer traceable for the instant
  between giving up root and closing itself to dumping. Low-level writes check
  the full length written; a system file whose SELinux context or ACL cannot
  be restored is not installed; a file replaced before the final re-check is
  not overwritten.
- Choice screens: the help under a list is cyan and wrapped, not white and cut.
- Docs: SECURITY names what root parses from account-shaped data and each
  defence; _sandbox.py no longer claims a shipped AppArmor profile.

* Fri Dec 18 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.54.0-1
- Security fixes: under sudo bob, root stops trusting the calling
  account's files. --install-completion no longer links /usr/local/bin/bob
  to the account's ~/.local/bin/bob as root (an account allowed only
  sudo bob got root through it): the link is made through the account's
  own sudo or doas, confirmed. Root reads none of the account's settings,
  profiles or plugin files; --test-email and --reset-baseline refuse a
  file that is not the account's own; the child is no longer traceable
  where fs.suid_dumpable=1.
- BREAKING on hosts with plugins found by a binary path or reading their
  port from a file, under sudo bob or a scheduled audit.
- JSON: a top-level scheduled_run key (additive under schema_version 3),
  also in the generic webhook, a line in Slack's.
- --bob-tui F7: your own profiles, and a line saying how to choose one.
- A plugin's label shows as written again.

* Fri Dec 18 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.53.1-1
- Security fix, BREAKING on the hosts it concerns (team perimeter): sudo
  rules granting ALL as an account other than root, or a doas permit
  followed by a deny, no longer let a member limited to some commands be
  asked instead of refused.
- Under sudo bob, root names the account behind a team event itself.
- polkit: the proposed chown/chmod quotes the path; none for a rules file
  that is no regular file.

* Thu Dec 17 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.53.0-1
- BREAKING (scheduled audits): a job --install-cron writes runs its audit
  as the system account bob-audit (settings, history, reports under
  /var/lib/bob/audit); on a systemd host, a hardened systemd timer.
- BREAKING (command line): standalone actions given together, or with an
  output format, --target, --check or --skip, are refused (exit 3).
- The Debian source builds one package, bob, built in CI.
- SSH knowledge base: nine directives that open an access or set a
  destination.
- Fixed: an auth.log stamped in ISO 8601 was not read; a redirected
  webhook counted as delivered; two reports in one second shared a file.

* Sun Dec 13 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.52.0-1
- BREAKING (command line): --target with --check or --skip is refused
  before anything runs (exit 3): a narrowed audit's score averages only
  the domains it read.
- JSON: a new key, scope (the filters given, the sections they took out,
  partial); schema_version stays 3.
- --manage-services (F8): a menu picks systemd or OpenRC; OpenRC's scripts
  listed and driven with the same screens (measured on Alpine), a net
  started by start-stop-daemon before ssh or the network is stopped.
  A loading screen names each step while the list is read.
- --bob-tui: a summary of the host beside the menu (system and software,
  hardware, network, security), read without root.
- Fixed: --skip=firewall, services or docker said "no effect" while it
  left a section out.

* Sun Dec 13 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.51.0-1
- bob --manage-services, F8 in --bob-tui: systemd's services listed (the
  installed ones by default), started, stopped, restarted, reloaded,
  enabled or disabled through the calling account's own sudo or doas,
  each command shown and asked, its effect read again by root; a timer
  starts ssh or a network service BOB names again after a stop,
  unless the stop is kept; no other unit has one.
- --manage-config: CUPS (checked by cupsd -t), the kernel (sysctl
  settings, modules, the kernels installed) and GRUB (settings, the
  kernel's command line, a superuser password), each with an assisted
  edit; sysctl --system and grub.cfg made again only once confirmed.
- --manage-team: an "All users" row; the notepads' rights in one grid.
- i marks the lines a finding names.

* Sat Dec 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.50.0-1
- --manage-config: Bash, APT and Samba, each setting of a base beside
  what the tool itself applies, with an assisted edit; right after the
  write the tool reads its files again, and what it no longer reads gives
  the former text back.
- --manage-team: an account made from BOB (useradd or busybox adduser),
  its access a password asked by passwd, an SSH key, or none, through the
  calling account's own sudo or doas; a secret notepad on pass, under
  each member's own account and gpg key.
- Values in columns, a measured value in the colour of the audit's
  verdict; what BOB can list is chosen in a list; Esc on what a list
  opened comes back to it.
- The SSH knowledge base corrected against measurements.

* Sun Dec 06 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.49.0-1
- --bob-tui, F7: an audit chosen and run from the screens (profile,
  sections, --exhaustive, language), through the calling account's own
  sudo or doas; its report opens in the preview, its fixes are marked
  there and applied with the new --fix --apply --fix-only=KEY,...
- A command BOB proposes made of steps joined by && runs without a
  shell, step by step, each asked and journaled, only when its steps are
  what bash would run; otherwise its reason is said.
- t on the menu of --bob-tui: every key of every screen, in ruled tables;
  key labels name what they act on; a marked row shows a check mark.
- --manage-team: the group's name asked at creation, renamed with c on
  the team's screen; the daily summary's time shown only when one is sent.

* Sat Dec 05 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.48.0-1
- --manage-config, SSH: a base of 62 directives, each explained beside
  what this host applies (entry 5, or i on a line of a file).
- a in the view of an sshd or ssh file: an assisted edit that keeps every
  line it does not know, with a review of what will win and of what may
  cut the access.
- Every sshd file written from --manage-config reloads sshd with a timed
  rollback armed first (120 s by default, t): the former text comes back
  unless the change is kept from a new connection; when the rollback
  cannot be armed, BOB tries to give the former text back at once.
- An error inside --manage-config or --manage-team ends BOB with 3 and
  says so, instead of falling back to the text form.

* Sat Dec 05 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.47.0-1
- --manage-config: the SSH entry opens a menu with your keys in ~/.ssh
  (read, made through ssh-keygen, comment, passphrase, agent, retired
  into ~/.ssh/retired, nothing deleted), the keys allowed into this
  account (~/.ssh/authorized_keys), and this host's keys, read only.
- A question too long for the screen is refused, never cut; long
  statuses wrap.
- A journal line not written after a --manage-config change ends the
  screen's status.

* Fri Dec 04 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.46.0-1
- The screens (--team, --manage-team, --journals, --team-journal,
  --manage-cron, --manage-logs, --manage-config, --bob-tui) run as
  the account behind sudo or doas; root serves them checked
  operations from a closed list.
- Fixed: the menu opened the scheduled audits without their perimeter;
  a notepad repair was not checked against it; a report deleted by
  the ceiling lost its journal line; a changed documentation file
  went unsaid on rpm hosts.
- --fix --apply -y says what it gives up before the first command and
  marks each command it runs in the journal of fixes.
- The team's group can have another name than bob.
- --manage-team and --manage-config offer r (relaunch with root),
  which asks first; x runs the team group's commands through your
  own sudo or doas, after a confirmation.

* Mon Nov 30 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.45.1-1
- Journals: they can be written again once a team and its group are
  made on a host that already had some (append-only files refuse a
  change of group); a refused write no longer keeps their lock.
- Security, BREAKING on the hosts it concerns: an account's primary
  group named bob is no longer taken for the team's; the first audit
  run as root takes the team's reports and journals back from it.
- Where only busybox's account tools are there (Alpine), the group and
  account commands shown are busybox's.
- --manage-team: the member list follows the selection, and what it
  says of the group is no longer cut.

* Mon Nov 30 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.45.0-1
- BREAKING (root): with an account behind sudo or doas, root no longer
  runs the audit: it keeps the collection, by name, from a closed
  list, and a few checked operations; the audit, the score, the
  reports and the history run as that account; the commands of
  --fix --apply go through that person's own sudo or doas.
- BREAKING (teams): with the group bob, a team's reports and journals
  belong to it; a member whose sudo or doas rules do not grant every
  command is refused outside their perimeter.
- The team: up to three masters, a handover, mail to the masters, notepads
  with POSIX ACLs, the journals' oldest archives deleted.
- bob --manage-config: the configuration files of SSH, Bash, APT and
  Samba, each edit checked by the tool before it is written, copies kept.
- The menu of every wizard reordered, F2-F6 following it; help (h) on
  every wizard screen; a test message (e) wherever BOB mails.
- rpm hosts: --exhaustive counts the packaged files whose content rpm -V
  does not check against a digest.

* Sat Nov 28 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.44.0-1
- BREAKING (plugins): under sudo or doas, a plugin from the calling
  user's checks.d runs with that user's uid and groups, no longer
  root's; root no longer follows a symbolic link to read a plugin.
  BREAKING (score certainty): an unreadable UFW log or ~/.ssh is
  reported unread, no longer treated as absent. F2-F5 and --bob-tui
  link the wizards; journals archived past a size ceiling, never cut.

* Tue Nov 24 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.43.0-1
- Team perimeters (--team, --manage-team): a confirmation and
  accountability mechanism, not access control. Chained local journals
  of listed operations (cron, admin), shown by --manage-logs and
  --journals. --log-max-size: a retention threshold for the reports.
  --exhaustive names packaged files with no recorded digest. Screens
  brought to written conventions. No score or exit code change without
  a team declaration.

* Sun Nov 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.42.0-1
- BREAKING (score certainty, --target): without debsums, package
  integrity is read through dpkg --verify; the score stops being a
  ceiling there and --target can pass. Orphan ufw delete commands
  rebuilt from the whole rule; RSA host-key regeneration keeps the old
  pair and runs sshd -t; high UDP ports said as not judged; the host's
  own CIS benchmark; texts brought back to what BOB measures.

* Sun Nov 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.41.0-1
- Minor, not BREAKING. Directories BOB creates in a user's home are the
  user's; a Match setting an earlier block may override carries what
  sshd -T -C says (always counted); CIS Ubuntu 26.04 4.1.3 cited;
  --history says when partial runs draw no trend.

* Sat Nov 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.40.0-1
- Minor, not BREAKING; one new option, --fix-journal. Every command
  --fix --apply launches is written to /var/log/bob/fixes.journal
  (root:adm 0640, chattr +a), chained and witnessed in the system log; a
  falsification is shown with what the system log recorded. --manage-logs
  opens on two choices; the preview shows the score's computation (b);
  each key in a cap; CIS Ubuntu 26.04 cross-cited (Level 1).

* Fri Nov 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.39.0-1
- Minor, not BREAKING; the wizards' interactions change. --manage-logs:
  notes on a report in a root-owned journal recording each author, with
  chained digests that show a change made outside BOB; comparison and
  history in the preview. One way to confirm a deletion, keys exactly as
  announced, one rule for lists of numbers; directories read in order.

* Tue Nov 17 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.38.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change.
  Security: a rootless container's configuration file inspected with
  O_PATH before root opens it for reading; sshd Match blocks an earlier
  block covers left out, an Include inside a Match block followed; Linux
  Mint automatic updates counted; ufw read back after BOB enables it.

* Mon Nov 16 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.37.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change.
  ufw left disabled read as disabled; ufw enable fix forced; sshd Match
  blocks weighed, Match all a block; k3s agent kubelet asked and its API
  server named; Timeshift BTRFS snapshots listed; Leap 15 kernels read
  from /boot; rootless Docker containers named; a clamd that refuses
  SHUTDOWN costs no point.

* Sun Nov 15 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.36.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change.
  Rootless containers examined from their OCI configuration; a stopped
  dockerd with no root shim not asked; IPv6 forwarding read; LXD/Incus
  routing and the incus-admin group; libvirt read in both backends;
  smb.conf synonyms and [global] defaults; kubeadm kubelet and API server
  read; rpm kernels by what provides kernel; AllowTcpForwarding default
  an INFO.

* Sat Nov 14 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.35.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change.
  The docker group costs two points only with a root listener on its
  socket; a socket-activated dockerd is not asked; libvirt's iptables or
  nftables rules read (NAT an INFO, routed a warning); the lxd group
  counted, the same power once per host, decided after the profile and
  --ignore; rootless dockerd and containerd said; a pending reboot
  (reboot-required, newer rpm kernel) said; the panorama names each
  service's reach.

* Fri Nov 13 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.34.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change.
  DisableForwarding read; docker group members cost two points while the
  system Docker socket listens (dormant said, unreadable an upper bound,
  never removed unattended); ICMP rules, neighbour discovery and IPv6 NAT in
  the port verdicts; fail2ban bans per jail; WireGuard-only routing with no
  IPv4 datagram forwarded said; container, AppArmor and kexec texts.

* Thu Nov 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.33.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change. A DSA
  host key costs a point only when sshd serves it; FORWARD rules beside an
  active UFW judged per interface (a missing, unattributable interface or a
  stopped MicroK8s' rule costs a point); IPv6-only nftables rules no longer
  blind the IPv4 port verdict; Docker and Podman both examined, unreachable
  runtimes and rootless containers said (upper bound); workstation keeps
  its backup and auditd warnings; a stale Timeshift counts as installed;
  normal-mode arrow keys read as one key.

* Thu Nov 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.32.0-1
- Minor, BREAKING for scores; no JSON-schema or CSV-column change, two JSON
  fields change meaning (docker_present, wireguard_present). Kubernetes
  certificates verified with the distribution's authority before any HTTP
  request; ports nothing listens on no longer scored as exposed; Docker and
  WireGuard count as routing only while dockerd runs or an interface exists;
  send_redirects free where nothing forwards; an RSA host key below 2048
  bits that sshd serves costs one point; legacy IPv6 tables in the IPv6 port
  verdict (display only); five findings say what they measured; the
  --manage-logs preview moves between reports with the arrow keys.

* Wed Nov 11 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.31.4-1
- Patch, BREAKING for scores through a new registry entry (Samba NetBIOS,
  137/udp and 138/udp) and Samba's state read from smbd alone; Timeshift
  active on an enabled schedule and, when readable, at least one snapshot;
  send_redirects names the interfaces that forward; the libvirt check lists
  the ruleset (nft, iptables -S); texts held to what was measured (pam_unix,
  UFW log verdict, authorized_keys, AppArmor complain).

* Tue Nov 10 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.31.3-1
- Patch, BREAKING for scores and for the meaning of one JSON field
  (firewall_drivers.libvirt_present): a k3s server's API server and pods are
  read (its own containerd, not Docker's); a stopped MicroK8s no longer stands
  for a running cluster; a UFW rule limited to an interface no network client
  can arrive on no longer opens a service; libvirt counts as routing only
  while one of its networks routes.

* Mon Nov 09 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.31.2-1
- Patch, BREAKING for scores: at UFW's default allow, the ports and IPv6
  sections no longer read a port as covered when its own rules admit it from
  some sources only or refuse it only in part, with no Anywhere rule; an open
  service names the sources its rules admit it from and says when other
  clients reach it too; its text no longer says no rule refuses the port
  when one refuses another source.

* Sun Nov 08 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.31.1-1
- Patch, BREAKING for scores: bridge ports and bond slaves are no longer
  weighed by their own sysctls; usb_storage has its own finding (no
  deduction on a desktop or workstation); behind an IPv4 NAT with a public
  IPv6 address, an IPv6 listener the host leaves reachable makes the score
  a ceiling; the redirect fixes persist each named interface; interfaces
  whose name holds a dot are read and fixed; the RSA host-key text.

* Sat Nov 07 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.31.0-1
- Minor, BREAKING for scores: the per-port verdict follows a destination
  NAT and weighs the IPv4 legacy tables; anonymous Kubernetes probes only
  after checking the processes holding the socket; redirect, source-route
  and martian-logging sysctls read per interface; UFW rules read as UFW
  applies them (rules naming no port, first match, source, family, default
  policy); a hung SUID scan, container runtime or fwupd leaves the score a
  ceiling.

* Mon Nov 02 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.30.0-1
- Minor, BREAKING for scores: the per-port verdict reads destinations,
  named sets, verdict maps, input interfaces and the chains before and on
  the input hook; a ruleset read in part and a silent firewalld are no
  longer reported as having no firewall; route_localnet read; sudo
  patterns, netgroups and host names resolved; samba's --fix reaches the
  included files; --history keeps whether a score is a ceiling.

* Sun Nov 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.29.0-1
- Minor, BREAKING for scores: the firewall posture reads the refusals
  outside filter's INPUT and names a chain at policy drop; sudo env_keep
  and env_reset read in their scope, aliases resolved, an unresolved
  scope said; a Kubernetes API server not read and an smb.conf samba
  refuses to load are said, the score a ceiling.

* Sat Oct 31 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.28.3-1
- Patch, no change to BOB itself: the release identity check waits for
  every expected file on PyPI and refuses a file the build did not make;
  actions/checkout 7.0.1, actions/setup-python 7.1.0 and
  docker/setup-qemu-action 4.4.0, pinned by commit.
* Sat Oct 31 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.28.2-1
- Patch, no change to BOB itself: the CI/CD audited end to end. A
  publication waits for green CI on the tagged commit; the PyPI upload
  container pinned by digest; the release made by gh, its files checked
  against PyPI; every build pinned by hash; CI on supported releases only.
* Fri Oct 30 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.28.1-1
- Patch, no score change: --manage-logs says each log directory's report
  count, their total size and the directory's creation date (statx; unknown
  where the filesystem records none), and "unreadable" instead of "empty";
  the publication's isolated build backend (setuptools) pinned by hash.
* Thu Oct 29 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.28.0-1
- Minor, BREAKING for scores: MicroK8s API server authorisation,
  anonymous reads, broad cluster-admin bindings, an open runtime socket;
  each IPv4 listener weighed under a raw accept-with-refusals ruleset;
  marks from jumped-to chains; FORWARD read as INPUT; IPv6 with UFW
  stopped; sudo Defaults scopes; login.defs and smb.conf read as their
  tools do; runs compared over the sections both read.
* Sun Oct 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.27.0-1
- Minor, BREAKING for scores: rotated UFW logs read, a window partly read
  a ceiling; port scans; NOPASSWD and doas rules that are root anyway
  (-2); an accept policy with refusing rules not established (IPv4,
  IPv6); IPv6 behind IPV6=no read through the chains; native nftables
  marks; a world-writable directory in root's PATH (-2); a pinned
  publish chain (actions, CI tools, tag = version).
* Fri Oct 23 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.26.1-1
- Patch, no score change: the IPv6 INPUT chain followed into its user
  chains; the ports OK says IPv4 when IPv6 is not established; the UFW log
  section says rotated files are not read; a dominant local source described
  by its ports; an unreadable --history said so and handed back; exhaustive
  and normal runs compared on what both read; the data beside an unencrypted
  root named; public IP, SSH and orphan-rule wording.
* Tue Oct 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.26.0-1
- Minor, BREAKING (scores): no active firewall caps Firewall & Network at
  3/10; raw iptables rules judged as bypassing UFW only beside an active UFW
  and only when they can let a new connection in; an unqueryable firewalld
  is not "no firewall"; no UFW findings without UFW; awall named; Docker's
  nftables backend read; fail2ban without a journal credited on its count
  or shown blind, with caveats; --install-cron into BusyBox root's crontab.
* Sun Oct 18 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.25.1-1
- Patch, no score change: doas and DOAS_USER honoured in texts and per-user
  files; --install-cron refused without /etc/cron.d; AppArmor profiles
  started under OpenRC; a stopped firewalld started without reinstalling it;
  Docker texts beside firewalld; Python 3.10 deprecated.
* Fri Oct 16 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.25.0-1
- Minor, BREAKING (scores): a Kubernetes node audited, the kubelet asked per
  verb (measured on MicroK8s 1.35.6); encryption checked beyond the root
  filesystem; firewalld, CUPS, Docker user-namespace remapping, chrony and doas
  fixes that run as written on the host; file capabilities judged against
  their owning package.
* Mon Oct 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.24.4-1
- Patch, BREAKING (scores): -1 for a blind fail2ban SSH jail and for auditd
  rules that miss writes (read-only, one ABI of two, narrowing filters); +1
  where auditd coverage, a locked OpenRC auditd or an OpenRC NTP client were
  misread; +3 where a second IPv4 nftables input chain drops by default.
- Fixes: turning a firewall on keeps sshd's ports (ufw, every active
  firewalld zone, raw rules appended after existing ones), no command when
  they cannot be read; sysctl fixes persist where they win at boot;
  clamd/auditd/fail2ban/apparmor/NTP fixes name the shipped unit.
- fail2ban OK needs sshd's latest message and failures in the jail's file.
- New INFO: audit rules locked; sysctl undone at boot; fail2ban source
  silent/stale/missing failures/unverified; ClamAV socket open to all; NTP
  sync unverifiable.
- Field-validated on Raspberry Pi Zero W, Mint 22.3, Fedora 44, Alpine 3.24,
  a Fedora 43 VM and containers.

* Fri Oct 09 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.24.3-1
- Patch, BREAKING (scores): firewalld host +/-3 (false OKs and false alerts
  corrected); up to -2 on a UFW IPV6=no host with other IPv6 INPUT rules.
- firewalld judged by interface zones (NIC-backed), whole-family sources
  (prefixes added up, ingress-priority), policies into HOST in firewalld's
  order, catch-all rich rules by selector, per address family.
- Fix undoes every cause in turn with ssh kept first; unread zones/policies
  are a visibility limit, not a pass; narrower source zones shown as INFO.
- IPv6 "blocked" only for the ufw-init chain; otherwise "not shown".
- Field-validated on real Fedora 44 and Linux Mint 22.3.

* Fri Oct 09 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.24.2-1
- Patch, BREAKING (scores): -3 on a firewalld host whose default zone target is
  ACCEPT (false OK corrected); up to +2 on a UFW IPV6=no host with global IPv6.
- firewalld: ALERT firewall.firewalld_policy_open, SSH-safe fix; IPv6 wording
  under firewalld corrected (ACCEPT, and hosts without UFW).
- UFW IPV6=no blocks IPv6 (ufw-init DROP): listeners reported blocked, not
  exposed; BOB reads the IPv6 INPUT policy.
- French says "constat"; --check list descriptions name every backend;
  changelog coherence. Field-validated on Fedora 44 and Linux Mint 22.3.

* Mon Oct 05 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.24.1-1
- Patch: summaries read the firewall actually filtering (firewalld target, raw
  nftables/iptables default deny), also with UFW installed but inactive.
- SSH --fix for 11 directives via drop-in (or top of sshd_config), sshd -t
  before restart, BusyBox sed compatible; Samba fix commands likewise.
- APT phased/kept-back updates and systemd start-condition skips are INFO;
  FUSE mounts no longer make the world-writable sweep partial; no UFW claims
  on a host without UFW (IPv6).
- Score rises on hosts that carried one of the removed false deductions.
  Field-validated on real Debian 13, Mint 22.3, Fedora 44, Alpine 3.24.

* Sun Oct 04 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.24.0-1
- Minor, BREAKING: new checks across accounts, kernel, privileges, supply chain
  and platform; scores move on hosts they flag.
- New sections: file_capabilities, cpu_security, package_authenticity,
  crypto_policy, world_writable (--exhaustive, INFO).
- Extended: fs.protected_fifos/regular, /proc hidepid, password-hashing
  algorithm, su restriction (pam_wheel, su mode, BusyBox su), interactive homes
  and .netrc, duplicate UIDs/names, unprivileged eBPF, perf_event_paranoid,
  user namespaces.
- Fixes: LAN-bound ports in the attack surface; umbrella units judged by their
  instances; unread sections named; pending UEFI dbx not scored with Secure Boot
  off; wedged package manager queried once; SUID CIS refs 6.1.13 -> 7.1.13.
- Stress-tested on eight real machines; fourteen defects fixed before release.

* Sat Oct 03 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.23.0-1
- Minor: an opt-in --exhaustive package-integrity check, and a backend-neutral
  firewall prerequisite. No scoring/schema/CSV-order or detection change, no score
  moves on an existing host; one BREAKING item (a renamed finding key).
- --exhaustive runs the slow full-coverage checks held out of the default audit;
  package_integrity compares installed files to the package manager's recorded
  digests (debsums -c / rpm -Va / apk audit / pacman -Qkk). INFO-only, config files
  excluded, 1800 s hang-guard (process group killed on overrun); tool-missing or
  timeout reports "not verified", never a false "clean".
- BREAKING: prerequisites.ufw_missing renamed to prerequisites.firewall_missing,
  now netfilter-aware (credits a filtering nftables ruleset instead of demanding
  UFW; alerts only when nothing protects the host; distro-aware remedy). The
  finding never deducted, so no score changes.
- Docs: new DOCUMENTS/DOCTRINE.md (22 principles), CONVENTIONS.md section 9, Tier-1
  dating fix. Field-tested on six real machines, 0 regression.
* Thu Oct 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.22.1-1
- Patch: SUID wording precision, SUID-scan timeout, audit-output honesty, and
  first-run UX fixes. No scoring-formula/schema/CSV-order or detection-rule
  change; two observable outputs do change (the longer timeout can let the SUID
  audit complete under load; the IPv6 fix drops a false coverage OK).
- writable_suid message/detail/--explain (EN+FR) distinguishes SUID-root (direct
  root) from SGID / non-root SUID (privesc path to that group/user, whose impact
  depends on that group's privileges); the old "runs as owner / immediate local
  root" over-generalised SGID.
- _FIND_TIMEOUT 15->30 s: a CPU-starved host hit the 15 s ceiling ("scan
  skipped"); 30 s lets a loaded box finish (normal ~2 s; still skips honestly if
  pathologically starved).
- IPv6: "covered by UFW (v6) rules" no longer claimed when UFW IPv6 is disabled.
- UFW-log verdict "no threat detected" -> "no recognised attack pattern in the
  analysed events".
- --manage-logs on a fresh install (no log directory yet) routes to the text path
  explaining an audit creates the log directory, instead of flashing an empty
  curses screen and exiting silently.
- First-run discoverability: BOB prints a one-line --install-completion reminder
  at the end of each interactive audit until completion is installed (TTY-only,
  suppressed under --quiet). Found by a field pass + post-release review of the
  0.22.0 audit + first-run use.

* Sun Sep 27 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.22.0-1
- Minor: five new coverage checks — kernel-module blacklist (INFO, CIS 3.4),
  privileged /dev nodes (INFO), module-signature enforcement (INFO, folded into
  the kexec/lockdown check), world/group-writable set-id binaries (ALERT), and
  root PATH integrity (WARN, from login.defs ENV_SUPATH and sudoers secure_path).
  Three are INFO-only; two can deduct on an affected host.
- Field-tested in local VMs (Arch, Alpine). Explain 206->208, CIS refs 206->208,
  locale 2606->2640, filterable sections 47->50, mutations 290->295,
  tests 11119->11199.

* Sat Sep 26 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.21.3-1
- Patch: BOB reads the distribution's real config paths, not just Debian's.
  Four distro-mechanism gaps from the v0.21.2 field campaign (openSUSE Leap 16,
  Alpine 3.24), each changing output only on the affected layout:
  (1) the SSH audit was blind on the /usr/etc layout (openSUSE ships sshd_config
  under /usr/etc) and reported OpenSSH defaults, masking a real PermitRootLogin
  yes -- now falls back to /usr/etc/ssh/sshd_config; (2) doas is now audited
  (permit nopass in /etc/doas.conf, the NOPASSWD:ALL equivalent on Alpine/OpenBSD)
  -- was previously invisible; (3) a permissive SELinux is no longer misdiagnosed
  as AppArmor-off on SUSE-style kernels (setenforce 1, not apparmor=1); (4)
  login.defs and sudoers honour /usr/etc too. Each fix ships a guard + killed
  mutation. explain 205 -> 206 keys, cis_refs 205 -> 206. Scoring changes only on
  the affected layouts.
* Fri Sep 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.21.2-1
- Patch: a FIFO (or any non-regular file) at /etc/ssh/sshd_config no longer hangs
  the audit -- the ssh config probe used a raw open("rb") that blocks forever on a
  FIFO; it now stat()s first and fails closed on a non-regular file (never parsed,
  never falls back to sshd defaults). Same class as the samba FIFO fix (v0.20.1),
  found by an exhaustive Debian stress test. Guard + mutation added.
* Fri Sep 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.21.1-1
- Patch: documentation accuracy, five backfilled --explain entries (explain set
  200 -> 205 keys, completing CIS coverage), report_markdown ufw-version de-"v"
  fix, and anti-drift guards. No scoring, JSON-schema or check-behaviour change.
  Field-tested on 8 real machines (Debian, Ubuntu, Fedora, openSUSE, Alpine,
  Kali, Mint, Raspberry Pi), 0 bug.
* Wed Sep 23 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.21.0-1
- Minor: six new check sections and a SemVer versioning cleanup. SemVer: the "v"
  prefix is dropped everywhere (version display, git tags, badges, banners) —
  versions are now bare "0.21.0"; the publish workflow accepts both tagless and
  legacy "v*" tags. New checks (Wave 1): GRUB bootloader password/config perms,
  CUPS print-service network exposure, mount-hardening options (nodev/nosuid/
  noexec on /tmp, /var/tmp, /dev/shm), core-dump policy (INFO), kexec/kernel-
  lockdown state (INFO), and PAM account lockout (pam_faillock, profile-aware).
  All six are profile-aware: unknown/unreadable never reads as clean, and BOB
  does not auto-edit PAM or fstab (remediation is described).
* Mon Sep 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.5-1
- Patch: three accuracy fixes found on a real Kali desktop, each a glance line or
  finding that drifted from what the host actually is. SSH glance line: the
  at-a-glance panel built its SSH verdict from bad-severity keys only, so on a
  LAN/desktop host (PasswordAuthentication yes is INFO there) it fell through to
  "key-only, root login disabled" while password auth was enabled; it now checks
  all_keys (includes INFO) and shows a truthful line, and reworded the genuine
  key-only case's "disabled" to "restricted" (prohibit-password permits key root
  login). Empty-group NOPASSWD: Kali's %kali-trusted NOPASSWD:ALL on an empty
  group now resolves membership (secondary + primary GID) and is flagged latent,
  keeping the WARN and deduction; an unresolvable group is never claimed empty.
  Rolling-distro updates glance: "security updates: up to date" showed green with
  1335 pending; Kali (like Arch/Alpine) has no -security channel, so 0 classify as
  security. UpdatesSnapshot.security_channel_present (apt-cache policy for apt,
  False for pacman/apk) now drives an honest "no security channel to classify"
  line; a clean channel still reads up to date. Display-only, INFO.
  Guard test_v0205_kali_findings.py, three new mutations, killed. Non-breaking.
  Tests 10735 -> 10762.
* Sun Sep 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.4-1
- Patch: the microcode-currency check now names the right package on
  openSUSE/zypper. The check maps a vendor (microcode-amd / microcode-intel) to
  the package that ships it, per package manager; the zypper column was missing,
  so on a real openSUSE Leap 16 (AMD) the finding read "microcode package
  unknown / no package manager available" -- the real gate was the absent name,
  which capped the domain score at an upper bound of 8. The maps now carry
  "zypper": "ucode-amd" / "zypper": "ucode-intel", so the rpm-backed probe finds
  the installed package and the check reports it installed, score 8 firm. A
  cross-distro sweep confirmed zypper was the only gap (apt amd64-microcode, dnf
  amd-ucode-firmware field-confirmed on AMD; apk/pacman standard). Guard
  test_v0204_opensuse_microcode.py, one new mutation, killed. Non-breaking.
  firewalld visibility: the credited "zone allows ..." line was built from
  --list-services + --list-ports only, so a port opened by an accept rich rule,
  a forward-port, or a zone's sources was invisible; FirewalldStatus now reads
  --list-rich-rules / --list-forward-ports / --list-sources and allows_summary()
  folds accept rich-rule ports (5432/tcp (rich)) and forward-ports into the line,
  deny rules never shown as allowances. Display-only, no verdict change.
  Field-validated on real Fedora 44. Guard test_v0204_firewalld_rich_rules.py,
  one new mutation, killed. Tests 10709 -> 10735.
* Sun Sep 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.3-1
- Minor: the audit reads Podman and snap-packaged services, and auto-detects the
  desktop profile. Three scope gaps closed, each field-validated on real
  hardware. Podman: container hardening was Docker-only (a privileged podman
  container was invisible on real Fedora 44); DockerAuditSnapshot now scans
  docker or podman via one Docker-compatible inspect parser, names the runtime,
  and skips the Docker-only userns section for podman. Snap services: state
  detection iterated deb unit names and reported a snap service stopped (real
  Ubuntu 26.04: the Nextcloud snap served 200 while BOB said "not running"); now
  resolved via `snap services <pkg>`. Desktop profile auto-detection: the
  fallback was a hardcoded server, over-strict on graphical hosts; BOB now picks
  desktop when a display-manager is active (explicit/saved profile always wins).
  Non-breaking. containerd/CRI remains a follow-up. Tests 10676 -> 10701.
* Sat Sep 19 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.2-1
- Minor: firewalld recognition across the RPM/SUSE family, a banner naming
  every distro's firewall front-end and init manager, and seven blind spots
  from an exhaustive CLI pass on a real Fedora 44. BOB was 100% UFW-centric and
  declared a firewalld-protected host "UFW not installed / wide open"; a shared
  FirewalldStatus (firewall-cmd) is now threaded into the firewall,
  iptables/nftables, firewall-stack, ipv6, services and ports checks. Credit is
  conditional (firewalld stopped reverts to unprotected/HIGH); both polarities
  field-validated on Fedora 44. Banner now shows firewalld + init manager.
  cockpit socket-activation false negative fixed (static+inactive service on an
  active .socket). --min-level filters directly-printed meta; --watch is
  screen-silent under quiet and line-buffers when piped; --output-dir message
  localised; --lang <unsupported> now warns. Non-breaking. Tests 10603 -> 10676.
* Fri Sep 18 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.1-1
- Patch: six fixes harvested by stress-testing v0.20.0 on real hardware.
  A FIFO /etc/samba/smb.conf no longer hangs BOB forever (the samba config
  read bypassed the read_text_capped FIFO guard added in v0.14.1). Three
  ANSI-injection holes in the direct-render display closed (interface name,
  disk mountpoint/device, Deduction.reason). The uncertainty span now widens
  for a partially-blinded domain. The world-writable systemd-timer fix chmods
  every script, not the first five. A flaky timeout test hardened.
* Sun Sep 13 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.20.0-1
- BREAKING: the per-domain score keys were realigned 1:1 with the six on-screen
  groups (firewall_network, exposure_services, access_control, system_hardening,
  health_resilience, detection). The previous seven keys (ssh, samba, file_perms,
  updates, hardening, disk, firewall) are gone. A reader saw "Disk Health 10/10"
  while the disk findings scrolled under HEALTH & RESILIENCE, and the detection
  tools had a display group but no score domain; every finding is now scored in
  the box it is shown under. JSON consumers of domain_scores must update.
* Sun Sep 13 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.19.0-1
- Remediation now applies on modern Include/drop-in configs (field-tested on a
  real Raspberry Pi). The samba fixes appended the corrected directive without
  removing the offending one; samba resolves duplicates last-wins, so testparm
  still answered the bad value and the fix was a no-op. Now delete-then-insert.
- The ssh fixes edited /etc/ssh/sshd_config, but modern OpenSSH reads
  sshd_config.d/*.conf first (first-wins), so a drop-in (cloud-init's
  50-cloud-init.conf) beat the main file. The fix now writes
  00-bob-hardening.conf in the drop-in dir, which sorts first and overrides it.
* Fri Sep 11 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.18.1-1
- SSH brute-force detection was blind on OpenSSH >= 9.8: authentication is
  logged by sshd-session, and BOB read sshd only. Measured on a Raspberry Pi
  Zero W: 71 failed attempts and 29 logins in the journal, BOB answered OK.
- Raspberry Pi: trixie's cloud-init seed on the FAT boot partition held the
  sudo account's current hash and the Wi-Fi PSK; BOB said OK. Now read.
- AppArmor disabled in the kernel was reported active; the kernel now decides.
- rp_filter was read from conf/all alone; effective posture is now per interface.
- A socket-activated service was reported stopped; TriggeredBy is now read.
- Kernel reboot/cleanup ranked all flavours together (told ARMv6 to boot arm64);
  now scoped to the running kernel's flavour.
- Swap on zram was judged as disk swap (backwards advice); zram is now recognised.
- A condition-skipped unit (ConditionResult=no) was reported as a stopped service.
- An inactive .socket was listed as an orphan; an orphan must be active (listening).
- --fix applied fixes outside the --check scope; it now honours the selected sections.
- --explain list is grouped by CIS benchmark family (folder-headed vertical list).

* Wed Sep 09 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.18.0-1
- BOB reads OpenRC: every service on a host without systemd came back UNKNOWN,
  which is honest and useless on Alpine, Gentoo and Devuan. rc-service status
  exits 0 started, 3 stopped, 1 unknown; existence is settled by
  /etc/init.d/<name> so a failed probe is never read as a stopped daemon.
- CommandResult carries the exit status, because ok collapsed "exited 3" and
  "could not be started" into the same False.
- Remediation commands follow the init system: rc-service sshd restart rather
  than systemctl, and a two-verb enable.
- BREAKING: UNKNOWN becomes a real state on OpenRC hosts, so scores and
  baselines move there. Nothing changes under systemd.

* Wed Sep 02 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.5-1
- "not installed" and "nothing could ask" were indistinguishable: with no
  package manager present, the microcode check asserted a missing package and
  deducted a point for it.
- Checks can now say they could not look; the finding degrades to INFO.

* Wed Sep 02 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.4-1
- The GitHub release title was truncated mid-phrase on every release since at
  least v0.14.0: the changelog headline was cut at the first em dash, which the
  headline itself contains, leaving its opening ** unbalanced.
- The length cut used `cut -c`, byte-based in GNU coreutils, so a headline with
  em dashes was truncated short and could split a multibyte character.

* Tue Sep 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.3-1
- samba read `min protocol` only; a current smb.conf uses `server min
  protocol`, so an explicitly enabled SMB1 was reported as disabled.
- The Path.exists() EACCES trap was fenced inside bob/checks/ only: an
  unreadable ~/.config/bob ended the audit before any check ran.
- A bare binary name in the registry resolved against the working directory,
  so BOB run beside a file called mongod reported MongoDB as installed.
- auditctl reports a disabled audit subsystem on stderr while exiting 0: BOB
  said "rules unreadable" where "auditing is switched off" was the truth.
- config_key no longer selects behaviour; its documentation said otherwise,
  which is how eight services carried a config path that was never opened.
- --test-webhook and --html were missing from the manual page; a guard now
  ties every parser option to it.

* Mon Aug 31 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.2-1
- A command that could not run no longer reads as "nothing found": new
  run_result() reports stdout and exit status separately.
- Five verdicts rebuilt on it (listening ports, IPv6 listeners, established
  connections, service listening state, systemd timers).
- Three further angles: false alarms from a blinded systemctl, commands that
  exit 0 with unusable output, and unreadable config files certified as clean.
- configparser.read skips unopenable files silently: samba and profile parsing
  now raise, cron tracks unread files, journald storage is no longer inferred.
- Path.exists() re-raises EACCES: an unreadable /etc/ssh lost the whole audit.
  New path_exists() across all check call sites.
- An unwritable log directory no longer aborts the audit: the report degrades
  to a warning, the findings are still rendered.
- A non-UTF-8 config.conf no longer aborts the audit; it loads as empty.
- Scoring invariants pinned as property tests (breakdown explains the score,
  --ignore drops the deduction with the finding, profile downgrades too).
- One `ss` address grammar: an IPv6 loopback peer is no longer reported as an
  external connection on a sensitive port.
- Service port detection: `listen 127.0.0.1:8080` was audited as port 127.
  Twenty services across seven config formats now read correctly.
- PostgreSQL, WireGuard and Syncthing no longer report their default port
  without reading their config; MySQL's [client] section no longer answers.
- Eight services declared a config file the audit never opened (config_key
  "ask"): nginx on 8443 was audited as 80 and 443. Now read, all listeners.
- nginx include directories are declared; a symlinked sites-enabled entry is
  followed while its target stays inside the service config tree.
- RHEL-family config paths added: /etc/httpd, /etc/my.cnf.d, /etc/vsftpd and
  /etc/sysconfig/memcached were never read, so four services used defaults.
- Service detection asked dpkg-query alone: every service read as NOT
  INSTALLED on rpm, Arch and Alpine hosts. rpm/pacman/apk now queried.
- Redis is Valkey on Fedora and Arch, and PostgreSQL keeps postgresql.conf in
  its data directory on rpm hosts: neither port was ever read there.
- openSUSE keeps Apache's Listen in /etc/apache2/listen.conf, which no other
  family has; all five distributions are now covered.
- Certificate expiry: /etc/httpd vhosts were never scanned, and Debian's
  extensionless nginx site file was skipped by a *.conf-only glob.

* Mon Aug 31 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.1-1
- A second hunt, testing whether v0.15.0 made BOB resilient. New angles only.
- Carries the documentation pass deferred from v0.15.0.

* Mon Aug 31 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.15.0-1
- Verdict accuracy. Twenty-six defects across the checks and output writers.
- Fixes are differential-tested against the parser that owns the file:
  sshd -T, ssh -G, cvtsudoers -f json.
- One defect class dominates: patterns written against the tidy form of a
  line stopped matching once an operator added a trailing comment.
- ssh: inline comments carried into the parsed value, server and client side;
  StrictHostKeyChecking off/false and ForwardAgent/ForwardX11 true were not
  recognised as spellings OpenSSH accepts.
- firewall: a commented "Anywhere ALLOW IN Anywhere" ufw rule — every port
  from every source — produced no alert and no deduction at all.
- file_perms: "NOPASSWD: ALL # temporary" was downgraded from a 2-point
  warning to a scoreless info; backslash continuations and the numeric-uid
  user form were also missed.

* Sun Aug 30 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.14.1-1
- Correctness patch, INFO-only surface: no score or exit-code change.
- container_security: "privileged" meant "CAP_SYS_ADMIN present", so
  --cap-add SYS_ADMIN was reported as PRIVILEGED with the headline "full
  Linux capability set available" — measurably false (2149844475 vs
  2199023255551). It now means the full set, read via cap_last_cap, and a
  lone CAP_SYS_ADMIN gets its own finding stating it is not privileged.
- The planned container deduction was to be keyed on `privileged`; keying it
  on the old semantics would have punished a FUSE-scoped container as hard
  as a fully privileged one.
- Guards drive the real from_system() with bitmasks measured on podman and
  are mutation-tested; the previous tests set the field by hand.
- docs: v0.14.0 release surfaces were dated 28 Aug, it shipped on the 29th.

- Robustness batch from a local stress campaign: one failing check used to
  destroy the whole audit (runner._sec had no exception handling; exit 3 and
  zero bytes of stdout because one section could not read one file). A failing
  section is now degraded in place, reported as a <section>.unavailable INFO
  finding and listed in the new JSON field degraded_sections. Exit codes
  unchanged. Required converting 29 eager snapshot sites to lazy factories.
- UnicodeDecodeError escaped 33 "except OSError" guards (it is a ValueError):
  a latin-1 byte in /etc/passwd GECOS, or an accented comment in ignore.yml,
  killed every run. All guarded text reads now declare errors="replace".
- history: a JSON-valid non-object line raised an uncaught AttributeError and
  killed "bob --history".
- --lang accepted an absolute path, loading an arbitrary JSON as the locale
  (read as root under sudo). Shape validation added.
- Report files open O_NOFOLLOW and chown through the held descriptor.
- CSV formula injection neutralised in message/detail/fix_cmd/note.
- --profile/--check/--skip reject a following flag and an empty value.
- Second stress campaign against the first one's fixes: the fault barrier
  could be defeated from inside its own handler (rendering sat outside the
  inner try); it now records first, then renders best-effort.
- Report writes had no error handling: a full disk under "bob -d" cost the
  entire audit (exit 3, no stdout). The report now disables itself instead.
- --ignore silenced the score and JSON counts but not the terminal, because
  display renders the raw CheckResult. engine.apply now drops ignored
  findings from it; --show-ignored is unaffected.
- Terminal escape sequences in system-derived values (a cron script filename)
  reached the terminal. Finding text is sanitized in Finding.__post_init__, covering
  every output format at once.
- Unbounded reads on non-regular files: a plugin symlinked to /dev/zero was
  read until OOM (stat().st_size is 0 for a device), --diff=/dev/zero
  exhausted memory and --diff=<fifo> blocked forever. New read_text_capped()
  refuses non-regular files and caps the read.
- Ctrl-C no longer prints a Python traceback.
- Third campaign, on what the tool reports: the active audit profile appeared
  only in the terminal though it changes severities, warning_count and the
  exit code since 0.14.0. A "profile" field is now emitted in JSON (additive
  in v3) and in the Markdown/HTML headers; CSV deliberately unchanged.
- "-p NAME" silently becomes the permanent default; now documented in --help
  and both READMEs.
- Both READMEs documented "-d" as "French output" (-d is --detailed).
- Release surfaces moved to 2026-08-30.
- Full documentation pass across the corpus, including EN/FR parity.
- Tests 6703 -> 6719.
* Sat Aug 29 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.14.0-1
- BREAKING contract-fix bundle. The container/nftables "teeth" stay deferred:
  calibrating them needs a real container and a cloud instance.
- scoring: ScoreEngine carries the audit profile and applies it inside
  apply(). Only 2 of 14 engine.apply() sites used to apply it, leaving 8
  shipped desktop/workstation overrides dead and making exit 0 unreachable
  on a LAN host with Samba behind a UFW rule.
- output: colour auto-detected — no ANSI when stdout is not a terminal.
  FORCE_COLOR=1 restores the old behaviour. --help now obeys the same rule.
- help: the ambiguous "NO_COLOR=" wording replaced by explicit env entries.
- lint: B904/B905 addressed; ruff config ignores nothing.
- packaging: 8 wrong weekdays fixed across the debian and rpm changelogs.

* Fri Aug 28 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.13.4-1
- Documentation accuracy pass. Factual corrections only.
- SECURITY_FR.md "Plugin checks" was factually inverted: it claimed plugins are
  NOT sandboxed (the sandbox shipped in v0.7.0, seven minors earlier) and the
  whole threat model was missing in French. Fully translated.
- 5 working CLI flags absent from --help (--json, --json-full, --html,
  --output=FORMAT, --no-colour) are now documented.
- 29 broken/leaked markdown links fixed across the changelogs.
- SNAPSHOT.md NO_COLOR self-contradiction and BOB_DEBUG table entry corrected
  (both introduced by v0.13.3).
- README_DEV gains the four v0.13.x check modules; --english documented.
- Three anti-drift guards: link resolution, per-section EN/FR parity, CLI
  surface coverage.

* Fri Aug 28 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.13.3-1
- Hardening patch. Additive, non-BREAKING, no score change.
- logging: NullHandler on the `bob` logger stops Python's lastResort handler
  from leaking ~45 raw logger.warning lines to stderr (bypassing --quiet and
  i18n, and doubling the --profile=typo message). New BOB_DEBUG=1 opt-in.
- performance: _sec now takes a snapshot factory invoked after the
  --check/--skip/profile gate, so a filtered section costs nothing.
  --check=ssh measured 5.40s -> 2.57s; full audit unchanged.
- NO_COLOR environment variable honoured (no-color.org).
- docs: five stale counters corrected (EN+FR) + a counter-drift test guard.
- lint: correctness-only ruff gate on bob/ in CI, at zero findings.

* Sun Jun 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.13.2-1
- Same-day finding-command safety/coherence patch. Additive, non-BREAKING,
  no score change. Sub-agent semantic-coherence pass over ~144 finding commands
  (triggered by a user noticing `apt purge` under a "Verify:" label).
- docker userns_not_configured (security): suggested `tee /etc/docker/daemon.json`
  overwrote the whole file (data loss) with no warning. Now create-if-absent only
  (test -f … || { … }, no human-language text); detail (EN+FR) warns to back up
  and merge an existing file.
- kernel kernels_obsolete: destructive `apt purge` moved from cmd_type="check"
  (Verify ℹ) to "fix" (What to do →); the boots-first caution stays in detail.
- kernel kernels_update_available: invalid cmd_type="action" corrected to "fix".
- Contract guard: CheckResult.add_finding raises on cmd_type outside
  ("fix","check") — makes this label-drift class impossible.
- Tests 6504 -> 6511 (+7). 0 regression. v0.12.x remains EOL; v0.13.x the only
  supported line.
* Sun Jun 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.13.1-1
- First v0.13.x hardening patch — additive runtime-context checks. INFO-only,
  non-BREAKING, no score change. Teeth (container/nftables scoring) held for the
  planned v0.14.0 BREAKING bundle.
- Orphan / failed systemd socket units — new section socket_units. Flags a
  .socket still active while its backing .service is broken — gone
  (masked/not-found) or crashed (ActiveState=failed) — or the socket itself is
  failed; orphaned if any of several triggers is broken; a merely-inactive
  backing service is healthy; marks non-loopback binds. Empty-Triggers systemd
  internals are never flagged. INFO-only.
- Host-side cloud context — new section cloud_context, suppressed off-cloud.
  Conservative detection: a DMI-identified provider, or cloud-init corroborated
  by an on-link metadata route (a bare cloud-init homelab VM is not flagged).
  Surfaces host-visible exposure: IMDS reachable on-link (IMDSv2 reminder) and
  world-readable user-data. Strictly host-side — no cloud API/credentials.
  INFO-only.
- Robustness fixes (ddns + ssh) — a path under an unsearchable directory
  (hardened /root, user namespace) raised PermissionError on
  exists()/is_dir()/is_symlink(). In ddns it aborted the audit
  (_config_present() now degrades to "absent"); the live field test surfaced
  the same class in ssh/_snapshot.py (~/.ssh under an unsearchable home leaked
  the error string), now guarded too. Pre-existing, userns-only.
- Section count 36 -> 38. Tests 6461 -> 6504 (+43). 0 regression. v0.12.x
  remains EOL; v0.13.x the only supported line.
* Sat Jun 20 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.13.0-1
- First v0.13.x release — scope expansion: two new INFO-only hardening checks.
  First real coverage growth after the long internal-hardening cycle. Additive,
  non-BREAKING, no score change.
- Service hardening (systemd-analyze security) — new section systemd_hardening.
  Surfaces the systemd exposure score of running services (--json=short, scoped
  to running units): summary by predicate (UNSAFE/EXPOSED/OK) + least-hardened
  services + pointer to `systemd-analyze security <unit>`. No deduction by
  design (unhardened-by-default is the normal state, not a misconfig; a narrow
  admin-authored-unit deduction is deferred to signal). Field-tested live EN+FR.
- Container security posture — new section container_security, run only inside a
  container (suppressed on a host). Reads CapBnd → privileged/CAP_SYS_ADMIN
  detection, seccomp, user namespace (uid_map), writable rootfs from /proc.
  Detection via systemd-detect-virt / .dockerenv / .containerenv / cgroup.
  INFO-only (privileged-container WARN is a fast-follow). Validated against real
  kernel /proc data inside Linux user namespaces (unshare), EN+FR.
- Section count 35 -> 36. Tests 6442 -> 6461 (+19). 0 regression.
- EOL: v0.12.x is now declared EOL (latest-minor-line-only policy); v0.8.x-
  v0.11.x likewise EOL; v0.13.x is the only supported line. v0.7.x / v0.6.x
  remain EOL.
* Fri Jun 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.12.2-1
- Branch-closing hardening cleanup — whole-tool deep-audit + unexplored-angles
  sweep. No behaviour change. Audit verdict: 0 critical / 0 important. Closes
  the v0.12.x branch.
- M-1: _DOMAIN_SECTIONS held key prefixes (virt, logs) instead of the real
  runner section names (virtualization, ufw_logging). Unreachable (both
  always-on) but inaccurate; remapped via _PREFIX_TO_SECTION + a drift guard
  asserting every entry is a real runner._SECTIONS name.
- Cron name defense-in-depth: the name is slugged for the file path but written
  verbatim into the "# name:" comment of the root cron file. input() is
  line-based so NOT an exploitable injection, but control chars are now stripped
  so a name can never inject a second cron line regardless of source.
- Verified clean: _atomic, webhook (scheme+redaction+timeout), subprocess (no
  shell=True, LC_ALL=C, symlink guard), parsers (no ReDoS), i18n parity, no
  key-literal drift, profile .conf parser (extends bounded).
- Tests 6437 -> 6442 (+5). 0 regression.
* Fri Jun 12 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.12.1-1
- First v0.12.x hardening patch — domain-display completeness + a
  naive/advanced-user audit campaign. Additive and fully backwards-compatible.
- Show all 7 score domains, even inactive ones, with the precise reason
  they were not scored (never counted in the average — scores, the F1 cap
  and the v0.4.5 inversion guard are preserved). An inactive domain is
  tagged not_installed / not_assessed (<profile> profile) / not_assessed
  (--check/--skip) / no action needed. disk is NEVER wrongly "not installed".
  Surfaced in text, JSON, Markdown and HTML — all four EN+FR.
- A: --check/--skip mislabel → new "filtered" reason via _section_enabled.
- B: --profile=typo persisted the invalid name to config → only valid
  profiles are now saved.
- C: an unknown --profile is reported BEFORE the root gate (mirrors F6).
- E: added --english, --output=html, --output=json-full (--output is now a
  complete alias of --format), and case-insensitive --check/--skip/--explain
  /--output.
- ADV-1: JSON domain_scores[d] gains "active" + "reason" so a machine
  consumer can reproduce the headline and tell absent from a real 10/10.
  Additive within schema v3 — no version bump.
- ADV-G2: history.jsonl healed to 0600 on every write (legacy world-readable
  files created before I-5 stayed 0644).
- ADV-B1: per-domain breakdown added to the Markdown + HTML reports.
- Tests 6401 -> 6437 (+36). 0 regression. Bilingual live field test clean.
* Thu Jun 11 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.12.0-1
- Planned BREAKING UX bundle (F1/F2/F4/F6/F9) from the deep bilingual live
  test of v0.11.x — the five findings that could not ride a patch because
  each changes a contract, exit code, or score.
- F1 (BREAKING, score): "10/10 means a flawless audit". The headline score
  is the mean of the active domain scores; rounding that average up could
  erase a real deduction (one pending firmware update averaged to 10/10
  while the summary said "Action required"). When ANY deduction exists the
  headline is now capped at 9/10; a perfect 10 is reserved for an audit
  with nothing to fix. --breakdown shows the average -> cap as two steps.
  The JSON "score" reflects the capped value.
- F2 (presentation): the summary per-item bullet now reflects the finding's
  SEVERITY (warn / alert), matching the body. Pre-fix a WARN action item
  showed the alert symbol in the summary but the warn symbol in the body.
- F4 (BREAKING, exit code): "bob --explain <unknown-key>" now exits non-zero
  (3) instead of 0, so scripts can tell "explained" from "no such key", and
  prints a difflib "did you mean" fuzzy suggestion for typos.
- F6: --check / --skip token validation now runs BEFORE the root gate, so
  "bob --check=typo" without sudo reports the bad token instead of first
  demanding root.
- F9 (BREAKING, JSON schema v2 -> v3): the integer count keys "alerts" and
  "warnings" are renamed "alert_count" / "warning_count" for symmetry with
  "info_count". A key rename is breaking, so schema_version bumps v2 -> v3
  (the clean-cut pattern: v2 retired like v1 in v0.9.0; only the current
  major is emitted). The webhook generic payload keeps alerts/warnings (it
  has no info_count and is a separate contract).
- Test isolation: the watch score-bar tests now force monochrome output
  explicitly instead of relying on a leaked global colour state.
- Tests 6381 -> 6401 (+20). 0 regression.
* Thu Jun 11 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.11.2-1
- i18n completeness patch — closes the two remaining French-audit gaps
  found by a deep bilingual live test of v0.11.1 (F8 + F8b).
- F8: the 60 BOB-authored "Best practice — ..." reference lines in
  bob/data/cis_refs.json (entries with code:null) were English-only and
  rendered in English inside a French audit. Each now carries a French
  ref_fr translation; get_cis_ref() is locale-aware and returns it when
  the active locale is French (lazy i18n.current_lang(), no import cycle).
  The 114 CIS-coded entries keep their canonical English benchmark titles
  in every locale by design.
- F8b: two inline "# ..." comments in cmd= command suggestions
  (bob/checks/ipv6.py, bob/checks/log_rotation.py) were hardcoded English
  and leaked into French audits — the same class as the v0.11.1 disk.py
  fix, which was incomplete. Both are now locale keys
  (ipv6.cmd_comment_enable, log_rotation.cmd_comment_maxuse).
- New anti-drift guard: no check may build a cmd= literal with a hardcoded
  "  # <text>" comment (localised comments use # {_t(...)}).
- Two deep-test "findings" were verified to be NON-bugs and left as-is:
  --unignore leaving a residual ignore.yml header (deliberate operator-
  comment preservation, I-1 v0.8.1) and box-border alignment (all box
  lines are exactly 80 chars; any visual offset is emoji display-width).
- Tests 6369 -> 6381 (+12). 0 regression.

* Thu Jun 11 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.11.1-1
- Two minors from the post-v0.11.0 whole-tool deep hardening audit
  (0 critical + 0 important + 2 minor — a clean pass after 19 audits).
- M-1: bob/i18n.py::t() caught only KeyError from str.format(). A
  malformed locale template (unbalanced brace -> ValueError, positional
  {0} field -> IndexError) would propagate uncaught and crash the audit
  for that locale. Broadened t() to (KeyError, IndexError, ValueError)
  and added the IndexError/ValueError guard to try_t() (preserving its
  intentional KeyError propagation), degrading to the raw template — the
  i18n never-crash / bracketed-fallback contract. New locale linter
  TestTemplateWellFormed rejects unbalanced braces + positional fields
  at CI time so such strings never reach a release.
- M-2: --test-webhook now honors --offline. --offline is a global
  no-egress guard; the audit-time webhook path already gated on it but
  the explicit --test-webhook command did not, so
  `bob --test-webhook --offline` made a POST. Now skips cleanly (clear
  message on stderr, EXIT_OK) — the more restrictive flag wins. New
  locale key cli.test_webhook.offline_skipped (EN+FR).
- Plus three trivially-safe polish fixes from the post-v0.11.0 UX audit
  (the no-contract-change subset; F1 score model / F2 presentation / F4
  explain exit code / F6 root-gate ordering deferred to v0.12.0).
- F3: fwupd device-name parsing leaked connector junk (`?`, `??UEFI dbx:`)
  when the device tree degraded to `?` under LC_ALL=C. Now runs fwupd
  under C.UTF-8 + a parser guard rejecting non-alphanumeric-leading names.
- F5: the unknown-key explain hint wrongly said sudo; `--explain list`
  needs none. Dropped it (EN+FR).
- F7: protocol-unspecified UFW orphan rules now display `57621/tcp+udp`
  instead of a bare `57621` (consistent with proto-qualified siblings);
  the delete command keeps the bare port.
- Plus a documentation accuracy pass (DOC-A...G): --json-v1 (retired
  v0.9.0) removed from user docs; workstation profile reconciled to
  first-class + added to --help; EXPLAIN_KEYS counts -> 169/45, "43
  checks" -> 34 sections; UFW_AUDIT_SHARE -> BOB_SHARE; man dates 06-11.
  Pinned by tests/test_v0111_doc_accuracy.py (6 anti-drift guards).
- Also fixed a reverse i18n leak: five smartctl self-test command
  suggestions in bob/checks/disk.py had hardcoded French comments that
  leaked into English audits. Now locale keys disk.smart_cmd.* (EN+FR).
  Clear wrong-language bug; shipped here vs the v0.12.0-deferred F8.
- Tests 6336 -> 6369 (+33). 0 regression.

* Wed Jun 10 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.11.0-1
- BREAKING bundle: hygiene + design fix. Two BREAKING items, no F-1
  (parallel checks stay deferred indefinitely — zero user signal on perf).
- M-3 ssh ~/.ssh/config Host scope semantics: forwardx11 / forwardagent
  scoped to a non-global Host block downgrade from WARN+deduction to an
  INFO note (new keys ssh.x11.forwarding.client_scoped +
  ssh.client_forward_agent_scoped). Global scope keeps WARN+deduction.
  StrictHostKeyChecking no + UserKnownHostsFile /dev/null stay ALERT in
  any scope (MITM is not mitigated by scoping). A multi-pattern Host
  line containing a bare * (Host gitlab *) is treated as global.
  BREAKING: scoped forwarding occurrences no longer deduct.
- D-4 Rank 2-8 KILL: SUBCHECK_RENAMES_V100 reduced 14 -> 1 (kept only
  Rank 1 ssh.x11_forwarding). The 13 removed entries were inert — their
  canonical patterns were emitted by nothing; the live monolithic keys
  are covered by the exact-match ignore path. Behaviour-preserving.
- CI guard test_v0110_legacy_key_drift_guard.py: AST sweep forbidding
  production literals that reference a renamed-away key (generalises the
  v0.10.2 static guard to every historical rename).
- Posture matrix test_v0110_posture_matrix.py: exhaustive 8-cell
  UFW x iptables x domain_score matrix pinning every escalation outcome
  (the v0.10.2 masking-branch lesson).
- SNAPSHOT.md refresh v0.10.0 -> v0.10.2 + v0.11.0-in-prep.
- Pre-ship sub-agent audit (I-1 multi-pattern Host fix applied before tag).
- Tests 6268 -> 6336 (+68). 0 regression.

* Wed Jun 10 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.10.2-1
- I-1 hotfix from the post-v0.10.1 deep hardening audit.
- bob/scoring.py::set_posture_from_engine looked for the v0.7.x / v0.8.x
  legacy key iptables_nft.input_accept to flip the iptables_input_accept
  posture flag. The prefix was renamed firewall_iptables.* in v0.9.0 D-1,
  so the comparison silently stopped matching. The iptables-only posture
  escalation has been dead since v0.9.0; masked by the firewall_inactive
  branch on UFW-down hosts, but UFW-active hosts with an iptables INPUT
  ACCEPT passthrough rule regressed from HIGH to LOW.
- Fix: update the literal to the v0.9.0+ canonical key. Single source of
  truth via set_posture_from_engine covers both audit and watch paths.
- tests/test_v0102_posture_iptables_key.py: 7 regression tests pinning
  the canonical contract + 2 static guards forbidding live comparisons
  against the retired prefix outside the v0.9.2 migration shim.
- Tests 6261 → 6268 (+7). 0 regression.
- Conservative workflow: 4 audit findings, ship I-1 only. M-1/M-2/M-3
  deferred (pre-existing patterns or cosmetic).

* Wed Jun 10 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.10.1-1
- First v0.10.x hardening patch — D-4 Rank 1 ssh.x11_forwarding split
  + NEW client-side ForwardX11 detection.
- Server-side: ssh.x11_forwarding renamed to ssh.x11.forwarding.server.
- Client-side (NEW): _check_client_config detects ForwardX11 yes in
  ~/.ssh/config and emits ssh.x11.forwarding.client with full warn +
  detail + cmd remediation. Pre-v0.10.1 BOB had ZERO client-side X11
  detection.
- Back-compat: pre-v0.10.1 ignore.yml entries with ssh.x11_forwarding
  cover both new sub-keys via the v0.10.0 SUBCHECK_RENAMES_V100 shim;
  bob --explain ssh.x11_forwarding resolves to server content via
  EXPLAIN_KEY_ALIASES.
- Locale: ssh.x11.forwarding.{server,client,client_detail} +
  explain.ssh.x11.forwarding.client.{title,why,how} EN+FR.
- EXPLAIN_KEYS 168 -> 169. CIS refs: server keeps CIS:5.2.6, client
  gets Best practice ref.
- Tests 6242 -> 6261 (+19, 10 dedicated in
  test_v0101_ssh_x11_client.py). 0 regression.

* Tue Jun 09 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.10.0-1
- Preparation release opening the v0.10.x branch. Ships the D-4
  sub-check migration shim foundation + ScoreEngine ignore.yml
  back-compat wiring so v0.10.1+ patches can implement the 8 ranked
  D-4 sub-check splits + the F-1 parallel-check refactor without
  needing a second BREAKING bump.
- D-4 migration shim foundation (bob/_v100_subcheck_renames.py):
  SUBCHECK_RENAMES_V100 + matches_legacy_ignore() + ScoreEngine.apply
  wiring. Legacy v0.9.x ignore.yml entries continue to suppress
  findings via fnmatch glob match when v0.10.1+ ships the splits.
- D-4 splits Rank 1-8 + F-1 Option B parallel-check refactor
  deferred to v0.10.1+ hardening patches per the two sub-agent audit
  reports (2026-06-08) with concrete file:line citations and effort
  estimates.
- SNAPSHOT.md refresh v0.7.4 -> v0.9.2 + v0.10.0 preparation
  paragraph (three majeures of drift documented).
- Tests 6242 -> 6242 (no delta). 0 regression.

* Mon Jun 08 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.9.2-1
- Closes the two i18n / UX gaps documented in the v0.9.1 CHANGELOG as
  "deferred to v0.10.0+", both surfaced by the v0.9.0 cross-distro
  field test campaign.
- BaselineLoadError i18n: 4 new locale keys
  compare.baseline_load.{not_found, invalid_json, v1_schema, bad_shape}
  wired via bob._i18n_safe.t_or_hardcoded. FR systems now see the
  message body translated (only the "Erreur :" prefix was FR pre-v0.9.2).
- Cross-version baseline migration shim:
  bob._v090_renames.remap_finding_key remaps legacy section prefixes
  (iptables_nft.*, cron_audit.*, docker_audit.*, services_state.*,
  rules.*, firewall_stack.*, ports_analysis.*) to their canonical D-1
  counterparts at baseline load time. Kills the "same issue surfaces
  as resolved + new" diff noise on the first audit post-upgrade.
- Shared map extraction: SECTION_RENAMES_V090 extracted to
  bob/_v090_renames.py so bob/compare.py can consume it without a
  circular import. bob/runner.py keeps the legacy name as a back-compat
  re-export.
- Tests 6212 → 6242 (+30). 0 regression.

* Mon Jun 08 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.9.1-1
- Hotfix v0.9.0 F-3 message UX regression. The --json-v1 retrait error
  path called i18n.t() from inside parse_args(), but parse_args runs
  BEFORE i18n.init(), so the user saw the bracketed-fallback
  "Error: [cli.error.json_v1_retired]" instead of the actionable
  message. Reproduced cross-distro on Mint desktop / Debian / Kali /
  Mint server (FR) / Ubuntu (FR) during the v0.9.0 field test campaign.
- Fix: inline a plain English string in the CLIError raise. Matches
  the convention used by every other CLIError in bob/cli.py. Removes
  the unused locale keys cli.error.json_v1_retired (EN + FR).
- Regression guards in tests/test_v091_cli_i18n_safety.py: AST scan
  blocks i18n.t() inside parse_args(), direct guard pins actionable
  message content.
- Tests 6210 → 6212 (+2 guards). 0 regression.
- v0.9.0 NOT yanked — F-3 only affects --json-v1 users (legacy v0.6.x
  JSON consumers); the golden audit path is unaffected.

* Sun Jun 07 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.9.0-1
- First v0.9.x release — BREAKING bundle that closes the v0.7.0 → v0.8.x
  deferred architectural cleanup.
- D-1 BREAKING: 7 section renames with hard migration error path
  (cron_audit→cron, docker_audit→docker_hardening,
  services_state→services_health, ports_analysis→ports,
  rules→firewall_rules, iptables_nft→firewall_iptables,
  firewall_stack→firewall_drivers). Finding key prefixes, locales,
  EXPLAIN_KEYS, CIS refs, profile overrides, bash completion + tests
  migrated.
- F-3 BREAKING: --json-v1 retired. v2 schema is the only supported
  format; the legacy v0.6.x v1 layout + _build_v1 / SCHEMA_V1_* are
  deleted.
- TD-1 BREAKING: BOB_SANDBOX_LEGACY=1 trap door retired (announced for
  retrait in v0.7.0 + v0.8.0). Plugins always execute in the spawn'd
  subprocess sandbox.
- D-3 cleanup: EXPLAIN_KEY_ALIASES retired (drift resolved at source).
- D-2 internal: _ALL_SECTIONS + _ALWAYS_ON_SECTIONS fused into
  _SECTIONS tuple with always_on flag; back-compat derived views kept.
- F-2 NEW: --diff [PATH] cross-machine + historical compare. Baseline
  now records hostname; cross-machine compare emits a friendly notice.
- Bug fix: bash completion bug3 cur="=" case (bob --check=<TAB><TAB>
  without sudo) resolved alongside the v0.8.2 sudo-dispatcher fix.
- Tests 6246 → 6210 (net -36: -53 v1 baseline + deprecation tests
  retired, +17 F-2 tests).

* Sat Jun 06 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.8.4-1
- Final v0.8.x release before the v0.9.0 BREAKING bundle.
- Cleanup: remove dead is_unit_enabled() helper (added v0.5.0 for API
  symmetry, zero consumer in 7 months — confirmed dead via grep).
- New DOCUMENTS/TUTORIAL{,_FR}.md getting-started guide (269 lines × 2
  locales, end-to-end first-time-user walkthrough). Linked from
  README{,_FR}.md "See also".
- Closes the v0.5.0 release-monitoring list (both entries decided).
- Closes the compare-breakdown-diff feature roadmap (zero user signal
  across 5 majeures since v0.3.0).
- Tests 6246 → 6246 (no delta). 0 regression.
- Next: v0.9.0 BREAKING bundle (D-1+D-2+D-4 + BOB_SANDBOX_LEGACY retrait
  + parallel checks + --diff baseline.json cross-machine).
- v0.7.x remains EOL since v0.8.1; v0.6.x remains EOL since v0.7.2.

* Sat Jun 06 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.8.3-1
- HOTFIX: v0.8.2 audit path crashed with UnboundLocalError on every
  non --test-webhook invocation. Root cause: the v0.8.2 --test-webhook
  handler did `from bob.config import UserConfig` inside main(), which
  shadowed the module-level binding for the entire function. Line 298
  (audit path) raised `UnboundLocalError: cannot access local variable
  'UserConfig'` on every regular `bob` invocation. Same shadowing
  pattern existed for `os` and `traceback` inside the top-level except
  handler.
- Fix: removed the redundant local imports of UserConfig + os; promoted
  `traceback` to a module-scope import.
- Regression guard: tests/test_v083_main_scope_guard.py (2 tests)
  statically asserts main() does not shadow any name imported at module
  scope.
- v0.8.2 broken on PyPI; users should upgrade to v0.8.3 immediately.
- Tests 6244 → 6246 (+2 guard). 0 regression.

* Sat Jun 06 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.8.2-1
- Conservative-bundle patch — 6 user-facing + DX items, no BREAKING.
- Bash completion v0.8.2 (sync _SECTIONS + _EXPLAIN_KEYS + add
  --unignore=KEY / --ignore=KEY / --explain KEY completions + 21
  sync-guard + functional tests).
- i18n consolidation: bob/_i18n_safe.py module exposes
  make_fallback_t(labels) + t_or_hardcoded(key, fallback). Replaces 4
  hand-rolled _fallback_t bodies + 1 _t_or_hardcoded across
  config/webhook/markdown_output/html_output/__main__. Single source of
  truth, consistent format-or-keep-template semantics.
- --test-webhook smoke command: POST a tagged minimal payload to the
  configured webhook URL and exit. Reuses every URL-validation guard
  from send_webhook. 4 new locale keys EN+FR.
- --check=list section descriptions: 44 sections × 2 langues = 88
  one-line technical descriptions sourced from
  sections.descriptions.<name>.
- D-3 EXPLAIN_KEY_ALIASES deprecation warning: one-shot logger.warning
  on alias resolution pointing at the canonical name + v0.9.0 retrait
  timeline. Logger-only so machine-readable outputs aren't polluted.
- scripts/lint_locales.py: dev tool catching strict EN/FR key parity,
  placeholder-set parity, trailing-whitespace contract (I-2 pass 7),
  empty/long value sanity.
- Tests: 6198 → 6244 (+46 net). 0 regression. v0.6.x and v0.7.x
  remain EOL.

* Fri Jun 05 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.8.1-1
- Minor maintenance + deep-hardening audit cycle. Closes 26 gap
  tiers across 3 sub-agent audit passes (passes 6-8) + an initial
  drift / framing / silent-feature-gap sweep (T6/T10/T11/T26/T27/
  T31/T32/T39/T57/T60/T74 + workstation alias retrait).
- T6 — profile severity coverage audit (desktop +24 overrides,
  workstation +28 overrides, 30% coverage of actionable warn/alert
  keys). T10 — i18n exceptions in webhook/config/__main__ (14 new
  locale keys EN+FR + fallback dict pattern from v0.7.2 M-4).
- **workstation alias retrait — BREAKING.** The v0.1.0 alias that
  silently redirected `bob -p workstation` to the desktop profile
  has been retired so workstation.conf is now a first-class
  business-context profile (backup / auditd / mac_policy at WARN
  while relaxing personal-use ergonomics). Users on the alias see
  different severity output for those 3 finding families. Migration:
  drop a copy of desktop.conf at ~/.config/bob/profiles/
  workstation.conf to restore v0.8.0 semantics.
- T11 — Finding.detail field parity across CSV + JSON v1/v2
  (additive, no schema break). T26 — explain dispatch for
  services.exposed.<id> via existing service_risk.* locale content
  (38 services auto-explainable, zero per-service maintenance).
  T27 — webhook payload detail + note parity (generic + Slack).
  T31/T37 — nature backfill on 90 warn/alert sites so
  `bob --fix --apply` actually picks up the actionable findings
  (filtered by f.nature == "action"). T32 — profile typo validation
  with logger.warning on unknown override keys. T39 — orphan
  service_risk.ollama_llm_server cleanup. T57 — --unignore CLI
  path + remove_ignore_key helper + 2 locale keys. T60 —
  _t_or_hardcoded helper wires cli.error.* prefixes through main()
  catch-all. T74 — webhook URL credential redaction
  (redact_url_credentials strips user:pass@ before display).
- Audit pass 6 (5 findings shipped). I-1 ignore.yml comment
  preservation in remove_ignore_key. M-1 T32 regex accepts digit-
  containing keys + file_perms.* permissive prefix. M-2 services.
  exposure canonical Exposure-enum set + bogus svc_id rejection.
  M-3 service_label_to_subkey transform consolidated in registry.py
  (single source of truth across explain.py + 2 display.py sites).
  M-4 --unignore documented in man/bob.1 + mutual-exclusion guard
  with --ignore.
- Audit pass 7 (3 findings shipped). I-1 remove_ignore_key regex
  match loader grammar (multi-space, tab now removable). I-2 FR
  colon typography drift on T10/T60 error prefixes — colon-space
  now embedded in locale values (FR "Erreur : ", EN "Error: ") so
  no more double-colon mixed style. M-1 man/bob.1 --show-ignored
  description rewrite to match actual behaviour.
- Audit pass 8 (5 findings shipped). I-1 _KEY_LINE_RE unified — drop
  \s*$ anchor so loader sees inline-commented entries; pass 7 sibling
  regex was dead code masked by defensive load_ignore_keys guard.
  I-2 runner.py 3 hardcoded Warning: prefix sites i18n'd via
  cli.error.warning_prefix + cli.runner.* (6 new locale keys EN+FR).
  M-1 --webhook-secret phantom removed from _VALUE_TAKING_OPTS.
  M-2 _ufw_inactive variants narrowed to (no_rule, loopback_no_rule).
  M-3 t() trailing-whitespace contract test pin (defends I-2 pass 7
  against future locale-normaliser scripts).
- Plus: tests/conftest.py autouse `_ensure_i18n_initialised_for_tests`
  mirrors production invariant (i18n.init before runner.py) in test
  environment, with opt-out for test_i18n.py.
- Tests: 5521 → **6198** (+677 net). 0 regression. ~190 dedicated
  v0.8.1 tests across test_t10_exception_i18n / test_t11_t26_v081 /
  test_t27_t31_t32_v081 / test_t39_t57_t60_v081 / test_t74_v081 /
  test_v081_audit_fixes / test_v081_audit_pass7 / test_v081_audit_pass8.
  v0.6.x remains EOL. Upgrade: `pipx upgrade bodyguard-of-bits`.

* Thu Jun 04 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.8.0-1
- Minor major — drift batch + framing actions + silent-feature-gap
  audit pass. Closes the v0.7.x cycle (4 hardening patches
  v0.7.1-v0.7.4) and opens v0.8.x.
- Drift batch (11 items, anti-drift). CHANGELOG_FR + CHANGELOG_FULL_FR
  backfill of v0.7.0-v0.7.4 (5 entries previously missing). Man pages
  ".TH" lines bumped (bob.1 / bob.conf.5 / bob-profile.5) to current
  version + date. README_TECH{,_FR}.md shields.io version badge
  bumped (was stuck at v0.7.4). debian/changelog backfilled with all
  v0.7.x entries + v0.6.x history. RPM %changelog mirrors. TESTING.md
  per-version table backfilled. README.md + README_FR.md Install
  section synced with the 4-substep README_TECH.md flow (Prereq /
  Install / Enable sudo + bash completion / Uninstall) — was diverging
  since v0.4.x.
- Framing actions (anti-sur-claim). A1: summary box "Hypotheses:
  profile=X | context=Y | posture=Z" header line (display.py) — pure
  UI, conditioned score visible alongside the verdict. A2: new "What
  BOB is / is NOT" section in README{,_FR} + SECURITY{,_FR} — BOB
  audits configuration hardening, is NOT a threat-modeling engine
  / active reachability scanner. Both shipped per
  project-audit-framing-actions Tier 1 recommendation.
- Silent feature-gap audit (8 tiers, post-drift sweep). Tier 1
  (+51 explain entries for previously-uncovered WARN/ALERT findings —
  ouvre 15 new EXPLAIN prefixes; baseline 117 keys / 30 prefixes →
  168 keys / 45 prefixes). Tier 1bis (+8 SSH directives gain
  cmd_template field; PermitEmptyPasswords / X11Forwarding /
  IgnoreRhosts / HostbasedAuthentication / PermitUserEnvironment /
  StrictModes / AllowTcpForwarding / PubkeyAuthentication now suggest
  cmd= via bob --fix --apply instead of "manual fix required").
  Tier 2 (services.json 32 → 38: Tailscale / Caddy / AdGuard Home /
  Vaultwarden / Ollama / Authelia). Tier 3
  (warn_with_deduction backfill: services.state.installed_inactive_critical
  +1pt, services.state.active_disabled +1pt, firewall.policy_unknown
  +2pts, virt.snap_network capped 2pts cumulative). Tier 4
  (5 service_risk locales backfill: SMTP / NFS / Jenkins / OpenVPN /
  Squid — IDs in services.json but zero service_risk.{level,exposure,
  threat} entries). Tier 7 (profiles/{desktop,workstation}.conf
  rename hardening.auto_updates_missing → updates.unattended_not_configured
  — pre-fix the override didn't match the actually-emitted key).
  Tier 9 (Markdown + HTML format parity for Finding.detail and
  Finding.note — were terminal+JSON+text only, missing from
  Markdown/HTML).
- New test guards (4 files). test_runner.py (smoke on _sec()
  orchestrator). test_explain_coverage.py (each actionable key has
  an explain entry). test_fix_coverage.py (each actionable finding
  has cmd= OR is in _MANUAL_BY_DESIGN whitelist with inline rationale
  OR _HELPER_DISPATCH_SITES for non-literal keys). 5th CI guard
  test_doc_version_consistency.py (man + shields + debian top + rpm
  Version + 4 CHANGELOG top entries vs pyproject.toml).
- Orphan __version__ "1.14.0" removed from bob/checks/__init__.py
  (copy-paste from v0.1.0, unused). BOB_DEBUG env var documented in
  SECURITY.md trap-door inventory.
- Deferred to v0.8.1: Tier 6 (profile severity coverage audit —
  94% findings use default severity, ~20-30 keys candidates for
  profile overrides), Tier 10 (i18n 27 hardcoded English exception
  messages in webhook.py + config.py). D-1..D-4 contract
  (sections renumbering / fusion _ALL_SECTIONS+_ALWAYS_ON_SECTIONS /
  EXPLAIN_KEY_ALIASES retraits / sub-checks granulaires) remains
  open for v0.8.x continuation.
- Tests: 5521 → ~6008 (+487 net). 0 regression. Upgrade:
  `pipx upgrade bodyguard-of-bits`.
- v0.6.x remains EOL (declared in v0.7.2).

* Tue Jun 02 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.7.4-1
- Fourth v0.7.x hardening patch — second deep-audit pass after
  v0.7.3. Bundle-aggressive (6 important + 8 minor shipped,
  zero defer this cycle).
- I-1 --quiet output leaks: Docker exposed_ports,
  display_geoip_notice, display_ports_overview,
  display_log_results all printed regardless of -q. Contract
  break. All four sites now honour config.quiet.
- I-2 --explain UI labels i18n (WHY/HOW/SCORING/curses
  picker/detail headers/picker footer/list header/unknown-key
  error). 18 new explain.ui.* locale keys EN+FR.
- I-3 __main__ CLI flows i18n: --check=list / --ignore=KEY /
  --reset-baseline / --diff no-baseline. New cli.list.* /
  cli.ignore.* / cli.baseline.* + compare.no_baseline_yet.
- I-4 webhook scheme symmetry: config.py::set_webhook_url
  now case-insensitive — mirrors v0.7.3 I-5 on
  webhook.py::send_webhook. Silent persist-fail on
  `bob --webhook HTTPS://...` closed.
- I-5 services.py _PRIVATE_ADDR retired — delegates to
  sysinfo._is_private_or_loopback_ipv4/_ipv6 (restores
  v0.5.6 single-source-of-truth invariant).
- I-6 CSV `risk` aligned to JSON v1 (BREAKING wire format):
  engine.effective_level → engine.level (score-only). Migrate
  to JSON v2 posture_escalation.score_level for the
  posture-escalated value.
- M-1 recurrence.py dead .tmp cleanup removed (random tmp
  names since v0.7.2 M-7).
- M-2 CLI value-missing UX: `bob -l` → "-l requires a value"
  instead of "Unknown option". New _VALUE_TAKING_OPTS
  frozenset. -e/--explain and --watch intentionally absent
  (no-arg forms documented).
- M-3 cron wrapper PYTHONPATH trailing-colon footgun:
  `path${PYTHONPATH:+:$PYTHONPATH}` instead of
  `path:"$PYTHONPATH"`.
- M-4 _sandbox.py + plugin_checks.py: 9 WARN paths gain
  stable key="plugin.sandbox.<reason>" + optional i18n via
  threaded t. 9 new plugin.sandbox.* locale keys.
- M-5 report.py::write_header accepts labels= dict (v0.7.3
  M-5 pattern). 4 new banner.* keys.
- M-6 fixes.py "(unsafe shell syntax in command)" → new
  fixes.skipped_unsafe_shell key.
- M-7 json_output uses engine.domain_scores cache instead
  of re-running compute_domain_scores().
- M-8 set_posture_from_engine rejects bool subclass-of-int
  (isinstance(True, int) is True).
- Tests: 5502 → 5521 (+19 net), 0 regression.
- v0.6.x remains EOL (declared in v0.7.2).

* Tue Jun 02 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.7.3-1
- Third v0.7.x hardening patch — full deep-audit pass
  (sub-agent + 14 fixes + 5 justified skips).
- I-1 FR locale "finding" → "découverte".
- I-2 completion.py SUDO_USER not validated (KeyError on
  malformed value). Guarded via regex + try/except.
- I-3 CSV column `section` → `nature` (BREAKING wire format).
- I-4 manage_logs.py 3 bare input() → safe_input() (lines
  365/388 migrated; 104 kept for readline integration).
- I-5 webhook URL scheme case-insensitive (RFC 3986).
- I-6 markdown/html level guard idiom convergence.
- M-2 --lang VALUE space-separated form accepted.
- M-3 `bob -e ""` empty key rejected at parse.
- M-4 argv hardening on -w / --ignore / --output-dir.
- M-5 report.py field labels i18n (OK/Warning/Alert/Score/
  Risk/Context). New report.field_* keys.
- M-6 _inline_format double-escape URL chars fix.
- M-10 set_posture_from_engine helper extract.
- M-11 send_html_email CRLF stripping defensive.
- M-12 html_output risk label translated (FR badges).
- Tests: 5490 → 5502 (+12 net), 0 regression.

* Mon Jun 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.7.2-1
- Second v0.7.x hardening patch — closes the 6 minors
  deferred by v0.7.1 + formalises v0.6.x EOL.
- M-4 i18n extraction on Markdown / HTML exports (24+22 new
  locale keys with t=None English fallback).
- M-6 sysinfo accepts IPv6 public IP (ipaddress.ip_address()
  replaces IPv4-only regex).
- M-7 _atomic.py tmp-file collision under concurrent writers
  (tempfile.mkstemp).
- M-8 SCHEMA_*_KEYS wired as enforced invariants.
- M-9 --json-full --json-v1 help text.
- M-10 display.py posture-detection paths deduped
  (_compute_posture_annotation helper).
- v0.6.x officially declared EOL in SECURITY.md +
  SECURITY_FR.md.
- Tests: 5479 → 5490 (+11 net), 0 regression.

* Mon Jun 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.7.1-1
- First v0.7.x hardening patch — same-day follow-up to
  v0.7.0 final. 4 important + 3 minor shipped.
- I-1 watch-mode contract drift: bob --watch created a fresh
  ScoreEngine() per iteration but never called set_posture()
  and never set ignore_keys.
- I-2 MarkdownReport.write_summary signature drift
  (posture_annotation kwarg added to Protocol + impl).
- I-3 JSON v1 `risk` field wire-format break — v0.7.0
  silently shifted from engine.level to
  engine.effective_level. Reverted to preserve v0.6.x
  layout contract.
- I-5 webhook plaintext URL accepted — http:// now rejected
  by default; opt-out via BOB_WEBHOOK_ALLOW_INSECURE=1.
- M-1 unused `from typing import Any` removed.
- M-2 _atomic.py: explicit fsync(fd) before close +
  fsync(dir_fd) after rename.
- M-5 --ignore=KEY validates against canonical EXPLAIN_KEYS
  pattern before write.
- Tests: 5466 → 5479 (+13 net), 0 regression.

* Mon Jun 01 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.7.0-1
- Major bump — opens the v0.7.x stable branch. Rolls up
  b1+b2+b3+b4 beta cycle with three thematic phases.
- Phase 1 (T1 Foundation): Python 3.14 added to CI matrix;
  new ScoreEngine.set_posture() + effective_level property +
  posture_escalation block computing
  max(score_level, posture_floor); new EXPLAIN key
  risk.escalated_posture.
- Phase 2 (T2 Schema v2): build_json_data(...,
  schema_version="2") is the new default; --json-v1 flag
  preserves v0.6.x layout exactly. EXPLAIN_KEYS baseline =
  117 keys / 30 prefixes / 100% conformance.
- Phase 3 (T3 Plugin Sandbox Runner): new bob/_sandbox.py
  (~900 LoC) — process isolation via mp spawn, 5s wall
  timeout + RLIMIT_AS=256MiB + RLIMIT_CPU=10s, import
  allowlist, restricted __builtins__, open() wrapper
  rejecting writes + denying reads on sensitive paths,
  extensive os module attribute strip (84 attrs), JSON-safe
  dict round-trip through mp.Queue. Threat model recadré
  honest in SECURITY.md — in-process Python sandboxing is
  NOT a security boundary (PEP 416 consensus); the shipped
  AppArmor profile is the real boundary.
- Four release-engineering guards added in flight:
  integration-first, smoke-after-commit, version-consistency,
  smoke-plugin-on-CI.
- 5391 → 5466 tests across the v0.7.0 cycle, 0 regression.
- Deferred to v0.8.0: D-1 sections renumbering, D-2 fusion
  _ALL_SECTIONS+_ALWAYS_ON_SECTIONS, D-3 retrait aliases
  EXPLAIN_KEYS obsolètes, D-4 sub-checks granulaires,
  removal of BOB_SANDBOX_LEGACY=1 trap door.
- v0.6.x branch officially EOL.

* Fri May 29 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.6.2-1
- CRITICAL packaging hotfix. Every wheel since v0.6.0 was
  missing bob/checks/ssh/ and bob/cron/ subpackages. Users who
  pipx-upgraded hit ModuleNotFoundError on every invocation.
- Root cause: pyproject.toml [tool.setuptools.packages.find]
  had a literal include list inherited from v0.4.x. The v0.6.0
  splits added bob.checks.ssh and bob.cron but the list was
  not updated. setuptools' find_packages() excluded both
  subpackages from the wheel.
- Fix: include = ["bob*"] glob auto-discovers every current
  and future bob.* subpackage.
- CI hardened: pip install . (non-editable) + explicit smoke
  step importing every v0.6.x-added module.
- Why undetected: unit tests + pre-ship smoke ran from the
  source tree (sys.path resolution); CI used pip install -e .
  (editable mode bypasses find_packages discovery).
- No code changes. Only pyproject.toml (1 line) and
  workflows/integration.yml (~15 lines) modified.
- 4600 tests unchanged.
- JSON contract, EXPLAIN_KEYS, wire output — all preserved.
- Upgrade: pipx upgrade bodyguard-of-bits.

* Tue May 26 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.6.1-1
- First hardening release on v0.6.x. Deep audit sub-agent
  surfaced 14 findings (0 critical + 6 important + 8 minor);
  6 important + 4 minor shipped.
- Atomic-write contract consolidation: extracted bob/_atomic.py
  as single source of truth; migrated 5 hand-rolled
  implementations + fixed 4 non-atomic sites.
- I-2 EOF contract: safe_input() wrapper + prompt_wizard()
  catches EOFError; 11 bare input() sites migrated.
- I-3: _validate_cron_field step bounds (rejects */200 for
  minute 0-59).
- I-4: shlex.quote() on 8 cmd= sites with user-controlled paths.
- I-5: history.jsonl mode 0o600 on first write.
- I-6: ignore.py atomic write via _atomic helper.
- M-2/M-3/M-6/M-8 minor fixes shipped; M-1/M-4/M-5/M-7 deferred.
- +17 regression tests in tests/test_atomic_v061.py and
  tests/test_cron.py.
- 4583 → 4600 tests.
- JSON contract, EXPLAIN_KEYS, keybindings, exit codes — all
  preserved. Wire output unchanged.
- bob/cron/_io.py::_atomic_write kept as alias for
  backwards-compat with existing test patches.

* Mon May 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.6.0-1
- Major bump opening v0.6.x branch. Two architectural splits
  (#13 + #14) deferred from v0.5.x, plus UFW_AUDIT_SHARE
  sunset honored. All contract-preserving via __init__.py
  re-exports.
- #13: bob/checks/ssh.py (1296L) → bob/checks/ssh/ package
  with 4 submodules (_directives 165L, _snapshot 198L,
  _parsers 446L, _subchecks 529L). All v0.5.x public API
  re-exported.
- #14: bob/cron.py (1204L) → bob/cron/ package with 4
  submodules (_parse 330L, _io 164L, _install 319L,
  _manage 445L). All v0.5.x public API re-exported.
- Removed legacy env var UFW_AUDIT_SHARE. Announced "REMOVED
  in v0.6.0" since v0.5.4 — honored. Only BOB_SHARE is now
  accepted by resolve_share_dir().
- Three trivial test-infrastructure updates: test_template_-
  vars_migration / test_domain_scores_mapping_complete use
  rglob instead of glob; TestApplyCronScheduleAtomic patches
  bob.cron._io._atomic_write instead of the package
  re-export.
- 4583 tests inchangés (0 added, 0 removed).
- Largest module post-split is ssh/_subchecks.py at 529L,
  well below the project's soft 1000-LoC ceiling.
- JSON contract, EXPLAIN_KEYS, keybindings, no-curses
  fallback, exit codes — all preserved.
- Closes the deferred architectural roadmap from v0.5.x.

* Mon May 25 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.8-1
- Cleanup release — clears the 5 cosmetic minors explicitly
  deferred by v0.5.7 (M-2, M-5, M-6, M-7, M-8). Closes the
  v0.5.x deep-audit campaign: 25 modules deep-audited +
  ~25 spot-checked, 0 critical findings outstanding.
- M-2: manage_logs.py cursor shift after delete now only counts
  deletions <= cursor (pre-fix shifted by total even when most
  deleted items sat after the cursor).
- M-5: schedule wizard constants promoted from local tuple
  unpack to module-level _Schedule(IntEnum) with explicit
  DAILY/WEEKDAYS/MONTHDAYS/CUSTOM names. IntEnum preserves
  `choice == _Schedule.X` semantics so wire-equivalent.
- M-6: _extract_summary_view sentinel None replaces falsy 0
  check (handles unreachable-in-practice SEP62-at-index-0).
- M-7: new _is_finding_continuation(line) helper stops 4-space
  grouping at finding markers and section delimiters
  (defends against over-greedy grouping).
- M-8: `from datetime import datetime` lifted to module-level
  in bob/cron.py and bob/tui/cron.py (3 local imports removed,
  plus 2 redundant local `import os` / `from pathlib import Path`
  dropped from _run_install_cron_plain).
- +12 regression tests (TestScheduleIntEnum,
  TestDatetimeImportLifted, TestCursorShiftAfterDelete,
  TestSummaryStartSentinel, TestIsFindingContinuation).
- 4571 → 4583 tests.
- Single-commit release. JSON contract, EXPLAIN_KEYS,
  keybindings, no-curses fallback, exit codes — all preserved.
- Wire output unchanged.
- 2 new module-level symbols: bob.tui.cron._Schedule and
  bob.manage_logs._is_finding_continuation. No removals.
- v0.6.0 reserved for #13 (ssh.py split) + #14 (cron.py split).

* Sun May 24 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.7-1
- Targeted hardening pass on curses TUI: bob/manage_logs.py
  (999 LoC) and bob/tui/cron.py (920 LoC) — the bucket
  deferred by v0.5.5 / v0.5.6 audits. 11 findings: 0 critical,
  3 important (I-1, I-2, I-3), 8 minor (3 shipped + 5 deferred
  to v0.5.8).
- I-1: _curses_readline accepted curses KEY_* keypad codes via
  chr(ch_i), inserting Greek/Unicode glyphs into TUI inputs.
  No security impact (downstream validation) but UX corrupted.
  Fix: new _is_printable_input_char(ch_i) helper bounds inputs
  to printable Latin-1 (32 <= ch_i < 256 and isprintable).
- I-2: three bare input() sites in manage_logs.py did not catch
  EOFError. Ctrl-D dumped a Python traceback. Fix: try/except
  EOFError aligning on the _rl() convention (EOF = empty).
- I-3: apply_cron_schedule() used raw os.open(O_TRUNC) + write
  instead of _atomic_write. Power-loss between truncate and
  write would silently empty the cron file. Fix: switch to
  _atomic_write(path, content, mode=0o640). Mirrors v0.5.5
  #C-1 / #I-1 — atomic-write contract now uniform across the
  codebase.
- M-1: deleted_one status flashed wrong filename under selective
  unlink failures. Now tracks first successfully-deleted name.
- M-3: dead-code elif body in _curses_edit_sub simplified.
- M-4: duplicate `from bob.cron import` consolidated.
- Deferred to v0.5.8: M-2 cursor-shift, M-5 wizard IntEnum,
  M-6 summary_start sentinel, M-7 continuation grouping,
  M-8 local datetime import.
- +11 regression tests across tests/test_cron.py and
  tests/test_manage_logs.py (TestApplyCronScheduleAtomic,
  TestIsPrintableInputChar, TestEOFErrorOnPromptPath,
  TestEOFErrorOnMoveConfirm, TestEOFErrorOnDeleteAllConfirm,
  TestDeletedOneCorrectName).
- 4560 → 4571 tests.
- Single-commit release. JSON contract, EXPLAIN_KEYS,
  keybindings, no-curses fallback, exit codes — all preserved.
- UX-visible deltas only: clean Ctrl-D exit (no traceback),
  function keys no longer leak Greek glyphs into TUI prompts.

* Sun May 24 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.6-1
- Targeted hardening pass on bob/checks/logs.py (662 LoC UFW
  log parser) — module deferred by v0.5.5 audit. 10 findings:
  0 critical, 2 important (I-1, I-2), 8 minor (M-1 to M-8).
- I-1: _PRIVATE_IP regex inconsistent with sysinfo.py (missed
  CGNAT 100.64/10 + IPv6 link-local fe80::/10 + false positives
  on fc/fd strings). Now delegates to canonical sysinfo helpers.
- I-2: year-rollover silently dropped near-realtime syslog
  events 1s ahead of wall-clock. Fix: 5-min tolerance +
  snapshot `now` once per parse.
- M-1: anchored [UFW BLOCK6?] matcher catches IPv6 variant.
- M-2: _count_available_days regex restricted to English month
  names.
- M-3: GeoIP DB path order City-before-Country across all dirs.
- M-4: geoip2_status() accepts symlinks like _geo_via_geoip2.
- M-5: _GEO_CACHE bounded at 2048 with FIFO eviction.
- M-6: binary tell()/seek() arithmetic (TextIOBase compliance).
- M-7: dropped redundant subprocess.TimeoutExpired.
- M-8: proto.upper() at parse time prevents bruteforce split.
- +15 regression tests in tests/test_logs.py (4 new classes).
- 4545 → 4560 tests.
- Single-module pass, single commit. JSON contract preserved.

* Sun May 24 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.5-1
- Hardening pass — post-v0.5.4 audit by deep sub-agent. 19
  findings: 4 real bugs (C-1 to C-4), 4 security smells
  (I-1 to I-4), 11 minor cleanups (M-1 to M-11).
- C-1: apply_cron_email() silently broke scheduled audits —
  scripts lost 0o755 executable bit via _atomic_write() forcing
  0o600. Fix: _atomic_write() takes explicit mode= now.
- C-2/C-3: password_policy cmds with '&&' or Unicode arrow
  rejected by --fix --apply. Demoted to nature='improvement'.
- C-4: EXPLAIN_KEYS drift for services_state. Fixed via
  EXPLAIN_KEY_ALIASES (preserves JSON output contract).
- I-1: recurrence/ignore state files written with default
  umask (world-readable). Now use os.open(..., 0o600).
- I-2: _apply_deduction bypassed score cap after finalize().
  Added defensive guard with WARNING log.
- I-3: _safe_url XSS in HTML email href attribute context.
  Now uses html.escape(url, quote=True).
- I-4: sysinfo._PRIVATE_IPV4_RE brittle + Python 3.12+ break.
  Replaced by explicit ipaddress.ip_network membership.
- M-1: email regex dedup via bob.config._EMAIL_RE.
- M-2: _NullReport → bob.report.NullReport (canonical).
- M-3: 3 dead locale keys removed.
- M-4: corr.fully_blind widened to fire on fail2ban or
  auditd blindness (was asymmetric).
- M-7: extract _has_actionable_findings() helper in updates.py.
- M-8/M-9: clarifying comments in ssh.py + ports.py.
- M-10: cron regex anchor tighter (skip comment lines).
- M-11: services_state cmd dropped '&&' journalctl chain.
- M-6 (separate commit): Optional[X] → X | None on 18 modules.
- Net diff: 23 code files, +312/-112 = +200 LoC.
- 4538 → 4545 tests (+7 regression coverage).
- JSON contract preserved.

* Fri May 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.4-1
- Refactor v0.5.x Phase 5 of 5 (final, closes the v0.5.x audit).
  Three audit findings (#6, #9, #15b) + one user-requested metier
  feature (cache APT option C). Two findings deferred to v0.6.0.
- #6: new prompt_wizard() helper in bob/_tty.py + 10 input()
  sites migrated in bob/cron.py (install + edit wizards).
- #9: UFW_AUDIT_SHARE env var DEPRECATED since v0.5.4, REMOVED
  in v0.6.0. logger.info -> logger.warning; docstring updated.
- #15b: _PREFIX_TO_DOMAIN explicit mapping. fail2ban -> ssh,
  virt -> hardening, docker_audit -> hardening. Per-domain score
  reshuffle on affected hosts; global score unchanged.
- Cache APT option C: new INFO updates.apt_cache_age line when
  no security/regular pending and cache below 7-day stale
  threshold. Closes observability gap surfaced by v0.5.3 Ubuntu
  VM terrain test.
- #13/#14 (ssh.py/cron.py splits) deferred to v0.6.0 per
  conservative-refactor principle.
- Net diff: 12 code files, +118 / -69 = +49 lines.
- 4538/4538 tests unchanged. Wire output: 1 new INFO line on
  idle hosts (cache APT C) + per-domain reshuffle on hosts with
  fail2ban/virt/docker_audit findings. Global score unchanged.
- 2 new locale keys (updates.apt_cache_age + detail) in EN+FR.
- JSON contract preserved.

* Fri May 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.3-1
- Refactor v0.5.x Phase 4 (audit findings #5 + #12 + #8). Three
  pure structural refactors; zero behaviour change.
- #5: new _LevelTraits frozen dataclass + 4-row dispatch dict in
  bob/display.py collapse the 4-branch OK/WARN/ALERT/INFO cascade
  in display_result() to a single declarative loop. The ALERT-only
  path that prints detail without --verbose is now
  detail_unconditional=True. New _emit_finding_body() helper
  consumes the traits.
- #12: print_audit_summary() split into 3 module-level helpers
  (_summary_header_lines, _summary_findings_lines,
  _summary_breakdown_lines) plus _add_finding_lines promoted from
  inner closure to module level. The orchestrator becomes a
  3-line assembler.
- #8: CheckResult.log_data escape hatch removed. The dict|None
  field is replaced by a tuple return from check_logs(...) ->
  (CheckResult, LogReportData | None). New frozen LogReportData
  dataclass in bob/checks/logs.py (log_days, days_available,
  total, brute_hits, top_ips, top_ports, svc_hits).
- Net diff: 5 files, +109 / -69 = +40 lines. display.py +23,
  logs.py +19, runner.py 0, scoring.py -1, tests +3.
- 4538/4538 tests unchanged. Wire output bit-identical to v0.5.2.
- SECURITY.md / SECURITY_FR.md: 0.5.x "current", 0.4.x EOL.
- #13 / #14 / #15b still deferred to Phase 5 (v0.5.4).
- JSON contract preserved.

* Fri May 22 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.2-1
- Refactor v0.5.x Phase 3 (audit findings #4 + #3).
- #4: new _BadDirective dataclass + _BAD_DIRECTIVES table + helper
  in bob/checks/ssh.py. Migrates 8 uniform sshd_config directives
  (PermitEmptyPasswords, X11Forwarding, IgnoreRhosts,
  HostbasedAuthentication, PermitUserEnvironment, StrictModes,
  AllowTcpForwarding, PubkeyAuthentication) from a cascade of
  if-blocks to a declarative table + loop. _check_sshd_config
  body: ~180 → ~50 LoC.
- Two predicate styles: bad_values tuple (most) and safe_values
  tuple (AllowTcpForwarding). __post_init__ catches malformed
  entries at module load.
- Sites kept imperative (don't fit): PermitRootLogin (4-way),
  PasswordAuthentication (ssh_exposed), MaxAuthTries (integer),
  LoginGraceTime, AllowUsers/AllowGroups, Match block, weak
  ciphers/macs/kex.
- #3: runner._sec() extended with keyword-only callbacks
  skip_if= and post_display=. 4 inline blocks migrated (samba,
  docker_audit, desktop_apps, disk). Net runner.py: -29 LoC.
- #13 (ssh.py split) deferred to Phase 5 — ssh.py stays at 1324
  LoC (target <1000 not met).
- Zero behaviour change. 4538/4538 tests unchanged. Wire output
  bit-identical to v0.5.1. JSON contract preserved.

* Thu May 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.1-1
- Refactor v0.5.x Phase 2 — big LoC win (audit finding #1).
- New CheckResult.warn_with_deduction() + .alert_with_deduction()
  helpers in bob/scoring.py collapse the paired
  result.warn() + result.add_deduction() idiom.
- 120 sites migrated across 27 files. Largest: ssh.py (24 sites,
  -146 lines), hardening.py (8), samba.py (6), mac_policy.py (6),
  clamav.py (5), disk.py (5), iptables_nftables.py (5),
  firewall.py (4), firewall_stack.py (4).
- 13 sites intentionally not migrated (capped deductions, level
  branching, conditional points, divergent template_vars).
- reason= override handles _reason-suffix translation key cases
  (e.g. ssh.host_key_dsa_reason vs ssh.host_key_dsa).
- Net diff: 37 files changed, +483 / -1002 = -519 lines.
- Zero behaviour change. Tests stay at 4538/4538. Wire output
  bit-identical to v0.5.0.
- 6 migration waves with full pytest between each.
- JSON schema_version="1", 7 score domains, 116 EXPLAIN_KEYS,
  34 filterable sections, CLI surface — all preserved.

* Thu May 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.5.0-1
- Refactor v0.5.x Phase 1 (opens v0.5.x branch) — 6 audit findings
  + cron coverage pass + 1 latent bug surfaced by the new tests.
  Audit pipeline behaviour unchanged: schema_version="1", 7 score
  domains, 116 EXPLAIN_KEYS, 34 filterable sections preserved.
- #7: new is_unit_active() / is_unit_enabled() helpers in
  bob.checks._run; migrates the repeated
  `_run("systemctl", "is-active", X)` idiom at 9 sites. Defensive
  .lower() promoted centrally.
- #2: new bob.output.print_titled_box() — 4 sites migrated
  (cron.py x3, manage_logs.py x1). Closes --no-color leak.
- #10: new bob.report.Report typing.Protocol (PEP 544) capturing
  AuditReport/NullReport/MarkdownReport shared contract.
- #11: new emit_section() + emit_group() closures in runner.py;
  20 sites migrated (5 group + 15 section headers). Net -28 lines.
- #15a: new tests/test_domain_scores_mapping_complete.py (+4 tests).
  AST scan asserts every emitted key prefix is mapped or whitelisted
  with justification — guards _PREFIX_TO_DOMAIN catch-all from
  silent drift.
- Cron coverage pass (Phase 5 preliminary): +35 tests across 5 new
  classes (TestValidateCronField, TestValidateCustomCron,
  TestBuildScriptContent, TestApplyCronSchedule, TestApplyCronEmail
  — incl. legacy NOTIFY_EMAIL= regex parity).
- Latent bug fixed (surfaced by new cron tests):
  apply_cron_schedule() referenced _os.open / _os.fdopen / _os.O_*
  — _os is only locally aliased in three OTHER functions in cron.py,
  never at module level. The v0.4.8 cron-dedup extraction missed
  the rename. The helper had been silently dead since v0.4.8 ship.
  Fix: _os -> os.
- 4499 -> 4538 tests (+39: +4 mapping, +35 cron).

* Thu May 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.8-1
- Code-hardening release — sub-agent code-review pass 4 (4 important
  + 5 minor + 3 suggestion findings) plus deep pyproject.toml audit
  (6 packaging hardening fixes). No audit pipeline behaviour change.
- I4 (important): bob.report.Reporter + bob.manage_logs call
  chown_to_sudo_user() on file/directory creation. When bob is run
  via sudo, report file and log directory tree are now owned by the
  invoking user instead of root.
- I1-I3 + M4-M5 (important + minor): dead dataclass fields removed
  (ssh.config_source_files, firewall.ipv4_rules_count and
  ipv6_rules_count, samba.min_protocol, clamav.db_path and
  last_scan_log_path, secure_boot.method). Constructor args + parser
  intermediates dropped accordingly.
- M1 (minor): _C_LOCALE_ENV added to 3 remaining subprocess.check_output
  sites in checks/desktop_apps.py and checks/smtp.py for codebase
  consistency.
- M3 (minor): log_rotation._service_active replaced with shared
  _run() helper. 12 lines -> 1 line, same behaviour.
- M2 + S2 (minor + suggestion): cron-entry mutation logic extracted
  to public bob.cron.apply_cron_schedule() and apply_cron_email();
  TUI cron uses them instead of duplicating logic. Legacy
  NOTIFY_EMAILS regex preserved.
- S1 (suggestion): docstring on checks/auth_log.py explaining the
  90-day window vs --log-days flag.
- S3 (suggestion): bob.output.SCORE_BAR_WIDTH promoted to public
  constant; bob.breakdown + bob.domain_scores import it instead of
  duplicating the literal 10.
- pyproject.toml hardening: setuptools>=77 minimum (PEP 639), wheel
  dropped from build-system.requires, authors/maintainers
  canonicalised, Production/Stable classifier, explicit empty
  dependencies = [], geoip2 moved to optional-dependencies,
  packages.find restricted to bob/bob.checks/bob.tui.
- 4499 tests (was 4500): one test removed
  (test_secure_boot::test_default_method_is_none) after the dead
  method field was deleted.

* Thu May 21 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.7-1
- Maintenance release — documentation audit + UI cosmetic + bash
  completion overhaul + CI release automation. No audit pipeline
  behavior change.
- Cross-doc audit: 24 corrections across 8 files (README, README_FR,
  README_TECH + FR, README_DEV + FR, SECURITY_FR, man/bob.1,
  man/bob-profile.5, AUTOMATION + FR). Rectifies stale "9 domains"
  (now 7 score domains), fictional "docker" profile (real is
  "container"), --list-checks / --list-profiles / --min-level=info /
  --format=text flags documented but rejected at CLI, webhook
  payload structure / timeout / send condition wrong.
- DOCUMENTS/SNAPSHOT.md added (~640 lines, internal cartography
  for refactor prep and sub-agent briefing; 20 correction passes
  against the actual code state; not shipped in %doc).
- UI: gauge bars in --watch, --breakdown, per-domain scores, and
  --manage-logs history now share a coloured rendering via
  bob.output.score_bar() — green (>=8), yellow (5-7), red (0-4),
  matching the existing display._disk_bar style. --no-color
  continues to neutralise the colours.
- bob/data/bob.bash-completion comprehensive overhaul. Critical fix
  for --check=/--skip=/--format=/etc. value completion silently
  failing due to COMP_WORDBREAKS '=' split (now uses bash-completion
  positional-arg convention $2/$3). Function renamed _ufw_audit ->
  _bob, dead code removed (install.sh completion), section list
  matches `bob --check=list` exactly, long-options list achieves
  parity with cli.py (added --check=, --skip=, --output-dir=,
  --breakdown, --no-colour; short -B added).
- CI: publish.yml gains 4th job that auto-creates the GitHub
  Release after PyPI publish succeeds (extracts title from
  CHANGELOG.md, body from DOCUMENTS/CHANGELOG_FULL.md, attaches
  wheel + sdist as assets). Removes manual `gh release create`
  step.
- 4500 tests (unchanged). 3 tests in test_breakdown adapted to
  strip ANSI codes before comparing visible bar content.

* Sun May 17 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.6-1
- Terrain test pass v0.4.5 fixes:
  * Bug 1: dpkg-query in kernel_modules.py now filters on 'ii' state
    so kernels left in 'rc' state by `apt remove` are no longer
    reported as installed.
  * Bug 2: active_domains_from_engine now includes OK findings so
    a domain that goes clean after remediation stays at 10/10 in
    the global average instead of disappearing.
- 4500 tests (+11).
- Adds multi-distro integration CI workflow (validates BOB on
  Debian 12/13, Ubuntu 22/24/25, Kali Rolling, Fedora 41).

* Sun May 17 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.5-1
- Test infrastructure hardening: tests/test_locale_coverage.py
  switched from regex scanning to AST parsing (ast.walk + ast.Call
  + ast.Name). Eliminates docstring false positives, multi-line
  call site fragility, and obj._t(...) attribute call edge cases.
- 4489 tests (unchanged).

* Sat May 16 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.4-1
- Cross-distro terrain hardening: critical updates.py bug fixed
  (reported "up to date" on 100% of vierge Debian-family VMs with
  pending updates including 21 Ubuntu LTS security patches).
  Now uses `apt-get -s dist-upgrade`, detects stale apt cache,
  cross-checks via `apt list --upgradable`.
- AppArmor 0-profile dedicated key; SMART skip on all-virtual disks;
  DDNS ports inlined in WARN message.
- 4489 tests (+21).

* Fri May 15 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.3-1
- Doc catch-up + post-audit hardening pass.
- 4 firewall explanation keys promoted to EXPLAIN_KEYS.
- Critical: --json-full crash on HardeningSnapshot fixed (5 dead
  attribute references removed).
- Important fixes: strptime locale independence (ssl_certs, logs),
  _is_covered_by_ufw IP false-positive killed, cron range validator
  rejects out-of-bounds values, email markdown not escaped to HTML.
- 4468 tests (+16).

* Thu May 14 2026 Cédric Clauzel <cedricclauzel@mailo.com> - 0.4.2-1
- Initial Fedora packaging (Phase 3 of the distro-ready roadmap).
- Ships man pages bob(1), bob.conf(5), bob-profile(5).
- Ships SECURITY.md threat model.
