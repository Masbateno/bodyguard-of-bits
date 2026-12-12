"""v0.43.0 — account names and action terms marked in text, so a full screen
can colour them.

Asked by the user (22 and 23 November 2026): in every wizard, account names
in colour; in the journals, the term that says what was done in the colour of
its effect — green for what adds or turns on, red for what removes, turns off
or alarms, yellow for the rest. A marked piece opens with one control
character (SO for a name, DC1/DC2/DC3 for a tone) and closes with SI; no
account name or journal value can hold them. The shared drawer
(bob/tui/fixlog.put_marked) draws each piece in its colour; every text output
strips them (``plain``) — a terminal, a file or a pipe never receives them.
"""

from __future__ import annotations

import re

OPEN = "\x0e"
CLOSE = "\x0f"
GOOD = "\x11"
BAD = "\x12"
NEUTRAL = "\x13"
#: v0.43.0 — material to reproduce exactly (a command), in the violet of
#: VERBATIM, inside a line drawn in another colour.
VERBATIM = "\x14"
#: v0.50.0 (asked by the user, 11 December 2026) — a word in bold, in the
#: colour of its line (the team's group on --manage-team's team screen).
STRONG = "\x15"
#: v0.50.0 (decided with the user, 11 December 2026) — the name of a package
#: or a tool (pass, gpg, ufw…), in blue, wherever a screen names one.
TOOL = "\x16"
#: v0.50.0 (the user, 11 December 2026: "les logs d'audit doivent être
#: entièrement sans couleurs") — a file's own text inside a line coloured by its
#: verdict (a line BOB marks, a diff): drawn in the line's colour, and neither
#: a tool's blue nor a command's violet is ever looked for in it.
AS_IS = "\x17"
_KINDS = {OPEN: "name", GOOD: "good", BAD: "bad", NEUTRAL: "neutral", VERBATIM: "verbatim", STRONG: "strong",
          TOOL: "tool", AS_IS: "as_is"}
_TONE_OPEN = {"good": GOOD, "bad": BAD, "neutral": NEUTRAL, "verbatim": VERBATIM, "strong": STRONG, "tool": TOOL,
              "as_is": AS_IS}
#: Every mark that opens a piece: a line holding one is drawn piece by piece.
OPENERS = tuple(_KINDS)


def mark(name: str) -> str:
    """*name*, marked as an account name."""
    return f"{OPEN}{name}{CLOSE}"


def tone(text: str, kind: str) -> str:
    """*text* marked with the tone *kind* (good, bad, neutral)."""
    return f"{_TONE_OPEN[kind]}{text}{CLOSE}" if kind in _TONE_OPEN else text


def verbatim_in(text: str, *commands: str) -> str:
    """*text* with each of *commands* it holds marked as material to reproduce
    exactly (violet). v0.44.0 (the user, 27 November 2026): the information
    lines of the wizards in colour, as CONVENTIONS.md says, commands included."""
    for command in commands:
        text = text.replace(command, tone(command, "verbatim"))
    return text


def strong(text: str) -> str:
    """*text* in bold, in its line's own colour."""
    return f"{STRONG}{text}{CLOSE}"


def as_is(text: str) -> str:
    """*text*, a file's own, kept as it is: no colour is looked for in it."""
    return f"{AS_IS}{text}{CLOSE}" if text else text


def tool(name: str) -> str:
    """*name*, a package's or a tool's, marked: blue on the screens."""
    return f"{TOOL}{name}{CLOSE}"


#: v0.50.0 (decided with the user, 11 December 2026: "passe tous les écrans")
#: — the packages and tools a screen names, drawn in the tools' blue wherever
#: a body line names one (bob/tui/fixlog.put_marked). Matched as written:
#: case counts, so a heading in capitals is not taken for a tool (the
#: protocols, SSH and PAM included, are in NET_NAMES). Left out on purpose, each a word of the prose too:
#: "pass" (a pass, a failure — the secret notepad marks it itself), "aide"
#: (French for help), "su" (French), "mount", "at", "named", "bind", "audit",
#: "microcode", and the commands that are words too (ping, echo, find, touch,
#: man, less, more, date, sort, watch, node, init, stat); "wg" names an
#: interface more than the tool, "RPM" a format. v0.50.0 (the user, 11 December
#: 2026: "il y a des manques dans les clés explain, snap par exemple") — the
#: programs --explain's prose names, added (snap, dmesg, grep, mokutil…). BOB itself is not one: every screen is BOB's. The title bar, the
#: key banner and the context line keep their own colours.
TOOL_NAMES = frozenset("""
apt apt-get apt-cache apt-listchanges APT dpkg debsums dnf yum rpm zypper apk pacman flatpak snapd
ufw UFW firewalld firewall-cmd iptables ip6tables iptables-legacy nftables nft awall
fail2ban fail2ban-client Fail2ban auditd auditctl ausearch rkhunter clamav clamscan freshclam ClamAV
apparmor AppArmor aa-status getenforce sestatus
sshd ssh ssh-keygen ssh-add ssh-agent ssh-copy-id scp sftp OpenSSH openssh-server
samba Samba smbd nmbd testparm smbclient smbpasswd pdbedit
docker Docker dockerd podman Podman containerd lxd LXD lxc incus Incus libvirt libvirtd virsh
kubelet Kubelet kubectl k3s microk8s MicroK8s kubeadm Kubernetes
chrony chronyd chronyc ntpd timesyncd systemd-timesyncd systemd Systemd systemctl journalctl journald
rsyslog syslog-ng logrotate cron Cron crond crontab anacron sendmail postfix Postfix exim Exim
unattended-upgrades dnf-automatic borg borgbackup borgmatic timeshift Timeshift snapper restic
smartctl smartmontools WireGuard wg-quick openvpn OpenVPN
sudo doas visudo passwd useradd adduser usermod userdel groupadd gpasswd chpasswd chage chattr lsattr
setfacl getfacl gpg gpg-agent pinentry vim vi nano emacs bash Bash zsh busybox BusyBox openssl OpenSSL
curl wget python3 tmux sysctl Sysctl modprobe nmap avahi-daemon cups cupsd CUPS nginx apache2 httpd
mariadb mysql postgresql PostgreSQL redis Redis vsftpd telnet rsync rsnapshot rpcbind snmpd dovecot dnsmasq
NetworkManager nmcli polkit pkexec cockpit grub GRUB AIDE Tripwire debconf needrestart lynis fwupd
perl mysqld supervisord winbind multipass bubblewrap Firefox Chromium
snap Snap clamd clamdscan dmesg grep mokutil faillock cryptsetup chmod chown systemd-journald systemd-analyze
iptables-nft dumpcap mtr-packet newuidmap newusers git ftp tar xargs env ls sh KVM firefox
SELinux VirtualBox VMware GnuTLS CRI-O amavis snaps flatpaks
""".split())
#: v0.50.0 (the user, 11 December 2026: "tu peux rajouter aussi les noms de
#: distribution en bleu") — a distribution's name, in the tools' blue. Case
#: kept ("Arch", "Mint" name a distribution only with their capital); unlike a
#: tool's, a distribution's name may follow or precede a slash ("Debian/Ubuntu",
#: "Arch/Fedora/RHEL") or a hyphen ("Debian-family"): no path holds them.
DISTRO_NAMES = frozenset("""
Debian Ubuntu Kubuntu Xubuntu Lubuntu Fedora RHEL CentOS Rocky AlmaLinux Alma Alpine Arch Manjaro
Mint Kali openSUSE SUSE SLES Leap Tumbleweed Raspbian Gentoo NixOS Devuan Slackware Mageia Zorin
Linux OpenBSD
""".split()) | frozenset((
    "Linux Mint", "Arch Linux", "Kali Linux", "Alpine Linux", "Rocky Linux", "Red Hat", "Raspberry Pi OS",
    "Amazon Linux", "Oracle Linux", "Void Linux", "openSUSE Leap", "openSUSE Tumbleweed", "Pop!_OS",
))


#: v0.50.0 (the user, 11 December 2026: "IPv4 et IPv6, LAN etc !?", then
#: "Même bleu que les outils", the list "relevé dans les textes") — the
#: protocols and network terms the texts name, in the tools' blue, matched as
#: the distributions are. Not a firewall's chains and targets (INPUT, ACCEPT…),
#: nor hardware, cryptography or a heading's capitals.
NET_NAMES = frozenset("""
IPv4 IPv6 IP IPs LAN LANs VLAN DMZ VPN NAT DDNS DNS mDNS LLMNR NetBIOS DHCP NTP ICMP ICMPv6 TCP UDP SCTP DCCP
RDS TIPC SYN TLS SSH SMTP SMB SMBv1 SMB1 SMB2 SMB3 NFS NFSv4 HTTP HTTPS FTP Kerberos NTLM SASL MQTT RDP VNC
X11 IPsec SSDP UPnP Wi-Fi Telnet PAM
""".split())


def _alternation(names) -> str:
    return "|".join(sorted(map(re.escape, names), key=len, reverse=True))


#: A manual page's name ("bash(1)") is the page's, not the tool's: left out.
_TOOL_RE = re.compile(r"(?<![\w./~{,@$-])(?P<tool>" + _alternation(TOOL_NAMES)
                      + r")(?![\w/}@=-])(?![.,:]\w)(?!\(\d)"
                      + r"|(?<![\w.~{,@$])(?P<distro>" + _alternation(DISTRO_NAMES | NET_NAMES)
                      + r")(?![\w}@=])(?![.,:]\w)")
_LITERAL_RE = re.compile(r"`[^`\n]*`")
_OPENER_OF = {kind: ch for ch, kind in _KINDS.items()}
#: A tool in a command written in the prose ("Check with: sudo iptables -S",
#: "ssh-keygen -t ed25519") is the command's, whose colour is violet: not blue.
_OPTION_AFTER = re.compile(r" --?\w")
_RUN_BEFORE = re.compile(r"(?:^|\s)(?:sudo|doas) $")
_RUN_TARGET = re.compile(r" (?:bob\b|/|[\w.+-]+ --?\w|(?:" + "|".join(sorted(map(re.escape, TOOL_NAMES), key=len,
                                                                               reverse=True)) + r")(?![\w/-]))")
_RUNNERS = ("sudo", "doas")


def _in_command(piece: str, m) -> bool:
    """Whether the tool *m* found in *piece* belongs to a command: followed by
    an option, run by sudo or doas, or sudo/doas running something."""
    after, before = piece[m.end():], piece[:m.start()]
    if _OPTION_AFTER.match(after) or _RUN_BEFORE.search(before):
        return True
    return m.group(0) in _RUNNERS and _RUN_TARGET.match(after) is not None


def _mark_piece(piece: str) -> str:
    return _TOOL_RE.sub(lambda m: m.group(0) if m.group("tool") and _in_command(piece, m)
                        else tool(m.group(0)), piece)


def tools_marked(text: str) -> str:
    """*text* with each package or tool it names marked :func:`tool` — never
    inside a mark already there (a command's violet keeps its words), nor
    between backquotes (a literal), nor in a path, a file or a unit name, nor
    in a command the prose writes (followed by an option, run by sudo)."""
    if not _TOOL_RE.search(text):
        return text
    out = []
    for piece, kind in segments(text):
        if kind is not None:
            out.append(f"{_OPENER_OF[kind]}{piece}{CLOSE}")
            continue
        last = 0
        for lit in _LITERAL_RE.finditer(piece):
            out.append(_mark_piece(piece[last:lit.start()]))
            out.append(lit.group(0))
            last = lit.end()
        out.append(_mark_piece(piece[last:]))
    return "".join(out)


#: v0.50.0 (the user, 11 December 2026: "une commande doit être entièrement
#: violette"; then, on the SSH knowledge base, "OpenSSH_9.6p1 … devrait être
#: bleu et sshd -V violet") — the commands BOB's texts write inside a sentence,
#: drawn in the violet of VERBATIM wherever a screen draws the sentence. A
#: closed list, as written in both locales (the knowledge bases' measures);
#: anything else counts only between backquotes, or after a colon when it starts
#: with sudo or doas, up to the end of the line or a parenthesis that comments it
#: (commands_marked).
COMMANDS = frozenset((
    "sshd -T -C user=…,addr=…", "sshd -T -f /dev/null", "ssh -G -F /dev/null", "ssh -G <destination>",
    "sshd -V", "ssh -V", "sshd -T", "sshd -t", "ssh -G", "ssh -O exit",
    "bash --login -i", "bash -i",
    "testparm -s -v",
    "apt-config dump", "apt-get indextargets", "apt-cache policy PACKAGE", "apt-cache policy PAQUET",
    "apt-cache policy",
))
_COMMAND_RE = re.compile(r"(?<![\w./-])(?:" + _alternation(COMMANDS) + r")(?![\w-])"
                         r"|`(?P<literal>[^`\n]+)`"
                         r"|(?<=: )(?P<run>(?:sudo|doas) [^\s:][^\n]*?)(?=\)?\.?$| \()")


def commands_marked(text: str) -> str:
    """*text* with each command it writes marked violet (:data:`COMMANDS`, a
    literal between backquotes — its backquotes left out of the colour —, or
    "…: sudo cmd …" to the end of the line), never inside a mark already there."""
    if not _COMMAND_RE.search(plain(text)):
        return text
    out = []
    for piece, kind in segments(text):
        if kind is not None:
            out.append(f"{_OPENER_OF[kind]}{piece}{CLOSE}")
            continue

        def one(m):
            if m.group("literal") is not None:
                return f"`{tone(m.group('literal'), 'verbatim')}`"
            return tone(m.group(0), "verbatim")
        out.append(_COMMAND_RE.sub(one, piece))
    return "".join(out)


def prose_marked(text: str) -> str:
    """A sentence of --explain or of a knowledge base: its commands violet,
    then the tools and distributions it names blue, never inside a command.
    v0.50.0 (the user, 11 December 2026: "OpenSSH_9.6p1 … devrait être bleu
    et sshd -V violet", "dans les clés explain aussi", then the blue in their
    prose too)."""
    return tools_marked(commands_marked(text))


def cell(name: str, width: int) -> str:
    """*name* marked, padded to *width* visible columns."""
    return mark(name) + " " * max(0, width - len(name))


def plain(text: str) -> str:
    """*text* without the marks, for any output that is not a full screen."""
    for ch in (*OPENERS, CLOSE):
        text = text.replace(ch, "")
    return text


def segments(text: str) -> "list[tuple[str, str | None]]":
    """*text* cut into (piece, kind) pairs: kind is "name", "good", "bad",
    "neutral", or None for plain text. A CLOSE with no opening (a piece cut
    by wrapping) is dropped, never drawn."""
    out: "list[tuple[str, str | None]]" = []
    buf, kind = "", None
    for ch in text:
        if ch in _KINDS:
            if buf:
                out.append((buf, kind))
            buf, kind = "", _KINDS[ch]
        elif ch == CLOSE:
            if buf:
                out.append((buf, kind))
            buf, kind = "", None
        else:
            buf += ch
    if buf:
        out.append((buf, kind))
    return out
