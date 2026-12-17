"""v0.52.0 — this host's summary beside --bob-tui's menu (bob/host_summary.py).

Asked by the user (13 December 2026): under BOB's art, the menus on the left
and a fairly exhaustive summary of the system on the right; decided the same
day: four blocks, Tab between the columns, read once a session behind a
loading screen, r reads it again; then "the text after the colons aligned".

Every host here is data in the formats measured that day (a Mint with
iproute2, systemd, dpkg and lspci; an Alpine 3.24 with busybox's ip, OpenRC,
apk and no lspci), with addresses of RFC 5737 / 3849 and made-up names.
Screens are driven on a fake screen that raises when its keys run out.
"""

from __future__ import annotations

import collections
import errno
import sys

import pytest

from bob import host_summary as HS
from bob import i18n
from bob.tui import switch
from tests.test_v0440_switch_screens import _Curses, _Screen

Uname = collections.namedtuple("Uname", "sysname nodename release version machine")

CPUINFO = "".join(
    f"processor\t: {i}\nmodel name\t: Example 5 4500 6-Core Processor\nphysical id\t: 0\ncore id\t\t: {i % 6}\n"
    f"flags\t\t: fpu vme sse2\n\n" for i in range(12))
MEMINFO = "MemTotal:       16160588 kB\nMemFree:  1000 kB\nMemAvailable:    6000000 kB\n" \
          "SwapTotal:       4194300 kB\nSwapFree:        4194300 kB\n"
IP_ADDR = """\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN qlen 1000
    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
    inet 127.0.0.1/8 scope host lo
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast state UP qlen 1000
    link/ether 02:00:00:00:00:01 brd ff:ff:ff:ff:ff:ff
    inet 192.0.2.12/24 brd 192.0.2.255 scope global eth0
       valid_lft forever preferred_lft forever
    inet6 2001:db8::12/64 scope global dynamic flags 100
3: wlan0: <BROADCAST,MULTICAST> mtu 1500 qdisc noop state DOWN qlen 1000
4: br0@eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP
    inet 198.51.100.7/24 scope global br0
"""
ROUTE = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" \
        "eth0\t00000000\t FE0200C0\t0003\t0\t0\t202\t00000000\t0\t0\t0\n" \
        "eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
IPV6_ROUTE = ("00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
              "fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0\n")
TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2
   2: 0C0200C0:0016 0D0200C0:C350 01 00000000:00000000 00:00000000 00000000     0        0 3
"""
UDP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:14E9 00000000:0000 07 00000000:00000000 00:00000000 00000000   104        0 4 2 0 0
"""
LSPCI = """\
00:00.0 "Host bridge" "Example Devices, Inc." "Root Complex" "" ""
01:00.0 "VGA compatible controller" "Example Graphics" "Model 560" -ra1 "" ""
02:00.0 "Ethernet controller" "Example Networks" "Gigabit Ethernet" -r15 "" ""
"""
MOUNTS = """\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0
proc /proc proc rw 0 0
tmpfs /run tmpfs rw 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
/dev/sda1 /srv/my\\040data ext4 rw 0 0
/dev/sda1 /mnt/bound ext4 rw 0 0
/dev/sdb1 /data btrfs rw,subvol=/@data 0 0
/dev/sdb1 /snap btrfs rw,subvol=/@snap 0 0
"""
BASELINE = collections.namedtuple("Baseline", "timestamp score alert_count warn_count open_ports hostname")


class FakeHost:
    """A host as data: files, directories, tools and what they print."""

    def __init__(self, **over):
        self.files = {
            "/etc/os-release": 'NAME="Example Linux"\nPRETTY_NAME="Example Linux 13"\n',
            "/proc/uptime": "102600.5 400000.1\n",
            "/proc/cpuinfo": CPUINFO, "/proc/meminfo": MEMINFO,
            "/sys/class/dmi/id/sys_vendor": "Example Computer Inc.\n",
            "/sys/class/dmi/id/product_name": "To Be Filled By O.E.M.\n",
            "/sys/class/dmi/id/board_vendor": "Example Boards\n",
            "/sys/class/dmi/id/board_name": "EX-1000M\n",
            "/sys/class/dmi/id/bios_vendor": "Example Firmware Ltd.\n",
            "/sys/class/dmi/id/bios_version": "P1.10\n", "/sys/class/dmi/id/bios_date": "05/06/2015\n",
            "/sys/block/nvme0n1/size": "250069680\n", "/sys/block/nvme0n1/queue/rotational": "0\n",
            "/sys/block/nvme0n1/removable": "0\n", "/sys/block/nvme0n1/device/model": "EXAMPLE SSD 128G   \n",
            "/sys/block/sda/size": "1953525168\n", "/sys/block/sda/queue/rotational": "1\n",
            "/sys/block/sda/removable": "0\n",
            "/sys/block/loop0/size": "1000\n",
            "/proc/self/mounts": MOUNTS,
            "/sys/kernel/security/lsm": "lockdown,capability,landlock,yama,apparmor\n",
            "/sys/module/apparmor/parameters/enabled": "Y\n",
            "/proc/net/route": ROUTE, "/proc/net/ipv6_route": IPV6_ROUTE,
            "/etc/resolv.conf": "nameserver 127.0.0.53\noptions edns0\n",
            "/run/systemd/resolve/resolv.conf": "nameserver 192.0.2.254\n",
            "/proc/net/tcp": TCP, "/proc/net/tcp6": TCP.splitlines()[0] + "\n", "/proc/net/udp": UDP,
            "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": b"\x06\x00\x00\x00\x01",
        }
        self.dirs = {"/sys/block": ["loop0", "nvme0n1", "sda"], "/sys/bus/pci/devices": ["a", "b", "c"]}
        self.present = {"/sys/firmware/efi", "/sys/module/apparmor"}
        self.tools = {"ip", "lspci", "systemd-detect-virt", "systemctl"}
        self.out = {("ip", "addr", "show"): (0, IP_ADDR), ("lspci", "-mm"): (0, LSPCI),
                    ("systemd-detect-virt",): (1, "none\n"),
                    ("dpkg-query",): (0, "ii \nii \nrc \nhi \n")}
        self.sizes = {"/": (100 << 30, 60 << 30), "/boot/efi": (512 << 20, 13 << 20),
                      "/srv/my data": (900 << 30, 880 << 30), "/data": (2 << 40, 1 << 40), "/snap": (2 << 40, 1 << 40)}
        self.firewall = "active\ninactive\ninactive\ninactive\ninactive\ninactive\n"
        self.audit = BASELINE("2026-12-12T22:34:55+00:00", 9, 0, 2, ["22/tcp", "5353/udp"], "examplehost")
        self.manager_ = "systemd"
        self.tool = "dpkg-query"
        self.calls: "list[list[str]]" = []
        for key, value in over.items():
            setattr(self, key, value)

    def read(self, path):
        if path not in self.files:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        value = self.files[path]
        if isinstance(value, BaseException):
            raise value
        return value.decode("latin-1") if isinstance(value, bytes) else value

    def read_bytes(self, path):
        value = self.files.get(path)
        if value is None:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        if isinstance(value, BaseException):
            raise value
        return value if isinstance(value, bytes) else value.encode()

    def listdir(self, path):
        if path not in self.dirs:
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", path)
        return self.dirs[path]

    def exists(self, path):
        return path in self.present or path in self.files

    def which(self, name):
        return f"/usr/bin/{name}" if name in self.tools else None

    def run(self, argv, timeout=10):
        self.calls.append(list(argv))
        if argv[0] == "systemctl":
            return 3, self.firewall
        return self.out.get(tuple(argv[:1]) if argv[0] == "dpkg-query" else tuple(argv), (127, "absent"))

    def statvfs(self, path):
        return self.sizes[path]

    def uname(self):
        return Uname("Linux", "examplehost", "6.12.0-example", "#1", "x86_64")

    def baseline(self):
        if isinstance(self.audit, BaseException):
            raise self.audit
        return self.audit

    def manager(self):
        return self.manager_

    def package_tool(self):
        return self.tool


def alpine() -> FakeHost:
    """Alpine 3.24 as measured: busybox ip, OpenRC, apk, no lspci, no
    systemd-detect-virt, DMI written "To Be Filled By O.E.M." throughout."""
    host = FakeHost(manager_="openrc", tool="apk", tools={"ip"}, audit=None)
    host.files["/sys/class/dmi/id/sys_vendor"] = "To Be Filled By O.E.M.\n"
    host.files["/etc/resolv.conf"] = "search home\nnameserver 192.0.2.254\n"
    host.out[("apk", "info")] = (0, "alpine-base\nbusybox\nopenrc\n")
    host.out[("rc-status", "--servicelist")] = (0, " sshd   [  started  ]\n crond  [  started  ]\n")
    return host


@pytest.fixture(autouse=True)
def _english(monkeypatch):
    before = i18n.current_lang()
    i18n.init("en")
    monkeypatch.setitem(sys.modules, "curses", _Curses)
    yield
    i18n.init(before)


def _text(rows) -> str:
    return "\n".join(text for text, _kind in rows)


def _row(rows, label: str) -> "tuple[str, str]":
    return next((text, kind) for text, kind in rows if text.lstrip().startswith(label))


# ── reading ──────────────────────────────────────────────────────────────────

def test_each_file_is_read_as_its_tool_writes_it():
    assert HS.parse_os_release('NAME="Alpine Linux"\nVERSION_ID=3.24\nPRETTY_NAME="Alpine Linux v3.24"\n') \
        == "Alpine Linux v3.24"
    assert HS.parse_os_release("NAME=Example\nVERSION='1 (one)'\n") == "Example 1 (one)"
    assert HS.parse_cpuinfo(CPUINFO) == ("Example 5 4500 6-Core Processor", 12, 6)
    assert HS.parse_cpuinfo("processor : 0\nModel : Raspberry Pi Zero W Rev 1.1\n") == \
        ("Raspberry Pi Zero W Rev 1.1", 1, 0)
    assert HS.parse_meminfo(MEMINFO) == (16160588 * 1024, 6000000 * 1024, 4194300 * 1024, 4194300 * 1024)
    assert HS.parse_route(ROUTE) == "192.0.2.254"
    assert HS.parse_ipv6_route(IPV6_ROUTE) == "fe80::1"
    assert HS.parse_resolv("search home\nnameserver 192.0.2.254\n# nameserver 9.9.9.9\n") == ["192.0.2.254"]
    assert HS.count_listening(TCP, UDP) == (2, 1)        # an established connection is not a listener
    assert HS.parse_lspci(LSPCI) == [("VGA compatible controller", "Example Graphics Model 560"),
                                     ("Ethernet controller", "Example Networks Gigabit Ethernet")]


def test_busybox_and_iproute2_s_ip_addr_read_alike():
    assert HS.parse_ip_addr(IP_ADDR) == [("eth0", "UP", ["192.0.2.12/24", "2001:db8::12/64"]),
                                         ("wlan0", "DOWN", []), ("br0", "UP", ["198.51.100.7/24"])]


def test_dpkg_counts_only_what_it_says_installed():
    assert HS.count_packages("dpkg-query", "ii \nrc \nhi \n") == 2      # "rc": removed, its configuration kept
    assert HS.count_packages("apk", "a\nb\n\n") == 2


def test_a_whole_host_is_read_without_a_root_command():
    host = FakeHost()
    s = HS.collect(host)
    assert s.os == "Example Linux 13" and (s.kernel, s.arch, s.hostname) == ("6.12.0-example", "x86_64", "examplehost")
    assert s.packages == ("dpkg-query", 3) and s.virt == ("none", "systemd-detect-virt")
    assert s.machine == "Example Boards EX-1000M"              # the product said "To Be Filled By O.E.M."
    assert s.firmware == ("uefi", "Example Firmware Ltd.", "P1.10", "05/06/2015")
    assert [d[0] for d in s.disks] == ["nvme0n1", "sda"]           # a loop device is not a disk
    assert s.disks[0][1:4] == (250069680 * 512, "EXAMPLE SSD 128G", False)
    assert [f[0] for f in s.filesystems] == ["/", "/boot/efi", "/srv/my data", "/data"]
    assert s.gateway == ("192.0.2.254", "fe80::1") and s.dns == ["127.0.0.53", "→ 192.0.2.254"]
    assert s.firewall == [("ufw", "active")] and s.mac == [("AppArmor", "enabled")] and s.secure_boot is True
    assert not any(c[:1] in (["sudo"], ["doas"]) for c in host.calls)


def test_each_step_is_announced_before_it_runs():
    host, seen = FakeHost(), []
    HS.collect(host, step=lambda i: seen.append((i, len(host.calls))))
    assert [i for i, _ in seen] == list(range(len(HS.STEPS)))
    assert seen[1][1] == 1        # only systemd-detect-virt before the packages' step


# ── what was not read ────────────────────────────────────────────────────────

def test_what_could_not_be_read_is_said_with_why():
    host = FakeHost()
    host.files["/proc/meminfo"] = PermissionError(errno.EACCES, "Permission denied")
    host.files["/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"] = \
        PermissionError(errno.EACCES, "Permission denied")
    host.audit = ValueError("schema_version 9 is not known")
    rows = HS.lines(HS.collect(host), i18n.t)
    assert _row(rows, "Memory:") == (_row(rows, "Memory:")[0], "warn")
    assert "not read (Permission denied)" in _row(rows, "Memory:")[0]
    assert "not read (Permission denied)" in _row(rows, "Secure Boot:")[0]
    assert "not read (schema_version 9 is not known)" in _row(rows, "Last audit:")[0]


def test_alpine_says_what_it_lacks_instead_of_guessing():
    rows = HS.lines(HS.collect(alpine()), i18n.t)
    text = _text(rows)
    assert "OpenRC" in _row(rows, "Services:")[0] and "3 (apk)" in _row(rows, "Packages:")[0]
    assert "3 PCI devices; their names need lspci (pciutils), absent here" in text
    assert "none seen (without systemd-detect-virt" in text
    assert "Example Boards EX-1000M" in _row(rows, "Machine:")[0]
    assert "sshd" not in _row(rows, "Firewall:")[0] and "no firewall service running" in text
    assert "none yet — F7 runs one" in _row(rows, "Last audit:")[0]


def test_a_vm_is_said_from_the_processor_s_flag_without_systemd():
    host = alpine()
    host.files["/proc/cpuinfo"] = "processor : 0\nflags : fpu hypervisor sse2\n"
    assert HS.collect(host).virt == ("vm", "cpuinfo")
    host.present.add("/run/.containerenv")
    assert HS.collect(host).virt == ("podman", "/run/.containerenv")


def test_the_firewall_rules_and_the_updates_are_left_to_an_audit():
    text = _text(HS.lines(HS.collect(FakeHost()), i18n.t))
    assert "a service running does not prove them loaded" in text
    assert "not counted here — an audit counts them (F7)" in text


def test_the_last_audit_is_dated_and_said_of_another_host():
    rows = HS.lines(HS.collect(FakeHost(audit=BASELINE("2026-12-12T22:34:55+00:00", 7, 1, 2, [], "otherhost"))),
                    i18n.t)
    assert _row(rows, "Last audit:")[0].endswith("7/10 — " + __import__("bob.fixlog").fixlog.when(
        "2026-12-12T22:34:55+00:00", i18n.t))
    assert ("alerts: 1 · warnings: 2", "alert") == next((x.strip(), k) for x, k in rows if "alerts:" in x)
    assert "That audit ran on otherhost, not on this host." in _text(rows)


def test_a_full_file_system_is_yellow_and_bind_mounts_said_once():
    rows = HS.lines(HS.collect(FakeHost()), i18n.t)
    full = next((x, k) for x, k in rows if "/srv/my data" in x)
    assert "(98 %)" in full[0] and full[1] == "warn"
    assert "/mnt/bound" not in _text(rows) and "/snap" not in _text(rows)


def test_states_are_said_in_the_reader_s_language():
    i18n.init("fr")
    rows = HS.lines(HS.collect(FakeHost()), i18n.t)
    assert "ufw (en marche)" in _row(rows, "Pare-feu :")[0]
    assert "AppArmor — activé" in _row(rows, "Contrôle d'accès :")[0]
    assert "eth0 — active" in _text(rows) and "wlan0 — inactive" in _text(rows)
    assert "version P1.10 (6 mai 2015)" in _row(rows, "Micrologiciel :")[0]
    assert "9,7 Gio utilisés sur 15,4 Gio" in _row(rows, "Mémoire :")[0]


# ── the column ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("lang", ["en", "fr"])
def test_every_value_starts_in_one_column(lang):
    """Asked by the user (13 December 2026): the text after the colons aligned."""
    i18n.init(lang)
    rows = HS.lines(HS.collect(FakeHost()), i18n.t)
    column = HS.value_column(i18n.t)
    labelled = [x for x, _k in rows if x.startswith("  ") and x[2] != " "]
    assert len(labelled) > 20
    assert all(x[column - 2:column] == "  " and x[column] != " " for x in labelled), labelled
    details = [x for x, _k in rows if x.startswith(" " * column)]
    assert details and all(x[column] != " " or x.strip().count(".") == 3 for x in details[:3])


def test_a_long_value_goes_on_under_its_column():
    column = 20
    out = HS.wrap([("  Label:".ljust(column) + "word " * 20, "body"), ("Heading", "title")], 50, column)
    assert len(out) > 2 and all(len(x) <= 50 for x, _k in out)
    assert all(x.startswith(" " * column) and x[column] != " " for x, _k in out[1:-1])
    assert out[-1] == ("Heading", "title")


# ── the screen ───────────────────────────────────────────────────────────────

class _Recording(_Screen):
    def __init__(self, keys, size=(50, 150)):
        super().__init__(keys)
        self.size = size
        self.frames: "list[str]" = []

    def getmaxyx(self):
        return self.size

    def getch(self):
        self.frames.append(self.frame())
        return super().getch()


@pytest.fixture
def host(monkeypatch):
    made: "list[FakeHost]" = []

    def factory():
        made.append(FakeHost())
        return made[-1]
    monkeypatch.setattr(HS, "Host", factory)
    return made


def test_the_menu_and_the_summary_side_by_side(host):
    scr = _Recording([ord("q")])
    assert switch.hub(scr, i18n.t, None) is None
    frame = scr.frames[0]
    menu = next(line for line in frame.splitlines() if "1  F2  The team" in line)
    assert "│ This host — read at" in menu
    assert "Example Linux 13" in frame and "Tab summary" in frame and "r read again" in frame


def test_the_loading_screen_names_each_step_before_it_runs(host, monkeypatch):
    seen: "list[str]" = []
    real = switch._summary_loading

    def spy(stdscr, curses, t, has_color, title, logo, steps, current):
        real(stdscr, curses, t, has_color, title, logo, steps, current)
        seen.append(stdscr.frame())
    monkeypatch.setattr(switch, "_summary_loading", spy)
    switch.hub(_Recording([ord("q")]), i18n.t, None)
    assert len(seen) == len(HS.STEPS)
    assert "Reading this host…" in seen[0] and "▸ /etc/os-release, /proc, /sys" in seen[0]
    assert "✔ /etc/os-release" in seen[1] and "▸ dpkg-query — the packages installed" in seen[1]
    assert "▸ systemctl is-active — the firewall services" in seen[-1]


def test_read_once_a_session_and_again_on_r(host):
    switch.hub(_Recording([ord("q")]), i18n.t, None)
    switch.hub(_Recording([ord("q")]), i18n.t, "team")       # back from a wizard: not read again
    assert len(host) == 1
    switch.hub(_Recording([ord("r"), ord("q")]), i18n.t, None)
    assert len(host) == 2


def test_tab_gives_the_arrows_to_the_summary_and_back(host):
    scr = _Recording([9, ord("G"), 9, ord("j"), 10], size=(40, 150))
    assert switch.hub(scr, i18n.t, None) == "cron"            # j moved the menu again once Tab came back
    first, on_summary, at_end = scr.frames[0], scr.frames[1], scr.frames[2]
    assert "more rows — Tab, then the arrows" in first
    assert "Tab menu" in on_summary and "⏎ select" not in on_summary
    assert "Updates:" in at_end and "more rows" not in at_end
    assert "Tab summary" in scr.frames[3]


def test_a_narrow_terminal_shows_the_summary_under_the_menu(host):
    """Asked by the user (13 December 2026): too narrow for two columns, the
    summary goes under the menu; Tab and the arrows reach its last row."""
    scr = _Recording([9, ord("G"), 9, ord("q")], size=(30, 80))
    switch.hub(scr, i18n.t, None)
    first, on_summary, back = scr.frames[0], scr.frames[1], scr.frames[3]
    lines = first.splitlines()
    menu = next(i for i, line in enumerate(lines) if "7  F8  Services" in line)
    assert "│" not in first and any("This host — read at" in line for line in lines[menu + 1:])
    assert "more rows — Tab, then the arrows" in first and "Tab summary" in first
    assert "Updates:" in scr.frames[2] and "Tab menu" in on_summary
    assert "1  F2  The team" not in scr.frames[2]                 # the menu went up to show the end
    assert "1  F2  The team" in back and "Tab summary" in back     # Tab again: the menu in view
    assert len(host) == 1


def test_in_a_test_the_summary_reads_nothing_of_the_machine():
    """tests/conftest.py: without a host of its own, a test's summary is the
    silent one — every row not read, the machine running the suite unread."""
    scr = _Recording([ord("q")])
    switch.hub(scr, i18n.t, None)
    assert "System:" in scr.frames[0] and "not read (not read in tests)" in scr.frames[0]
    assert "testhost" in scr.frames[0]


def test_l_reads_the_summary_again_in_the_other_language(host):
    scr = _Recording([ord("l"), ord("q")])
    switch.hub(scr, i18n.t, None)
    assert "This host — read at" in scr.frames[0]
    assert "Cet hôte — lu à" in scr.frames[1] and "Système :" in scr.frames[1]


def test_a_narrowed_last_audit_is_said_of_a_part():
    """A --check or --skip run writes the baseline too: its score is not the host's."""
    import dataclasses
    from bob.compare import AuditBaseline
    base = AuditBaseline(timestamp="2026-12-12T22:34:55+00:00", score=9, alert_count=0, warn_count=0,
                         hostname="examplehost")
    narrowed = "That audit was narrowed by --check or --skip: its score is of the domains it read."
    for partial, said in ((True, True), (False, False), (None, False)):
        rows = HS.lines(HS.collect(FakeHost(audit=dataclasses.replace(base, partial=partial))), i18n.t)
        assert (narrowed in _text(rows)) is said, partial


# ── v0.53.0 (B-095) — a read that failed is never a value ────────────────────

_DENIED = PermissionError(errno.EACCES, "Permission denied")


def test_an_unread_route_table_is_not_said_none():
    host = FakeHost()
    host.files["/proc/net/route"] = _DENIED
    host.files["/proc/net/ipv6_route"] = _DENIED
    rows = HS.lines(HS.collect(host), i18n.t)
    for label in ("Gateway:", "IPv6 gateway:"):
        text, kind = _row(rows, label)
        assert "not read (Permission denied)" in text and kind == "warn", text


def test_no_ipv6_on_the_kernel_is_no_gateway_not_a_failed_read():
    host = FakeHost()
    del host.files["/proc/net/ipv6_route"]          # ipv6.disable=1: the file is not there
    rows = HS.lines(HS.collect(host), i18n.t)
    assert not any(text.lstrip().startswith("IPv6 gateway:") for text, _ in rows)
    assert "not read" not in _row(rows, "Gateway:")[0]


@pytest.mark.parametrize("path", ["/proc/net/tcp", "/proc/net/udp", "/proc/net/tcp6"])
def test_unread_sockets_are_not_counted_zero(path):
    host = FakeHost()
    host.files[path] = _DENIED
    text, kind = _row(HS.lines(HS.collect(host), i18n.t), "Ports listened on:")
    assert "not read" in text and path in text and kind == "warn", text
    assert "TCP: 0" not in text


def test_an_ipv4_socket_table_absent_is_not_read():
    host = FakeHost()
    del host.files["/proc/net/tcp"]
    text, _ = _row(HS.lines(HS.collect(host), i18n.t), "Ports listened on:")
    assert "not read" in text


def test_a_disk_whose_size_cannot_be_read_stays_listed():
    host = FakeHost()
    host.files["/sys/block/sda/size"] = _DENIED
    rows = HS.lines(HS.collect(host), i18n.t)
    assert "Disks:" in _text(rows) and _row(rows, "Disks:")[0].rstrip().endswith("2")
    sda = next((text, kind) for text, kind in rows if text.strip().startswith("sda ·"))
    assert "not read (Permission denied)" in sda[0] and sda[1] == "warn"


def test_a_file_too_large_to_read_whole_is_said(tmp_path, monkeypatch):
    big = tmp_path / "big"
    big.write_text("x" * 64)
    monkeypatch.setattr(HS, "READ_CAP", 32)
    with pytest.raises(OSError) as caught:
        HS.read_whole(str(big))
    assert caught.value.errno == errno.EFBIG and "not read whole" in caught.value.strerror
    small = tmp_path / "small"
    small.write_text("y" * 32)
    assert HS.read_whole(str(small)) == "y" * 32
    # The machine's Host reads through it (conftest swaps Host in every test).
    source = __import__("inspect").getsource(HS)
    host = source[source.index("class Host:"):source.index("def read_bytes")]
    assert "return read_whole(path)" in host
