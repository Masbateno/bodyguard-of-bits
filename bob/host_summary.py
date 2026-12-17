"""v0.52.0 — what this host is, on the right of ``bob --bob-tui``'s menu.

Asked by the user (13 December 2026): under BOB's art, the menus on the left
and, on the right, "a general summary of the system ... a fairly exhaustive
list: system, software and hardware". Decided with the user the same day:
four blocks — the system and its software, the hardware, the network, the
security state —; Tab moves between the two columns; read once a session
(a loading screen names each step), r reads it again.

Everything here is read as the calling account, never as root: files under
/etc, /proc and /sys, ``os.statvfs`` and a few tools that answer without it.
Measured on the user's Mint the same day: every read took 4 to 70 ms, about
0.3 s in all. The DMI serial numbers are root's (``Permission denied``,
measured): they are not read at all — not needed, and personal.

What could not be read is said so, with why: never left out, never guessed
(DOCUMENTS/DOCTRINE.md). The firewall's rules and the pending updates are
read by an audit (as root); here, only what the last one measured, dated.

Like the checks, a reading (:func:`collect`, through a :class:`Host` the tests
replace) and a rendering (:func:`lines`, through ``t``).
"""

from __future__ import annotations

import errno
import os
import platform
import re
import shutil
import subprocess
from dataclasses import dataclass

from bob.checks._run import _C_LOCALE_ENV


class NotRead:
    """A fact BOB could not read, and why (an error's words, a tool absent)."""

    def __init__(self, why: str):
        self.why = why

    def __eq__(self, other) -> bool:
        return isinstance(other, NotRead) and other.why == self.why

    def __repr__(self) -> str:
        return f"NotRead({self.why!r})"


#: v0.53.0 (B-095) — the most a file is read: past it, the file is not read
#: whole, and that is said (it was cut at 1 MiB without a word; a busy
#: server's /proc/net/tcp, ~150 bytes a socket, can pass 1 MiB).
READ_CAP = 8 << 20


def read_whole(path: str) -> str:
    """A file's text, whole, or OSError — past READ_CAP, EFBIG (said)."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read(READ_CAP + 1)
    if len(text) > READ_CAP:
        raise OSError(errno.EFBIG, f"larger than {READ_CAP >> 20} MiB, not read whole")
    return text


class Host:
    """The host as this module reads it — the tests give their own."""

    def read(self, path: str) -> str:
        return read_whole(path)

    def read_bytes(self, path: str) -> bytes:
        with open(path, "rb") as fh:
            return fh.read(4096)

    def listdir(self, path: str) -> "list[str]":
        return sorted(os.listdir(path))

    def exists(self, path: str) -> bool:
        return os.path.exists(path)

    def which(self, name: str) -> "str | None":
        return shutil.which(name)

    def run(self, argv: "list[str]", timeout: int = 10) -> "tuple[int, str]":
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=_C_LOCALE_ENV,
                                  stdin=subprocess.DEVNULL, errors="replace")
        except (OSError, subprocess.SubprocessError) as exc:
            return 127, str(exc) or type(exc).__name__
        return proc.returncode, proc.stdout if proc.returncode == 0 else (proc.stderr or proc.stdout)

    def statvfs(self, path: str) -> "tuple[int, int]":
        """(size, used) in bytes."""
        st = os.statvfs(path)
        return st.f_blocks * st.f_frsize, (st.f_blocks - st.f_bfree) * st.f_frsize

    def uname(self):
        return os.uname()

    def baseline(self):
        """The last audit's baseline (bob/compare.py), None before a first
        audit; raises when it could not be read."""
        from bob import compare
        return compare.load_baseline(strict=True) if os.path.exists(compare.BASELINE_PATH) else None

    def manager(self) -> str:
        from bob import service_control as S
        return next((m for m in S.MANAGERS if S.runs(m)), "")

    def package_tool(self) -> str:
        from bob import service_control as S
        return S.package_tool()


def _why(exc: BaseException) -> str:
    return getattr(exc, "strerror", None) or str(exc) or type(exc).__name__


@dataclass
class Summary:
    """What was read: each fact a value, or :class:`NotRead`."""

    os: object = None
    kernel: str = ""
    arch: str = ""
    hostname: str = ""
    manager: str = ""
    uptime: object = None
    packages: object = None          # (tool, count), NotRead, or None: no package tool
    python: str = ""
    bob: str = ""
    virt: object = None              # (kind, how measured), or NotRead
    machine: object = None
    firmware: object = None          # (mode, vendor, version, date)
    cpu: object = None               # (model, threads, cores)
    memory: object = None            # (total, available, swap_total, swap_free)
    disks: object = None             # [(name, size, model, rotational, removable)]
    filesystems: object = None       # [(mount, fstype, size, used)]
    pci: object = None               # [(class, name)]
    interfaces: object = None        # [(name, state, [addresses])]
    gateway: object = None           # (ipv4, ipv6)
    dns: object = None               # [servers]
    listening: object = None         # (tcp, udp), or NotRead (v0.53.0)
    audit: object = None             # the last audit's baseline, None before one
    firewall: object = None          # [(service, state)]
    mac: object = None               # [(module, mode)]
    secure_boot: object = None       # True / False, or NotRead
    updates: object = None           # the text update-notifier keeps, or NotRead
    at: str = ""                     # when it was read (ISO, local time)


#: The loading screen's steps, in the order :func:`collect` reads them.
STEPS = ("files", "packages", "pci", "network", "firewall")


# ── the system and its software ─────────────────────────────────────────────

def parse_os_release(text: str) -> str:
    values = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip()] = value.strip().strip('"').strip("'")
    return values.get("PRETTY_NAME") or " ".join(v for v in (values.get("NAME"), values.get("VERSION")) if v)


def parse_uptime(text: str) -> float:
    return float(text.split()[0])


#: How each package tool counts what is installed (one line a package).
_COUNT = {"dpkg-query": ["dpkg-query", "-f", "${db:Status-Abbrev}\\n", "-W"],
          "rpm": ["rpm", "-qa"], "pacman": ["pacman", "-Q"], "apk": ["apk", "info"]}


def count_packages(tool: str, text: str) -> int:
    lines = [x for x in text.splitlines() if x.strip()]
    if tool == "dpkg-query":
        # Removed packages whose configuration stays are listed too ("rc"):
        # only those dpkg says installed ("ii", "hi") are counted.
        return sum(1 for x in lines if x[1:2] == "i")
    return len(lines)


_CONTAINER_MARKS = (("/.dockerenv", "docker"), ("/run/.containerenv", "podman"))


def _virt(host: Host, cpuinfo: str) -> object:
    if host.which("systemd-detect-virt"):
        _code, text = host.run(["systemd-detect-virt"])
        word = text.strip().splitlines()[0] if text.strip() else ""
        if re.fullmatch(r"[a-z0-9_-]{1,32}", word):
            return (word, "systemd-detect-virt")
    for path, kind in _CONTAINER_MARKS:
        if host.exists(path):
            return (kind, path)
    if re.search(r"^flags\s*:.*\bhypervisor\b", cpuinfo, re.M):
        return ("vm", "cpuinfo")
    return ("none_seen", "")


# ── the hardware ─────────────────────────────────────────────────────────────

#: What vendors write in DMI when they write nothing.
_PLACEHOLDERS = re.compile(r"^(to be filled.*|default string|system product name|system version|not specified|"
                           r"none|o\.e\.m\.?|0+|x\.x+|1\.0|)$", re.I)


def _dmi(host: Host, name: str) -> str:
    try:
        value = host.read(f"/sys/class/dmi/id/{name}").strip()
    except OSError:
        return ""
    return "" if _PLACEHOLDERS.match(value) else value


def _machine(host: Host) -> object:
    parts = [_dmi(host, "sys_vendor"), _dmi(host, "product_name"), _dmi(host, "product_version")]
    if not parts[1]:
        parts = [_dmi(host, "board_vendor"), _dmi(host, "board_name"), ""]
    words = " ".join(p for p in parts if p)
    if words:
        return words
    try:
        # A Raspberry Pi, and the boards that say themselves through the device tree.
        return host.read("/proc/device-tree/model").strip("\0 \n") or NotRead("/proc/device-tree/model")
    except OSError:
        return NotRead("/sys/class/dmi/id")


def parse_cpuinfo(text: str) -> "tuple[str, int, int]":
    """(model, threads, cores); cores 0 when the file does not say them."""
    model, threads, cores = "", 0, set()
    physical = core = None
    for line in text.splitlines():
        key, _sep, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key == "processor":
            threads += 1
        elif key in ("model name", "Model", "Hardware", "cpu model") and not model:
            model = value
        elif key == "physical id":
            physical = value
        elif key == "core id":
            core = value
        elif not line.strip() and core is not None:
            cores.add((physical, core))
            physical = core = None
    if core is not None:
        cores.add((physical, core))
    return re.sub(r"\s+", " ", model), threads, len(cores)


def parse_meminfo(text: str) -> "tuple[int, int, int, int]":
    kb = {}
    for line in text.splitlines():
        m = re.match(r"(\w+):\s+(\d+)\s*kB", line)
        if m:
            kb[m.group(1)] = int(m.group(2)) * 1024
    return (kb.get("MemTotal", 0), kb.get("MemAvailable", kb.get("MemFree", 0)),
            kb.get("SwapTotal", 0), kb.get("SwapFree", 0))


#: Block devices that are not disks: loops, RAM, compressed swap, mappings, optical.
_NOT_A_DISK = re.compile(r"^(loop|ram|zram|dm-|sr|fd|nbd|md\d+p)")


def _disks(host: Host) -> object:
    try:
        names = host.listdir("/sys/block")
    except OSError as exc:
        return NotRead(_why(exc))
    out = []
    for name in names:
        if _NOT_A_DISK.match(name):
            continue
        base = f"/sys/block/{name}"
        try:
            size = int(host.read(f"{base}/size").strip() or 0) * 512
        except (OSError, ValueError) as exc:
            # v0.53.0 (B-095) — kept, its size said not read (it was left out).
            size = NotRead(_why(exc))
        if size == 0:
            continue
        model = ""
        for path in (f"{base}/device/model", f"{base}/device/name"):
            try:
                model = re.sub(r"\s+", " ", host.read(path)).strip()
            except OSError:
                continue
            if model:
                break

        def flag(path: str) -> "bool | None":
            try:
                return host.read(path).strip() == "1"
            except OSError:
                return None
        out.append((name, size, model, flag(f"{base}/queue/rotational"), flag(f"{base}/removable")))
    return out


#: File systems that hold data on a device (not /proc, tmpfs, overlays, snaps).
_DATA_FS = frozenset({"ext2", "ext3", "ext4", "xfs", "btrfs", "vfat", "exfat", "ntfs", "ntfs3", "fuseblk",
                      "f2fs", "zfs", "jfs", "reiserfs", "bcachefs", "nilfs2", "hfsplus"})


def _unescape(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def _filesystems(host: Host) -> object:
    try:
        text = host.read("/proc/self/mounts")
    except OSError as exc:
        return NotRead(_why(exc))
    out, seen = [], set()
    for line in text.splitlines():
        words = line.split()
        if len(words) < 3 or words[2] not in _DATA_FS:
            continue
        device, mount, fstype = words[0], _unescape(words[1]), words[2]
        if device in seen and fstype != "btrfs":
            continue                      # a bind mount: the same device, said once
        seen.add(device)
        try:
            size, used = host.statvfs(mount)
        except OSError as exc:
            out.append((mount, fstype, NotRead(_why(exc)), 0))
            continue
        if fstype == "btrfs" and any(o[2] == size and o[1] == "btrfs" for o in out):
            continue                      # btrfs subvolumes: one file system, said once
        out.append((mount, fstype, size, used))
    return out


#: lspci's classes the summary names (the others are counted).
_PCI_SHOWN = re.compile(r"^(VGA compatible controller|3D controller|Display controller|Ethernet controller|"
                        r"Network controller|Audio device|Multimedia audio controller|Non-Volatile memory controller|"
                        r"SATA controller|RAID bus controller|USB controller)$")


def parse_lspci(text: str) -> "list[tuple[str, str]]":
    out = []
    for line in text.splitlines():
        words = re.findall(r'"([^"]*)"', line)
        if len(words) >= 3 and _PCI_SHOWN.match(words[0]):
            out.append((words[0], f"{words[1]} {words[2]}".strip()))
    return out


def _pci(host: Host) -> object:
    if not host.which("lspci"):
        # Without lspci (pciutils), the devices' names are not known: only
        # how many /sys lists — said, never guessed from the bare numbers.
        try:
            return ("no_lspci", len(host.listdir("/sys/bus/pci/devices")))
        except OSError as exc:
            return NotRead(_why(exc))
    code, text = host.run(["lspci", "-mm"])
    if code != 0:
        return NotRead(text.strip().splitlines()[-1] if text.strip() else f"lspci: {code}")
    return parse_lspci(text)


# ── the network ──────────────────────────────────────────────────────────────

def parse_ip_addr(text: str) -> "list[tuple[str, str, list[str]]]":
    """``ip addr show`` (iproute2 and busybox write the same): each
    interface, its state and its addresses (loopback left out)."""
    out: "list[tuple[str, str, list[str]]]" = []
    for line in text.splitlines():
        m = re.match(r"\d+:\s+([^:@\s]+)(?:@\S+)?:\s+<([^>]*)>(.*)", line)
        if m:
            state = re.search(r"\bstate (\S+)", m.group(3))
            flags = m.group(2).split(",")
            out.append((m.group(1), state.group(1) if state else ("UP" if "UP" in flags else "DOWN"), []))
            continue
        m = re.match(r"\s+inet6?\s+(\S+)", line)
        if m and out:
            out[-1][2].append(m.group(1))
    return [i for i in out if i[0] != "lo"]


def _hex_ipv4(word: str) -> str:
    raw = bytes.fromhex(word)
    return ".".join(str(b) for b in reversed(raw))


def parse_route(text: str) -> str:
    for line in text.splitlines()[1:]:
        words = line.split()
        if len(words) >= 3 and words[1] == "00000000" and words[2] != "00000000":
            return _hex_ipv4(words[2])
    return ""


def parse_ipv6_route(text: str) -> str:
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 5 and words[0] == "0" * 32 and words[1] == "00" and words[4] != "0" * 32:
            hexa = words[4]
            import ipaddress
            return str(ipaddress.IPv6Address(bytes.fromhex(hexa)))
    return ""


def parse_resolv(text: str) -> "list[str]":
    return [line.split()[1] for line in text.splitlines()
            if line.split()[:1] == ["nameserver"] and len(line.split()) > 1]


def count_listening(tcp: str, udp: str) -> "tuple[int, int]":
    """The ports listened on: TCP in LISTEN (0A), UDP bound with no peer."""
    def ports(text: str, state: str) -> "set[str]":
        found = set()
        for line in text.splitlines()[1:]:
            words = line.split()
            if len(words) > 3 and words[3] == state and words[2].endswith(":0000"):
                found.add(words[1].rsplit(":", 1)[1])
        return found
    return len(ports(tcp, "0A")), len(ports(udp, "07"))


def _listening(host: Host) -> object:
    """(tcp, udp) listening ports, or NotRead. v0.53.0 (B-095) — a file that
    could not be read made "0 TCP · 0 UDP". An IPv6 table absent is no IPv6
    on this kernel (ipv6.disable=1): nothing to count, not a failed read."""
    texts = {}
    for path in ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"):
        try:
            texts[path] = host.read(path)
        except FileNotFoundError as exc:
            if not path.endswith("6"):
                return NotRead(f"{path}: {_why(exc)}")
            texts[path] = ""
        except OSError as exc:
            return NotRead(f"{path}: {_why(exc)}")
    return count_listening(texts["/proc/net/tcp"] + "\n" + texts["/proc/net/tcp6"],
                           texts["/proc/net/udp"] + "\n" + texts["/proc/net/udp6"])


# ── the security state ───────────────────────────────────────────────────────

#: The firewall services, as their managers name them.
FIREWALLS = ("ufw", "firewalld", "nftables", "iptables", "netfilter-persistent", "awall")

_SECURE_BOOT = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


def _firewall(host: Host, manager: str) -> object:
    if manager == "systemd":
        code, text = host.run(["systemctl", "is-active", *(f"{n}.service" for n in FIREWALLS)])
        states = text.split()
        if len(states) != len(FIREWALLS):
            return NotRead(text.strip().splitlines()[-1] if text.strip() else f"systemctl: {code}")
        return [(n, s) for n, s in zip(FIREWALLS, states, strict=True) if s not in ("inactive", "unknown")]
    if manager == "openrc":
        from bob import service_control as S
        code, text = host.run(["rc-status", "--servicelist"])
        if code != 0:
            return NotRead(text.strip().splitlines()[-1] if text.strip() else f"rc-status: {code}")
        states = S.parse_servicelist(text)
        return [(n, states[n]) for n in FIREWALLS if n in states]
    return NotRead("")


def _mac(host: Host, lsm: str) -> "list[tuple[str, str]]":
    out = []
    if host.exists("/sys/fs/selinux/enforce"):
        try:
            out.append(("SELinux", "enforcing" if host.read("/sys/fs/selinux/enforce").strip() == "1" else "permissive"))
        except OSError as exc:
            out.append(("SELinux", NotRead(_why(exc))))
    if "apparmor" in lsm.split(",") or host.exists("/sys/module/apparmor"):
        try:
            on = host.read("/sys/module/apparmor/parameters/enabled").strip() == "Y"
        except OSError as exc:
            out.append(("AppArmor", NotRead(_why(exc))))
        else:
            out.append(("AppArmor", "enabled" if on else "disabled"))
    for name in ("smack", "tomoyo"):
        if name in lsm.split(","):
            out.append((name.capitalize() if name == "smack" else "TOMOYO", "enabled"))
    return out


def _secure_boot(host: Host, uefi: bool) -> object:
    if not uefi:
        return NotRead("bios")
    try:
        raw = host.read_bytes(_SECURE_BOOT)
    except OSError as exc:
        return NotRead(_why(exc))
    # efivarfs: four bytes of attributes, then the variable (one byte, 1 = on).
    if len(raw) < 5:
        return NotRead(_SECURE_BOOT)
    return raw[4] == 1


_UPDATES = "/var/lib/update-notifier/updates-available"


def _updates(host: Host) -> object:
    try:
        text = host.read(_UPDATES)
    except OSError:
        return NotRead("")
    said = [line.strip() for line in text.splitlines() if line.strip()]
    return said or NotRead("")


# ── reading ──────────────────────────────────────────────────────────────────

def collect(host: "Host | None" = None, step=None, now=None) -> Summary:
    """Everything the summary says, read now. *step(i)* is called before
    each of :data:`STEPS`."""
    from datetime import datetime

    from bob import __version__
    host = host or Host()
    step = step or (lambda i: None)
    s = Summary()
    step(0)
    try:
        s.os = parse_os_release(host.read("/etc/os-release")) or NotRead("/etc/os-release")
    except OSError as exc:
        s.os = NotRead(_why(exc))
    u = host.uname()
    s.kernel, s.arch, s.hostname = u.release, u.machine, u.nodename
    s.manager = host.manager()
    try:
        s.uptime = parse_uptime(host.read("/proc/uptime"))
    except (OSError, ValueError, IndexError) as exc:
        s.uptime = NotRead(_why(exc))
    s.python, s.bob = platform.python_version(), __version__
    try:
        cpuinfo = host.read("/proc/cpuinfo")
    except OSError as exc:
        cpuinfo = ""
        s.cpu = NotRead(_why(exc))
    else:
        model, threads, cores = parse_cpuinfo(cpuinfo)
        s.cpu = (model, threads or (os.cpu_count() or 0), cores)
    s.virt = _virt(host, cpuinfo)
    s.machine = _machine(host)
    uefi = host.exists("/sys/firmware/efi")
    s.firmware = ("uefi" if uefi else "bios", _dmi(host, "bios_vendor"), _dmi(host, "bios_version"),
                  _dmi(host, "bios_date"))
    try:
        s.memory = parse_meminfo(host.read("/proc/meminfo"))
    except OSError as exc:
        s.memory = NotRead(_why(exc))
    s.disks = _disks(host)
    s.filesystems = _filesystems(host)
    try:
        lsm = host.read("/sys/kernel/security/lsm")
    except OSError:
        lsm = ""
    s.mac = _mac(host, lsm)
    s.secure_boot = _secure_boot(host, uefi)
    s.updates = _updates(host)
    try:
        s.audit = host.baseline()
    except Exception as exc:  # noqa: BLE001 — any unreadable baseline is said, not raised
        s.audit = NotRead(_why(exc))

    step(1)
    tool = host.package_tool()
    if tool in _COUNT:
        code, text = host.run(_COUNT[tool], timeout=30)
        s.packages = (tool, count_packages(tool, text)) if code == 0 else \
            NotRead(text.strip().splitlines()[-1] if text.strip() else f"{tool}: {code}")

    step(2)
    s.pci = _pci(host)

    step(3)
    if host.which("ip"):
        code, text = host.run(["ip", "addr", "show"])
        s.interfaces = parse_ip_addr(text) if code == 0 else NotRead(text.strip() or f"ip: {code}")
    else:
        s.interfaces = NotRead("ip")
    gateways = []
    for path, parse in (("/proc/net/route", parse_route), ("/proc/net/ipv6_route", parse_ipv6_route)):
        try:
            gateways.append(parse(host.read(path)))
        except FileNotFoundError as exc:
            # No IPv6 on this kernel: no IPv6 gateway to say. No IPv4 table:
            # not read (v0.53.0, B-095 — it was shown as "none").
            gateways.append("" if path.endswith("ipv6_route") else NotRead(_why(exc)))
        except (OSError, ValueError) as exc:
            gateways.append(NotRead(_why(exc)))
    s.gateway = tuple(gateways)
    try:
        servers = parse_resolv(host.read("/etc/resolv.conf"))
    except OSError as exc:
        s.dns = NotRead(_why(exc))
    else:
        if servers == ["127.0.0.53"]:
            # systemd-resolved's stub: the servers it asks are in its own file.
            try:
                upstream = parse_resolv(host.read("/run/systemd/resolve/resolv.conf"))
            except OSError:
                upstream = []
            servers = servers + [f"→ {x}" for x in upstream]
        s.dns = servers
    s.listening = _listening(host)

    step(4)
    s.firewall = _firewall(host, s.manager)
    s.at = (now or datetime.now)().astimezone().isoformat(timespec="seconds")
    return s


def step_texts(t, host: "Host | None" = None) -> "list[str]":
    """The loading screen's lines, each step named by what it reads."""
    host = host or Host()
    tool = host.package_tool()
    manager = host.manager()
    return [t("host_summary.loading.files"),
            t("host_summary.loading.packages", tool=tool) if tool else t("host_summary.loading.no_packages"),
            t("host_summary.loading.pci"),
            t("host_summary.loading.network"),
            t({"systemd": "host_summary.loading.firewall_systemd",
               "openrc": "host_summary.loading.firewall_openrc"}.get(manager, "host_summary.loading.firewall_none"))]


# ── rendering ────────────────────────────────────────────────────────────────

def size(n: int, t) -> str:
    """*n* bytes, in the binary unit that keeps it under 1024 (one decimal)."""
    value, unit = float(n), 0
    while value >= 1024 and unit < 5:
        value /= 1024
        unit += 1
    from bob import i18n
    text = f"{value:.1f}" if unit else f"{int(value)}"
    if i18n.current_lang() == "fr":
        text = text.replace(".", ",")
    return f"{text} {t(f'host_summary.unit.{unit}')}"


def duration(seconds: float, t) -> str:
    minutes = int(seconds) // 60
    days, hours, minutes = minutes // 1440, minutes % 1440 // 60, minutes % 60
    if days:
        return t("host_summary.uptime_days", days=days, hours=hours)
    return t("host_summary.uptime_hours", hours=hours, minutes=minutes)


def word(t, key: str, raw: str) -> str:
    """*raw* — a state as its tool writes it — in the locale's words, or
    as written when BOB has none for it (``t`` answers a missing key with
    ``[key]``)."""
    said = t(key)
    return raw if said in (key, f"[{key}]") else said


_FIREWALL_STATE = {"started": "active", "stopped": "inactive", "crashed": "failed"}


def bios_date(text: str) -> str:
    """DMI writes MM/DD/YYYY: written as an ISO date (the locale's form in French)."""
    m = re.fullmatch(r"(\d{2})/(\d{2})/(\d{4})", text)
    if not m:
        return text
    from bob import i18n
    from bob._python_support import display_date
    return display_date(f"{m.group(3)}-{m.group(1)}-{m.group(2)}", "fr" if i18n.current_lang() == "fr" else "en")


_MANAGER_NAME = {"systemd": "systemd", "openrc": "OpenRC"}


def _not_read(t, value: NotRead) -> str:
    return t("host_summary.not_read", why=value.why) if value.why else t("host_summary.not_read_bare")


#: Every label the summary writes: their longest sets the values' column.
LABELS = ("os", "kernel", "hostname", "manager", "uptime", "packages", "virt", "python", "bob", "machine",
          "firmware", "cpu", "memory", "swap", "disks", "filesystems", "pci", "interfaces", "gateway", "gateway6",
          "dns", "listening", "audit", "firewall", "mac", "secure_boot", "updates")


def value_column(t) -> int:
    """Where every value starts (asked by the user, 13 December 2026: the
    text after the colons aligned): after the longest label, two spaces on."""
    return 2 + max(len(t(f"host_summary.label.{k}")) for k in LABELS) + 2


def wrap(rows: "list[tuple[str, str]]", width: int, column: int) -> "list[tuple[str, str]]":
    """*rows* cut to *width*, never cut off: a labelled row goes on under its
    value (*column*), the others under their own first word."""
    import textwrap
    out: "list[tuple[str, str]]" = []
    for text, kind in rows:
        if len(text) <= width:
            out.append((text, kind))
            continue
        indent = len(text) - len(text.lstrip(" "))
        hang = column if indent == 2 and len(text) > column and text[column - 1] == " " else indent + 2
        hang = min(hang, max(0, width - 10))
        wrapper = textwrap.TextWrapper(width=width, subsequent_indent=" " * hang, break_on_hyphens=False,
                                       replace_whitespace=False)
        out += [(piece, kind) for piece in wrapper.wrap(text)]
    return out


def lines(s: Summary, t) -> "list[tuple[str, str]]":
    """The summary as rows (text, kind): a heading a block, a row a fact —
    "label  value"; what was not read in yellow, with why."""
    rows: "list[tuple[str, str]]" = []
    column = value_column(t)

    def head(key: str) -> None:
        if rows:
            rows.append(("", "body"))
        rows.append((t(f"host_summary.block.{key}"), "title"))

    def row(key: str, value, kind: str = "body") -> None:
        if isinstance(value, NotRead):
            value, kind = _not_read(t, value), "warn"
        rows.append((f"  {t(f'host_summary.label.{key}')}".ljust(column) + str(value), kind))

    def more(text: str, kind: str = "body") -> None:
        # A row's details, under its value.
        rows.append((" " * column + text, kind))

    head("system")
    row("os", s.os)
    row("kernel", f"{s.kernel} ({s.arch})" if s.arch else s.kernel)
    row("hostname", s.hostname)
    row("manager", _MANAGER_NAME.get(s.manager, s.manager) or t("host_summary.none_known"),
        "body" if s.manager else "warn")
    row("uptime", s.uptime if isinstance(s.uptime, NotRead) else duration(s.uptime, t))
    if s.packages is None:
        row("packages", t("host_summary.no_package_tool"), "info")
    elif isinstance(s.packages, NotRead):
        row("packages", s.packages)
    else:
        row("packages", t("host_summary.packages", count=s.packages[1], tool=s.packages[0]))
    if isinstance(s.virt, NotRead):
        row("virt", s.virt)
    else:
        kind, how = s.virt
        said = t(f"host_summary.virt.{kind}") if kind in ("none", "none_seen", "vm") else kind
        row("virt", f"{said} ({how})" if how and kind != "none_seen" else said)
    row("python", s.python)
    row("bob", s.bob)

    head("hardware")
    row("machine", s.machine)
    mode, vendor, version, date = s.firmware
    said = " ".join(x for x in (t(f"host_summary.firmware.{mode}"), vendor) if x)
    if version:
        said += ", " + t("host_summary.firmware_version", version=version)
    if date:
        said += f" ({bios_date(date)})"
    row("firmware", said)
    if isinstance(s.cpu, NotRead):
        row("cpu", s.cpu)
    else:
        model, threads, cores = s.cpu
        count = t("host_summary.cpu_cores", cores=cores, threads=threads) if cores else \
            t("host_summary.cpu_threads", threads=threads)
        row("cpu", f"{model} — {count}" if model else count)
    if isinstance(s.memory, NotRead):
        row("memory", s.memory)
    else:
        total, available, swap, swap_free = s.memory
        row("memory", t("host_summary.used_of", used=size(total - available, t), total=size(total, t)))
        row("swap", t("host_summary.used_of", used=size(swap - swap_free, t), total=size(swap, t))
            if swap else t("host_summary.none"))
    if isinstance(s.disks, NotRead):
        row("disks", s.disks)
    else:
        row("disks", str(len(s.disks)))
        for name, n, model, rotational, removable in s.disks:
            kind = {True: "hdd", False: "ssd", None: "unknown"}[rotational]
            words = [name, _not_read(t, n) if isinstance(n, NotRead) else size(n, t),
                     t(f"host_summary.disk.{kind}")]
            if removable:
                words.append(t("host_summary.disk.removable"))
            if model:
                words.append(model)
            more(" · ".join(words), "warn" if isinstance(n, NotRead) else "body")
    if isinstance(s.filesystems, NotRead):
        row("filesystems", s.filesystems)
    else:
        row("filesystems", str(len(s.filesystems)))
        for mount, fstype, n, used in s.filesystems:
            if isinstance(n, NotRead):
                more(f"{mount} ({fstype}) — {_not_read(t, n)}", "warn")
                continue
            share = round(used * 100 / n) if n else 0
            more(f"{mount} ({fstype}) — " + t("host_summary.used_of_share", used=size(used, t), total=size(n, t),
                                               share=share), "warn" if share >= 90 else "body")
    if isinstance(s.pci, NotRead):
        row("pci", s.pci)
    elif isinstance(s.pci, tuple):
        row("pci", t("host_summary.pci_no_lspci", count=s.pci[1]), "info")
    else:
        row("pci", str(len(s.pci)))
        for klass, name in s.pci:
            more(f"{t(_pci_label(klass))} {name}")

    head("network")
    if isinstance(s.interfaces, NotRead):
        row("interfaces", s.interfaces)
    else:
        row("interfaces", str(len(s.interfaces)))
        for name, state, addresses in s.interfaces:
            more(f"{name} — {word(t, f'host_summary.link.{state}', state)}",
                 "body" if state in ("UP", "UNKNOWN") else "info")
            for address in addresses:
                more(f"  {address}", "info")
    v4, v6 = s.gateway
    row("gateway", v4 or t("host_summary.none"))
    if v6:
        row("gateway6", v6)
    row("dns", s.dns if isinstance(s.dns, NotRead) else (", ".join(s.dns) or t("host_summary.none")))
    if isinstance(s.listening, NotRead):
        row("listening", s.listening)
    else:
        tcp, udp = s.listening
        row("listening", t("host_summary.listening", tcp=tcp, udp=udp))

    head("security")
    if s.audit is None:
        row("audit", t("host_summary.no_audit"), "info")
    elif isinstance(s.audit, NotRead):
        row("audit", s.audit)
    else:
        from bob import fixlog
        a = s.audit
        row("audit", t("host_summary.audit", score=a.score, date=fixlog.when(a.timestamp, t)),
            "warn" if a.alert_count or a.warn_count else "ok")
        more(t("host_summary.findings", alerts=a.alert_count, warnings=a.warn_count),
             "alert" if a.alert_count else ("warn" if a.warn_count else "ok"))
        if a.open_ports:
            more(t("host_summary.open_ports", ports=", ".join(a.open_ports)))
        if getattr(a, "partial", None):
            # v0.52.0 — a --check or --skip run writes the baseline too: its
            # score is of the domains it read, not of the host.
            more(t("host_summary.audit_partial"), "warn")
        if a.hostname and a.hostname != s.hostname:
            more(t("host_summary.audit_other_host", host=a.hostname), "warn")
    if isinstance(s.firewall, NotRead):
        row("firewall", s.firewall if s.firewall.why else t("host_summary.firewall_no_manager"), "warn")
    elif not s.firewall:
        row("firewall", t("host_summary.firewall_none"), "warn")
    else:
        row("firewall", ", ".join(
            f"{n} ({word(t, 'services_tui.state.' + _FIREWALL_STATE.get(st, st), st)})" for n, st in s.firewall),
            "ok" if any(st in ("active", "started") for _n, st in s.firewall) else "warn")
    more(t("host_summary.firewall_rules"), "info")
    if not s.mac:
        row("mac", t("host_summary.none"), "warn")
    for name, mode in s.mac:
        row("mac", f"{name} — {word(t, f'host_summary.mac.{mode}', mode)}" if not isinstance(mode, NotRead)
            else f"{name} — {_not_read(t, mode)}",
            "ok" if mode in ("enforcing", "enabled") else "warn")
    if isinstance(s.secure_boot, NotRead):
        row("secure_boot", t("host_summary.secure_boot_bios") if s.secure_boot.why == "bios" else s.secure_boot,
            "info" if s.secure_boot.why == "bios" else "warn")
    else:
        row("secure_boot", t("host_summary.on" if s.secure_boot else "host_summary.off"),
            "ok" if s.secure_boot else "warn")
    if isinstance(s.updates, NotRead):
        row("updates", t("host_summary.updates_unread"), "info")
    else:
        row("updates", s.updates[0])
        for line in s.updates[1:]:
            more(line)
    return rows


def _pci_label(klass: str) -> str:
    if klass in ("VGA compatible controller", "3D controller", "Display controller"):
        return "host_summary.pci.display"
    if klass in ("Ethernet controller", "Network controller"):
        return "host_summary.pci.network"
    if klass in ("Audio device", "Multimedia audio controller"):
        return "host_summary.pci.audio"
    if klass == "USB controller":
        return "host_summary.pci.usb"
    return "host_summary.pci.storage"
