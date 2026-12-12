"""v0.51.0 (B-076) — the services: listed, and started, stopped, restarted,
reloaded, enabled at boot or not, through the person's own sudo or doas.

Asked by the user (5 December 2026): "an information section on systemd,
where one could see the services installed, whether they run, and very
easily (a switch on/off) start them, stop them, restart them; systemd first,
then its counterparts in the other distributions". Decided with the user
(12 December 2026):

- **Where**: ``bob --manage-services``, the seventh entry of ``--bob-tui``
  (F8; F2 to F7 do not move).
- **What**: start, stop, restart (reload when the unit allows it), and
  enabled at boot or not. Masking is said, never proposed.
- **A net before a cut**: before ssh or the network is stopped, a timer
  starts it again after the timed rollback's delay (--manage-config's, 120 s
  by default) unless the person keeps the stop — as B-071 does for an sshd
  file. A firewall, a display manager, journald, D-Bus: what may follow
  named, a confirmation of its own, no timer.
- **Which**: the real services — enabled, disabled, masked, and whatever
  runs or failed; a key shows the rest (static units, templates, aliases).
  systemd only: OpenRC is said "not read yet" (planned for 0.52.0).

Every command is data (:class:`Command`), its line shown and its words run
from :meth:`Command.argv`; it runs through the person's own sudo or doas
(``team.run_prefix``), after a confirmation. Root runs none of them: it
writes each one to the admin journal (category ``services``) with the effect
it reads itself — a code 0 proves nothing (measured on Debian 13, systemd
257, 12 December 2026: ``systemctl enable`` on a static unit says why it
does nothing, and ends 0).

Measured on Debian 13 (systemd 257, a container, 12 December 2026):

- a timer armed with ``systemd-run`` starts a stopped ssh again at its
  deadline; stopping the timer before it cancels that;
- stopping ``ufw.service`` (ufw 0.36.2) runs ``ufw-init stop``: ufw's chains
  are emptied and the policies set to ACCEPT, while ``/etc/ufw/ufw.conf``
  still says ``ENABLED=yes``;
- ``list-units --all`` also lists units that are referenced and have no
  file (``not-found``): not installed, never shown.

Reading needs no root (``systemctl list-unit-files``, ``list-units``,
``show``: measured on Linux Mint 22.3, systemd 255, as an ordinary account).
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from bob._atomic import atomic_write
from bob.checks._run import path_exists
from bob.sysinfo import chown_to_sudo_user, ensure_user_dir, get_user_home

#: A service unit's name as BOB passes it to systemctl: never one that could
#: be read as an option, nor a pattern (systemctl expands ``*`` and ``?``).
UNIT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@\\-]{0,250}\.service")
#: The timer that starts a service again unless the stop is kept.
TIMER_PREFIX = "bob-service-undo-"
_TOKEN_RE = re.compile(r"[0-9a-f]{16}")
VERBS = ("start", "stop", "restart", "reload", "enable", "disable")

#: What the default list shows: a unit file one enables, disables or masks…
_LISTED_FILE_STATES = frozenset({"enabled", "enabled-runtime", "disabled", "masked", "masked-runtime"})
#: … and whatever runs, or failed.
_LISTED_ACTIVE = frozenset({"active", "activating", "reloading", "deactivating", "failed"})
_RUNNING = frozenset({"active", "activating", "reloading"})

#: What may cut the access, by unit name (without ``.service``): ssh and the
#: network. Stopping one arms the timer first.
ACCESS_UNITS = frozenset({"ssh", "sshd", "NetworkManager", "systemd-networkd", "networking", "wicked",
                          "dhcpcd", "connman", "iwd", "wpa_supplicant"})
FIREWALL_UNITS = frozenset({"ufw", "firewalld", "nftables", "netfilter-persistent", "iptables", "ip6tables",
                            "shorewall", "ferm"})
DISPLAY_UNITS = frozenset({"gdm", "gdm3", "lightdm", "sddm", "lxdm", "xdm", "display-manager", "greetd"})
CORE_UNITS = frozenset({"systemd-journald", "dbus", "dbus-broker", "systemd-logind"})
#: The verbs after which BOB names what may follow, and asks apart.
_WARNED = {"access": ("restart", "disable"), "firewall": ("stop", "disable"),
           "display": ("stop", "restart"), "core": ("stop", "restart")}

#: What the sheet reads of one unit (``systemctl show``).
SHOW_PROPERTIES = ("Id", "Names", "Description", "LoadState", "ActiveState", "SubState", "UnitFileState",
                   "UnitFilePreset", "FragmentPath", "TriggeredBy", "CanStart", "CanStop", "CanReload",
                   "RefuseManualStart", "RefuseManualStop", "MainPID", "ActiveEnterTimestamp", "ExecStop")


def manager() -> str:
    """The service manager this host runs: "systemd", "openrc" (not read
    yet) or "" (neither found)."""
    if os.path.isdir("/run/systemd/system") and shutil.which("systemctl"):
        return "systemd"
    if os.path.isdir("/run/openrc") or shutil.which("rc-service"):
        return "openrc"
    return ""


def _run(argv: "list[str]", timeout: int = 30) -> "tuple[int, str]":
    """*argv*'s code and output, never raising (a seam for the tests): the C
    locale, stdin closed."""
    env = dict(os.environ, LC_ALL="C", SYSTEMD_COLORS="0", SYSTEMD_PAGER="")
    try:
        done = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, errors="replace", timeout=timeout, check=False, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return done.returncode, done.stdout or ""


# ── the list ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Unit:
    """One service as the list shows it: ``file_state`` from the unit files
    ("" when systemd lists no file of it — an instance, a transient unit),
    ``load``, ``active``, ``sub`` and the description from the loaded units
    ("" when not loaded)."""

    name: str
    file_state: str = ""
    load: str = ""
    active: str = ""
    sub: str = ""
    description: str = ""
    #: In the person's selection and unknown to systemd here (said, never hidden).
    absent: bool = False

    @property
    def template(self) -> bool:
        return self.name.endswith("@.service")

    @property
    def running(self) -> bool:
        return self.active in _RUNNING

    def listed(self) -> bool:
        """In the default list: a unit file one enables, disables or masks
        (never a template), or a unit that runs or failed."""
        if self.active in _LISTED_ACTIVE:
            return True
        return self.file_state in _LISTED_FILE_STATES and not self.template


def parse_unit_files(text: str) -> "dict[str, str]":
    """``list-unit-files --type=service --no-legend --plain``: name → state."""
    out: "dict[str, str]" = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) >= 2 and UNIT_RE.fullmatch(words[0]):
            out[words[0]] = words[1]
    return out


def parse_units(text: str) -> "dict[str, tuple[str, str, str, str]]":
    """``list-units --type=service --all --no-legend --plain``: name → (load,
    active, sub, description). A leading glyph (● on a failed unit, should
    --plain not be honoured) is skipped."""
    out: "dict[str, tuple[str, str, str, str]]" = {}
    for line in text.splitlines():
        words = line.split()
        if words and not UNIT_RE.fullmatch(words[0]) and len(words[0]) == 1:
            words = words[1:]
        if len(words) >= 4 and UNIT_RE.fullmatch(words[0]):
            out[words[0]] = (words[1], words[2], words[3], " ".join(words[4:]))
    return out


def listing(run=None) -> "tuple[list[Unit], str]":
    """Every service systemd knows, sorted by name, and "" — or ([], what
    systemctl said) when it could not list them."""
    run = run or _run
    code, files = run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"])
    if code != 0:
        return [], _last_line(files) or f"systemctl: {code}"
    code, loaded = run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager",
                        "--plain"])
    if code != 0:
        return [], _last_line(loaded) or f"systemctl: {code}"
    states = parse_unit_files(files)
    units = parse_units(loaded)
    names = sorted(set(states) | set(units), key=lambda n: (n.lower(), n))
    return [Unit(n, states.get(n, ""), *units.get(n, ("", "", "", ""))) for n in names], ""


#: The list's views: the installed services (the default), the services one
#: enables, disables or masks and whatever runs, every unit.
VIEWS = ("installed", "services", "all")


def visible(units: "list[Unit]", view: str, packages: "dict[str, str] | None" = None,
            mine: "list[str] | None" = None) -> "list[Unit]":
    """*units* as *view* shows them; "installed" needs *packages*
    (:func:`installed`), "mine" the person's selection (:func:`load_selection`):
    each one of it, by name — one systemd does not know here as absent."""
    if view == "mine":
        by_name = {u.name: u for u in units}
        return [by_name.get(name) or Unit(name, absent=True) for name in sorted(set(mine or ()))]
    if view == "all":
        return list(units)
    if view == "installed":
        return [u for u in units if u.name in (packages or {}) and not u.template]
    return [u for u in units if u.listed()]


def _last_line(text: str) -> str:
    lines = [x.strip() for x in (text or "").splitlines() if x.strip()]
    return lines[-1] if lines else ""


# ── my selection ─────────────────────────────────────────────────────────────
#
# Asked by the user (12 December 2026): "a view one customises, where one
# selects the services one cares most about". Decided the same day: a key on
# the list adds or removes the service under the cursor; the selection is the
# list's first view and its landing one when not empty; kept for each account
# (the calling one under sudo, as the rest of the analysis) in
# ~/.config/bob/services.conf, a unit name a line. A line BOB cannot read as
# a unit name is kept as it is, and said.

#: The file; a seam (tests/conftest.py points it out of the host).
SELECTION = get_user_home() / ".config" / "bob" / "services.conf"


@dataclass
class Selection:
    """The person's selection: the unit names, the lines kept unread, the
    reason it could not be read ("" when read, or when there is none yet)."""

    names: "list[str]"
    kept: "list[str]"
    error: str = ""


def load_selection(path: "Path | None" = None) -> Selection:
    """The selection as the file says it; none yet is an empty one."""
    path = path or SELECTION
    if not path_exists(path):
        return Selection([], [])
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return Selection([], [], str(exc) or type(exc).__name__)
    names: "list[str]" = []
    kept: "list[str]" = []
    for line in text.splitlines():
        word = line.strip()
        if UNIT_RE.fullmatch(word):
            if word not in names:
                names.append(word)
        elif word:
            kept.append(line)
    return Selection(names, kept)


def save_selection(selection: Selection, path: "Path | None" = None) -> None:
    """Written whole, atomically, 0600 — the lines kept unread first, as they
    were. OSError when it cannot be."""
    path = path or SELECTION
    ensure_user_dir(path.parent, mode=0o700)
    atomic_write(path, "".join(f"{line}\n" for line in selection.kept + selection.names), mode=0o600)
    chown_to_sudo_user(path)


def toggled(selection: Selection, name: str) -> Selection:
    """*selection* with *name* added, or removed when it was there."""
    names = [n for n in selection.names if n != name]
    if len(names) == len(selection.names):
        names.append(name)
    return Selection(names, list(selection.kept))


# ── installed: by a package other than systemd, or by hand ─────────────────
#
# Asked by the user (12 December 2026): "an option to show only the
# installed services" — decided the same day: the default view; a unit file
# owned by an installed package other than systemd's own, or by none (laid by
# hand), never one under /run (generated, transient); a unit masked by its
# own package (a link to /dev/null) is not installed. Measured the same day:
# ``dpkg-query -S`` prints "package: path" and, on Debian 12, knows
# /bin/bash and not /usr/bin/bash (the other spelling is asked too);
# ``rpm -q --qf '[%{FILENAMES}\t%{=NAME}\n]' -f`` each file of each owning
# package (Fedora 44); ``pacman -Qo`` "path is owned by package version"
# (Arch). Masked: systemd gives the link (Debian 13: FragmentPath=
# /usr/lib/systemd/system/hwclock.service, a link to /dev/null).

#: Where packages lay unit files: a masked unit's own file is looked for here.
VENDOR_DIRS = ("/usr/lib/systemd/system", "/lib/systemd/system", "/usr/local/lib/systemd/system")


def systemd_package(name: str) -> bool:
    """systemd's own packages: systemd, systemd-*, udev (Debian's)."""
    base = name.split(":", 1)[0].strip()
    return base == "systemd" or base.startswith("systemd-") or base == "udev"


def parse_blocks(text: str) -> "list[dict[str, str]]":
    """``systemctl show`` of several units: one dict a unit."""
    out, block = [], {}
    for line in text.splitlines() + [""]:
        if not line.strip():
            if block:
                out.append(block)
            block = {}
            continue
        key, sep, value = line.partition("=")
        if sep:
            block.setdefault(key, value.strip())
    return out


#: Seams of :func:`unit_files` (the tests give the host's files their own).
_realpath = os.path.realpath
_lexists = os.path.lexists


def unit_files(names: "list[str]", run=None, real=None, exists=None) -> "dict[str, str]":
    """Each unit's own file (name → path), what a package would own: its
    fragment, the script a generator read (SourcePath), a masked unit's
    file in the packages' folders; none for a unit under /run or masked by
    its own package. A template is not asked (systemctl show refuses the
    whole call: measured on Debian 13). *real*, *exists*: seams."""
    run = run or _run
    real = real or _realpath
    exists = exists or _lexists
    wanted = [n for n in names if UNIT_RE.fullmatch(n) and not n.endswith("@.service")]
    if not wanted:
        return {}
    code, text = run(["systemctl", "show", "--no-pager", "-p", "Id,FragmentPath,SourcePath,LoadState", *wanted])
    if code != 0:
        return {}
    out: "dict[str, str]" = {}
    for b in parse_blocks(text):
        name, path = b.get("Id", ""), b.get("FragmentPath", "")
        if b.get("SourcePath") and path.startswith("/run/"):
            path = b["SourcePath"]
        if b.get("LoadState") == "masked" or (path and real(path) == "/dev/null"):
            path = next((p for p in (os.path.join(d, name) for d in VENDOR_DIRS)
                         if exists(p) and real(p) != "/dev/null"), "")
        if name and path and not path.startswith("/run/") and path != "/dev/null":
            out[name] = path
    return out


def _other_spelling(path: str) -> str:
    """/lib/… for /usr/lib/… and back (a merged /usr; dpkg knows one)."""
    for short, long in (("/lib/", "/usr/lib/"), ("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/")):
        if path.startswith(long):
            return short + path[len(long):]
        if path.startswith(short):
            return long + path[len(short):]
    return ""


def owners(paths: "list[str]", run=None, which=None) -> "tuple[dict[str, str], str]":
    """Each path's package ("" when no package owns it), and the tool asked
    — or ({}, "") when the host has none of dpkg-query, rpm, pacman."""
    run = run or _run
    which = which or shutil.which
    paths = sorted(set(paths))
    found: "dict[str, str]" = {}
    if not paths:
        return {}, ""
    if which("dpkg-query"):
        def ask(asked: "list[str]") -> "dict[str, str]":
            got: "dict[str, str]" = {}
            _code, text = run(["dpkg-query", "-S", *asked])
            for line in text.splitlines():
                if line.startswith(("diversion by", "dpkg-query:")) or ": " not in line:
                    continue
                pkgs, path = line.rsplit(": ", 1)
                got[path.strip()] = pkgs.split(",")[0].strip()
            return got
        found = ask(paths)
        others = {_other_spelling(p): p for p in paths if p not in found and _other_spelling(p)}
        if others:
            found.update({others[k]: v for k, v in ask(sorted(others)).items() if k in others})
        tool = "dpkg-query"
    elif which("rpm"):
        _code, text = run(["rpm", "-q", "--qf", "[%{FILENAMES}\t%{=NAME}\n]", "-f", *paths])
        # Every file of each owning package comes: only the paths asked are kept, below.
        for line in text.splitlines():
            path, sep, name = line.partition("\t")
            if sep:
                found.setdefault(path, name.strip())
        tool = "rpm"
    elif which("pacman"):
        _code, text = run(["pacman", "-Qo", *paths])
        for line in text.splitlines():
            m = re.fullmatch(r"(/.*) is owned by (\S+) \S+", line.strip())
            if m:
                found[m.group(1)] = m.group(2)
        tool = "pacman"
    else:
        return {}, ""
    return {p: found.get(p, "") for p in paths}, tool


def installed(units: "list[Unit]", run=None, which=None, real=None, exists=None) -> "tuple[dict[str, str], str]":
    """The installed services — name → its package ("" laid by hand) — and
    the tool that said so; ({}, "") when no package tool answers."""
    files = unit_files([u.name for u in units if u.load != "not-found" or u.file_state], run, real, exists)
    owned, tool = owners(list(files.values()), run, which)
    if not tool:
        return {}, ""
    out = {}
    for name, path in files.items():
        package = owned.get(path, "")
        if package and systemd_package(package):
            continue
        out[name] = package
    return out, tool


# ── one service ──────────────────────────────────────────────────────────────

def parse_show(text: str) -> "dict[str, str]":
    """``systemctl show -p …``: property → value (the first of each)."""
    out: "dict[str, str]" = {}
    for line in text.splitlines():
        key, sep, value = line.partition("=")
        if sep and key and key not in out:
            out[key] = value.strip()
    return out


def details(unit: str, run=None) -> "dict[str, str]":
    """What systemd says of *unit* ({} when it could not be read)."""
    if not UNIT_RE.fullmatch(unit):
        return {}
    run = run or _run
    code, text = run(["systemctl", "show", unit, "--no-pager", "-p", ",".join(SHOW_PROPERTIES)])
    return parse_show(text) if code == 0 else {}


def exec_stop(d: "dict[str, str]") -> str:
    """The unit's stop command, as systemd holds it (``argv[]=…``), or ""."""
    m = re.search(r"argv\[\]=([^;]*)", d.get("ExecStop", ""))
    return m.group(1).strip() if m else ""


def names(d: "dict[str, str]", unit: str) -> "set[str]":
    """The unit's names without ``.service`` (an alias says what it is:
    ``sshd.service`` is Debian's ``ssh.service``)."""
    words = (d.get("Names") or unit).split() + [unit]
    return {w[: -len(".service")] for w in words if w.endswith(".service")}


def kind(d: "dict[str, str]", unit: str) -> str:
    """"access" (ssh, the network), "firewall", "display", "core" or ""."""
    n = names(d, unit)
    for label, group in (("access", ACCESS_UNITS), ("firewall", FIREWALL_UNITS),
                         ("display", DISPLAY_UNITS), ("core", CORE_UNITS)):
        if n & group:
            return label
    return ""


def _yes(d: "dict[str, str]", key: str) -> bool:
    return d.get(key, "") == "yes"


def offered(d: "dict[str, str]", unit: str) -> "list[str]":
    """The verbs the sheet offers for *unit*, in :data:`VERBS`' order.
    Nothing on a template, a masked unit, or one systemd could not load."""
    if not d or unit.endswith("@.service") or d.get("LoadState") != "loaded":
        return []
    active = d.get("ActiveState", "")
    running = active in _RUNNING
    out = []
    if not running and _yes(d, "CanStart") and not _yes(d, "RefuseManualStart"):
        out.append("start")
    if running and _yes(d, "CanStop") and not _yes(d, "RefuseManualStop"):
        out.append("stop")
    if running and _yes(d, "CanStart") and _yes(d, "CanStop") \
            and not _yes(d, "RefuseManualStart") and not _yes(d, "RefuseManualStop"):
        out.append("restart")
    if running and _yes(d, "CanReload"):
        out.append("reload")
    state = d.get("UnitFileState", "")
    if state == "disabled":
        out.append("enable")
    elif state == "enabled":
        out.append("disable")
    return out


def armed(k: str, verb: str) -> bool:
    """Whether *verb* arms the timer first: stopping ssh or the network."""
    return k == "access" and verb == "stop"


def warned(k: str, verb: str) -> bool:
    """Whether *verb* names what may follow and asks apart (no timer)."""
    return verb in _WARNED.get(k, ())


def catalogue() -> "dict[str, object]":
    """The services BOB knows (``services.json`` and its plugins), by unit
    name without ``.service`` — {} when unread."""
    from bob.registry import ServiceRegistry
    try:
        registry = ServiceRegistry.load()
    except (OSError, ValueError):
        return {}
    out: "dict[str, object]" = {}
    for service in registry.all():
        for name in service.services:
            out.setdefault(name, service)
    return out


def known(unit: str, d: "dict[str, str] | None", by_name: "dict[str, object]") -> "object | None":
    """The catalogue's entry of *unit* (by any of its names), or None."""
    for name in sorted(names(d or {}, unit)):
        if name in by_name:
            return by_name[name]
    return None


def security(unit: str) -> bool:
    """One of the security services the audit expects running once enabled
    (bob/checks/services_state.py: one point each, three at most)."""
    from bob.checks.services_state import SECURITY_SERVICES
    base = unit[: -len(".service")] if unit.endswith(".service") else unit
    return base.lower() in SECURITY_SERVICES


def display_sessions(dm: "set[str]", run=None) -> "int | None":
    """How many login sessions a display manager named in *dm* opened
    (``loginctl``: each session's Service); None when unread."""
    run = run or _run
    code, text = run(["loginctl", "list-sessions", "--no-legend", "--no-pager"])
    if code != 0:
        return None
    count = 0
    for line in text.splitlines():
        words = line.split()
        if not words or not words[0].isalnum():
            continue
        code, props = run(["loginctl", "show-session", words[0], "-p", "Service", "--no-pager"])
        if code == 0 and parse_show(props).get("Service", "") in dm:
            count += 1
    return count


# ── the commands ─────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Command:
    """One command the screen runs, as data: an action on a unit
    (``verb``, ``unit``), the timer armed before a stop (``verb`` "arm",
    ``token``, ``unit``, ``when`` the deadline as systemd-run takes it), or
    the stop kept (``verb`` "keep", ``token``)."""

    verb: str
    unit: str = ""
    token: str = ""
    when: str = ""
    systemctl: str = "systemctl"

    def timer(self) -> str:
        return f"{TIMER_PREFIX}{self.token}"

    def argv(self) -> "list[str]":
        """The words run, without sudo or doas."""
        if self.verb == "arm":
            return ["systemd-run", "--quiet", f"--unit={self.timer()}", self.when,
                    "--timer-property=AccuracySec=1s",
                    "--description=BOB: started again unless the stop is kept",
                    self.systemctl, "start", self.unit]
        if self.verb == "keep":
            return ["systemctl", "stop", self.timer() + ".timer"]
        return ["systemctl", self.verb, self.unit]

    def runnable(self) -> bool:
        if self.verb == "keep":
            return bool(_TOKEN_RE.fullmatch(self.token))
        if not UNIT_RE.fullmatch(self.unit) or self.unit.endswith("@.service"):
            return False
        if self.verb == "arm":
            return bool(_TOKEN_RE.fullmatch(self.token)) and bool(_WHEN_RE.fullmatch(self.when)) \
                and self.systemctl in SYSTEMCTL_PATHS
        return self.verb in VERBS

    @classmethod
    def from_argv(cls, argv) -> "Command | None":
        """The command *argv* is — one of these forms — or None: what root
        accepts to write to the journal."""
        if not isinstance(argv, list) or not all(isinstance(w, str) for w in argv):
            return None
        command = None
        if len(argv) == 3 and argv[:2] == ["systemctl", "stop"] and argv[2].startswith(TIMER_PREFIX) \
                and argv[2].endswith(".timer"):
            command = cls("keep", token=argv[2][len(TIMER_PREFIX):-len(".timer")])
        elif len(argv) == 3 and argv[0] == "systemctl" and argv[1] in VERBS:
            command = cls(argv[1], argv[2])
        elif len(argv) == 9 and argv[0] == "systemd-run" and argv[1] == "--quiet" \
                and argv[2].startswith("--unit=" + TIMER_PREFIX) and argv[7] == "start":
            command = cls("arm", unit=argv[8], token=argv[2][len("--unit=" + TIMER_PREFIX):], when=argv[3],
                          systemctl=argv[6])
        if command is None or not command.runnable() or command.argv() != argv:
            return None
        return command


_WHEN_RE = re.compile(r"--on-(startup|active)=[0-9]{1,9}s")


#: Where systemctl is (merged /usr, or not): the timer runs only one of these.
SYSTEMCTL_PATHS = ("/usr/bin/systemctl", "/bin/systemctl")


def systemctl_path() -> str:
    """systemctl's absolute path, for the timer (systemd-run is given one):
    one of :data:`SYSTEMCTL_PATHS`, the first that exists."""
    return next((p for p in SYSTEMCTL_PATHS if os.path.exists(p)), SYSTEMCTL_PATHS[0])


def rollback_seconds() -> int:
    """The timed rollback's delay, --manage-config's (120 s when unread)."""
    try:
        from bob.config_files import load_settings
        return int(load_settings().rollback)
    except (OSError, ValueError, AttributeError):
        return 120


def arm_command(unit: str, seconds: int) -> Command:
    """The timer that starts *unit* again in *seconds*: its deadline on
    systemd's own clock (bob/config_rollback.py: a ``daemon-reload`` starts
    an ``--on-active`` timer over, measured on Ubuntu 26.04)."""
    from bob.config_rollback import _when
    return Command("arm", unit, token=secrets.token_hex(8), when=_when(seconds), systemctl=systemctl_path())


# ── the effect, and the journal ─────────────────────────────────────────────

def effect(command: Command, d: "dict[str, str]", before: "dict[str, str] | None" = None) -> str:
    """Whether *command* shows in what systemd says now (*d*): "done",
    "not_done", or "unmeasured" (a reload changes no state BOB reads).
    *before*: what it said before, for a restart (a new start time)."""
    active = d.get("ActiveState", "")
    state = d.get("UnitFileState", "")
    if command.verb == "start":
        return "done" if active in _RUNNING else "not_done"
    if command.verb == "stop":
        return "done" if active in ("inactive", "failed") else "not_done"
    if command.verb == "restart":
        if active not in _RUNNING:
            return "not_done"
        if before and before.get("ActiveEnterTimestamp") and \
                before.get("ActiveEnterTimestamp") == d.get("ActiveEnterTimestamp"):
            return "not_done"
        return "done"
    if command.verb == "enable":
        return "done" if state in ("enabled", "enabled-runtime") else "not_done"
    if command.verb == "disable":
        return "done" if state == "disabled" else "not_done"
    return "unmeasured"


def timer_effect(command: Command, run=None) -> str:
    """The timer armed ("arm": it waits) or gone ("keep")."""
    run = run or _run
    code, text = run(["systemctl", "show", command.timer() + ".timer", "--no-pager", "-p", "ActiveState"])
    active = parse_show(text).get("ActiveState", "") if code == 0 else ""
    if command.verb == "arm":
        return "done" if active == "active" else "not_done"
    return "done" if active in ("inactive", "") else "not_done"


def measured(command: Command, run=None, before: "dict[str, str] | None" = None) -> str:
    """:func:`effect` or :func:`timer_effect`, read now."""
    if command.verb in ("arm", "keep"):
        return timer_effect(command, run)
    return effect(command, details(command.unit, run), before)


def asked(verb: str, unit: str, *, t, ask=None, say=None) -> bool:
    """Served (a dialog) — before a command on a service: the team's
    perimeter (``services``), as root reads the declaration. True: go on."""
    from bob import team
    if verb not in VERBS or not UNIT_RE.fullmatch(unit or ""):
        raise ValueError("not a service command BOB proposes")
    return team.gate("services", "service", t, ask=ask, say=say)


def ran(command: "list[str]", code: int, *, t, say=None) -> str:
    """Served (a dialog) — a command the screen ran through the person's own
    sudo or doas, written to the admin journal (category ``services``): its
    words, recognised as one BOB proposes, its exit code as the screen sent
    it, and the effect root reads itself. Root runs nothing here."""
    from bob import journals
    cmd = Command.from_argv(list(command))
    if cmd is None or type(code) is not int:
        raise ValueError("not a service command BOB proposes")
    done = measured(cmd)
    journals.record("services", "service", say=say, op=cmd.verb, unit=cmd.unit, token=cmd.token,
                    value=" ".join(cmd.argv()), rc=code, effect=done)
    return done
