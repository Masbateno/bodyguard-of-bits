"""v0.45.0 (B-048) — the configuration files BOB audits, opened, edited, kept.

Asked by the user (23 November 2026), its safeguards decided with the user the
same day, its scope on 29 November 2026: SSH, ``.bashrc`` (the caller's own and
the system's), the package sources (apt first) and Samba, in ``bob
--manage-config``.

For each tool, the files the service really reads (``Include`` followed), the
missing ones, the unreadable ones. Editing never writes a file the tool would
refuse:

1. root reads the file and its digest;
2. a child, become the calling account, writes the text in a private folder of
   its own, runs the editor there and sends the new text back through a pipe —
   the caller never holds a handle on root's file (as bob/notepads.py does);
3. root validates the new text on a copy (``sshd -t -f``, ``bash -n``,
   ``apt-get … indextargets``, ``testparm -s`` — whose warnings count: it
   exits 0 on an unknown parameter, measured on the Mint, 29 November 2026);
   refused, nothing is installed;
4. the file is read again: changed since it was opened, nothing is installed;
5. the text it had is kept as a copy (on by default, a number to keep, the
   oldest removed — written), timestamped, its author named;
6. the new text is installed atomically, owner, mode, SELinux context and ACL
   kept; the change written to the admin journal (category ``fichiers``) with
   the digests before and after, never the text;
7. nothing is restarted: the reload is proposed, and run only when confirmed.

The caller's own ``~/.bashrc`` is the caller's: read, edited, validated, kept
and written under that account alone, its copies in its own home.

Like every module above bob/tui, this one never imports curses.
"""

from __future__ import annotations

import difflib
import errno
import glob
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from bob._atomic import write_all

#: The tools, in the order of the screen.
TOOLS = ("ssh", "bashrc", "sources", "samba", "cups", "kernel", "grub", "nftables", "ufw")
#: The team attribute each tool's root files need (the caller's own ~/.bashrc
#: needs none: it is theirs).
ATTRIBUTES = {tool: f"edit:{tool}" for tool in TOOLS}
#: Where the settings live, root's, read by everyone (seams for the tests).
SETTINGS = Path("/etc/bob/config-files.conf")
COPIES_DIR = Path("/var/lib/bob/config-copies")
#: Under the caller's home, for their own ~/.bashrc.
USER_COPIES = Path(".local/share/bob/config-copies")
COPIES_DEFAULT = 5
COPIES_CHOICES = (0, 3, 4, 5, 6, 8, 10)
_SETTINGS_UID = 0
_MAX = 1 << 20
_TIMEOUT = 20
#: v0.51.0 — grub.cfg's making: os-prober looks at every disk.
_GRUB_TIMEOUT = 300
#: Where an edited file, or a path given for one, may be: what only root writes.
_ROOT_TREES = ("/etc/", "/usr/etc/")
#: v0.59.0 (B-125, lot 2) — where a pristine copy of a package's file sits on
#: disk, read offline: systemd's factory-reset tree, then the split /usr vendor
#: tree (openSUSE, newer distributions). apt keeps the .deb a conffile came in.
_FACTORY_ETC = "/usr/share/factory/etc"
_USR_ETC = "/usr/etc"
_APT_ARCHIVES = "/var/cache/apt/archives"
_SSH_DIR = Path("/etc/ssh")
_SSHD_CONFIG = Path("/etc/ssh/sshd_config")
_SSHD_VENDOR = Path("/usr/etc/ssh/sshd_config")
_SMB_CONF = Path("/etc/samba/smb.conf")
#: v0.51.0 (asked by the user, 12 December 2026) — CUPS: cupsd.conf (the
#: server: what it listens on, who may print, administer) and cups-files.conf
#: (its files, its groups). printers.conf is cupsd's own, rewritten by it:
#: never listed for an edit.
_CUPSD_CONF = Path("/etc/cups/cupsd.conf")
_CUPS_FILES = Path("/etc/cups/cups-files.conf")
#: v0.51.0 — the kernel's files (sysctl.d(5), modprobe.d(5)): /etc only, the
#: administrator's; the system's own (/usr/lib) are shown by the settings'
#: and modules' screens, never edited here.
_SYSCTL_CONF_MAIN = Path("/etc/sysctl.conf")
_SYSCTL_D = Path("/etc/sysctl.d")
_MODPROBE_D = Path("/etc/modprobe.d")
_SSH_CONFIG = Path("/etc/ssh/ssh_config")
#: v0.58.0 (user, 21 December 2026) — the ssh drop-in directories whose
#: ``*.conf`` ``bob --manage-config`` may delete; the main ``sshd_config`` /
#: ``ssh_config`` live in ``/etc/ssh`` itself, so they are never among them.
_SSHD_CONFIG_D = Path("/etc/ssh/sshd_config.d")
_SSH_CONFIG_D = Path("/etc/ssh/ssh_config.d")
_SSH_KNOWN_HOSTS = Path("/etc/ssh/ssh_known_hosts")
_BASHRC_SYSTEM = (Path("/etc/bash.bashrc"), Path("/etc/bashrc"), Path("/etc/bash/bashrc"))
_PROFILE = Path("/etc/profile")
_PROFILE_D = Path("/etc/profile.d")
_BASH_LOGOUT = (Path("/etc/bash.bash_logout"), Path("/etc/bash/bash_logout"))
#: v0.50.0 (B-077, decided with the user, 6 December 2026) — the file the
#: assisted edit of bash writes for every account: BOB's own, never one of the
#: distribution's; /etc/profile reads it (login shells only on Debian, Ubuntu,
#: Mint — measured after each write). Always listed: BOB may create it.
BOB_PROFILE_NAME = "bob.sh"
#: v0.59.0 (B-126 lot 1) — the nftables script the host loads at boot. The
#: path is taken from nftables.service's ExecStart (``nft -f <path>``), since
#: it is not /etc/nftables.conf everywhere (Fedora: /etc/sysconfig/nftables.conf;
#: openSUSE Leap 16 ships none); this default is the repair of last resort.
_NFTABLES_CONF = Path("/etc/nftables.conf")
#: Where nftables.service may be defined, highest precedence first. Read as a
#: file, not through ``systemctl``, so listing the tool on the home screen
#: forks nothing (a subprocess per render; measured as noise in the tests).
_NFTABLES_UNITS = (Path("/etc/systemd/system/nftables.service"),
                   Path("/usr/lib/systemd/system/nftables.service"),
                   Path("/lib/systemd/system/nftables.service"))


def bob_profile() -> Path:
    return _PROFILE_D / BOB_PROFILE_NAME


def nftables_conf_path() -> Path:
    """The nftables script ``bob --manage-config`` edits: the file
    ``nftables.service`` loads (its ExecStart's ``nft -f <path>``), read from
    the unit file, or :data:`_NFTABLES_CONF` when no unit names one. The first
    unit that exists decides (its drop-ins aside)."""
    for unit in _NFTABLES_UNITS:
        try:
            text = unit.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(r"^ExecStart=.*?\bnft\b.*?\s-f\s+(\S+)", text, re.MULTILINE)
        if m:
            return Path(m.group(1).strip('"'))
        break
    return _NFTABLES_CONF
#: v0.45.0 (the user, 29 November 2026: "every configuration file, server,
#: client…") — a login shell's files in the order bash reads them, then the
#: rest; ``.bashrc`` always listed (BOB may create it).
_OWN_BASH = (".bash_profile", ".bash_login", ".profile", ".bashrc", ".bash_logout")
#: Read by sh as well as bash: checked by both.
_SH_READ = (".profile", "profile")
_APT_LIST = Path("/etc/apt/sources.list")
_APT_PARTS = Path("/etc/apt/sources.list.d")
_APT_PREFS = Path("/etc/apt/preferences")
_APT_PREFS_D = Path("/etc/apt/preferences.d")
_APT_CONF = Path("/etc/apt/apt.conf")
_APT_CONF_D = Path("/etc/apt/apt.conf.d")
_HEADER = ("# BOB — the configuration files of bob --manage-config: copies kept, paths\n"
           "# changed or added. Written by BOB, not by hand (a change by hand is seen).\n")
#: The settings' paths that the audit follows too (the screen and the audit
#: must not contradict each other — decided with the user, 23 November 2026).
AUDITED = ("ssh", "samba")


class ConfigError(Exception):
    """Why nothing was done: *key* under ``config_files.err``, *vars* fill it."""

    def __init__(self, key: str, **vars_: object) -> None:
        super().__init__(key)
        self.key = key
        self.vars = vars_


def _root() -> bool:
    """Whether BOB acts as root here (a seam for the tests)."""
    return os.geteuid() == 0


def _require_caller_full_sudo() -> None:
    """v0.55.0 (B-107) — root writes a system file only for an account whose
    sudo or doas rules grant everything, as a native sysctl fix is
    (bob/fixes.apply_native_for_caller). Measured on a real Mint (18 December
    2026): an account limited to ``sudo bob``, no team, had root write
    /etc/bash.bashrc with text it chose — root runs it at its next interactive
    shell. Reached only from the split's child (``edit_begin``,
    ``restore_asked``), so an invoker always exists; the account is read here,
    in root's own environment, never sent by the child. Unreadable rules
    refuse too — a write is not made on a guess — but with their own message
    (v0.55.0, B-111): rules that could not be read (``None``) say "try again",
    not "you may not", so a full-sudo administrator whose ``sudo -l`` was
    transiently slow or failing (seen on a real Mint) is not told it lacks a
    right it has. A full-sudo administrator is otherwise unaffected; a true
    root login does not pass here (``edit`` writes direct)."""
    from bob import team
    from bob._privilege import privilege_prefix
    from bob.sysinfo import invoking_user_name
    account = invoking_user_name()
    verdict = team.full_sudo(account) if account else False
    if verdict is True:
        return
    key = "sudo_rules_unreadable" if verdict is None else "needs_full_sudo"
    raise ConfigError(key, account=account or "?", tool=privilege_prefix())


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# Settings: copies, a tool's main path, files added
# ---------------------------------------------------------------------------

@dataclass
class Settings:
    copies: int = COPIES_DEFAULT
    #: v0.48.0 (B-071) — seconds before an sshd file reloaded comes back by
    #: itself, unless kept (bob/config_rollback.py).
    rollback: int = 120
    paths: "dict[str, str]" = field(default_factory=dict)
    added: "dict[str, list[str]]" = field(default_factory=dict)
    unread: "list[str]" = field(default_factory=list)


def parse_settings(text: str) -> Settings:
    s = Settings()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, sep, value = line.partition(":")
        words, value = name.split(), value.strip()
        if sep and words == ["rollback"]:
            from bob import config_rollback as R
            if value.isdigit() and R.SECONDS_MIN <= int(value) <= R.SECONDS_MAX:
                s.rollback = int(value)
            else:
                s.unread.append(raw)
        elif sep and words == ["copies"]:
            if value == "off":
                s.copies = 0
            elif value.isdigit() and 1 <= int(value) <= 99:
                s.copies = int(value)
            else:
                s.unread.append(raw)
        elif sep and len(words) == 2 and words[0] in ("path", "add") and words[1] in TOOLS and value:
            if not safe_path(value):
                s.unread.append(raw)
            elif words[0] == "path" and words[1] in AUDITED:
                s.paths[words[1]] = value
            elif words[0] == "add":
                s.added.setdefault(words[1], []).append(value)
            else:
                s.unread.append(raw)
        else:
            s.unread.append(raw)
    return s


def render_settings(s: Settings) -> str:
    lines = [_HEADER]
    if s.copies != COPIES_DEFAULT:
        lines.append(f"copies: {s.copies or 'off'}\n")
    if s.rollback != 120:
        lines.append(f"rollback: {s.rollback}\n")
    for tool in TOOLS:
        if tool in s.paths:
            lines.append(f"path {tool}: {s.paths[tool]}\n")
        for added in s.added.get(tool, []):
            lines.append(f"add {tool}: {added}\n")
    return "".join(lines)


def load_settings() -> Settings:
    """The settings; the defaults when there are none, or when they are not
    root's (a file someone else owns would choose what root edits)."""
    from bob.annotations import _read_raw
    raw, _why, uid = _read_raw(SETTINGS, 64 << 10)
    if not raw or (uid is not None and uid != _SETTINGS_UID):
        return Settings()
    return parse_settings(raw)


def write_settings(s: Settings) -> None:
    if not _root():
        raise ConfigError("needs_root")
    from bob._atomic import atomic_write
    SETTINGS.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    text = render_settings(s)
    if text == _HEADER:
        try:
            SETTINGS.unlink()
        except FileNotFoundError:
            pass
        return
    atomic_write(SETTINGS, text, mode=0o644)


def safe_path(path: str) -> bool:
    """A path BOB may edit as root: absolute, under /etc or /usr/etc, every
    directory on the way root's and writable by root alone — a file in a tree
    another account can write would let it choose what root replaces."""
    if not path.startswith("/") or "\0" in path:
        return False
    real = os.path.realpath(path)
    if not real.startswith(_ROOT_TREES):
        return False
    d = os.path.dirname(real)
    while True:
        try:
            st = os.stat(d)
        except OSError:
            return False
        if st.st_uid != 0 or st.st_mode & 0o022:
            return False
        if d == "/":
            return True
        d = os.path.dirname(d)


def main_path(tool: str, settings: "Settings | None" = None) -> "Path | None":
    """The main file the audit reads for *tool* (``ssh``, ``samba``): the path
    set in ``bob --manage-config``, else the distribution's."""
    settings = settings or load_settings()
    if tool in settings.paths:
        return Path(settings.paths[tool])
    if tool == "ssh":
        return _SSHD_CONFIG if os.path.lexists(_SSHD_CONFIG) or not os.path.lexists(_SSHD_VENDOR) else _SSHD_VENDOR
    if tool == "samba":
        return _SMB_CONF
    return None


_UNITS = {"ssh": ("ssh.service", "sshd.service", "ssh@.service", "sshd@.service"),
          "samba": ("smbd.service", "smb.service", "samba.service")}
#: How each daemon is told another file: sshd -f, smbd -s / --configfile.
_FILE_FLAG = {"ssh": re.compile(r"(?:^|\s)-f\s*(\S+)"),
              "samba": re.compile(r"(?:^|\s)(?:-s|--configfile[= ])\s*(\S+)")}


def service_reads(tool: str, _show=None) -> "Path | None":
    """The main file the service itself reads, from its systemd unit's start
    line (a ``-f`` for sshd, ``-s``/``--configfile`` for smbd), the
    distribution's when the line names none; None when no unit is known (no
    systemd, the daemon not installed): then nothing is said (decided with the
    user, 23 November 2026: say when the service does not use the file)."""
    show = _show or (lambda unit, prop="ExecStart": _run(["systemctl", "show", "-p", prop, "--value", unit])[1]
                     if shutil.which("systemctl") else "")
    for unit in _UNITS.get(tool, ()):
        line = show(unit)
        if "argv[]=" not in line and "path=" not in line:
            continue
        argv = line.split("argv[]=", 1)[-1].split(" ;", 1)[0]
        if "$" in argv:
            # Debian's unit runs ``sshd -D $SSHD_OPTS``: a -f may hide in the
            # variable, set by the unit's environment files (measured on the
            # Mint, 29 November 2026: EnvironmentFile=-/etc/default/ssh).
            argv = _expand(argv, show(unit, "Environment"), show(unit, "EnvironmentFiles"))
        m = _FILE_FLAG[tool].search(argv)
        if m:
            return Path(m.group(1).rstrip(";"))
        return _SSHD_CONFIG if tool == "ssh" else _SMB_CONF
    return None


def _expand(argv: str, environment: str, files_: str) -> str:
    """*argv* with ``$VAR``/``${VAR}`` taken from the unit's Environment= and
    its environment files (``NAME=value`` lines; a missing file is nothing)."""
    values: "dict[str, str]" = {}
    for word in environment.split():
        name, sep, value = word.partition("=")
        if sep:
            values[name] = value.strip("'\"")
    for item in files_.splitlines():
        path = item.split(" (", 1)[0].strip().lstrip("-")
        try:
            text = _read(Path(path)).decode("utf-8", "replace")
        except OSError:
            continue
        for ln in text.splitlines():
            name, sep, value = ln.strip().partition("=")
            if sep and not name.startswith("#") and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                values[name] = value.strip().strip("'\"")
    return re.sub(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", lambda m: values.get(m.group(1), ""), argv)


def set_copies(value: int, t, *, ask=None, say=None) -> str:
    from bob import journals, team
    if value not in COPIES_CHOICES and not 1 <= value <= 99:
        raise ConfigError("bad_copies", value=value)
    if not team.gate("config", "config_files", t, ask=ask, say=say):
        return ""
    s = load_settings()
    s.copies = value
    write_settings(s)
    journals.record("fichiers", "config_file", op="copies", value=str(value or "off"), say=say)
    return t("config_files.done.copies_off") if not value else t("config_files.done.copies", count=value)


def set_rollback(seconds: int, t, *, ask=None, say=None) -> str:
    """v0.48.0 (B-071) — the delay of the timed rollback (30 to 600 s)."""
    from bob import config_rollback as R
    from bob import journals, team
    if type(seconds) is not int or not R.SECONDS_MIN <= seconds <= R.SECONDS_MAX:
        raise ConfigError("bad_rollback", value=seconds, low=R.SECONDS_MIN, high=R.SECONDS_MAX)
    if not team.gate("config", "config_files", t, ask=ask, say=say):
        return ""
    s = load_settings()
    s.rollback = seconds
    write_settings(s)
    journals.record("fichiers", "config_file", op="rollback_delay", value=str(seconds), say=say)
    return t("config_files.done.rollback", seconds=seconds)


def set_path(tool: str, path: str, t, *, ask=None, say=None) -> str:
    """The main file of *tool* (ssh, samba) moved: the screen and the audit
    read it. "" brings the distribution's back."""
    from bob import journals, team
    if tool not in AUDITED:
        raise ConfigError("no_path", tool=tool)
    if path and not safe_path(path):
        raise ConfigError("unsafe_path", path=path)
    if not team.gate("config", "config_files", t, ask=ask, say=say):
        return ""
    s = load_settings()
    if path:
        s.paths[tool] = path
    else:
        s.paths.pop(tool, None)
    write_settings(s)
    journals.record("fichiers", "config_file", op="path", tool=tool, path=path, say=say)
    return t("config_files.done.path", tool=t(f"config_files.tool.{tool}"), path=path) if path \
        else t("config_files.done.path_default", tool=t(f"config_files.tool.{tool}"))


def add_file(tool: str, path: str, t, *, remove: bool = False, ask=None, say=None) -> str:
    from bob import journals, team
    if tool not in TOOLS:
        raise ConfigError("no_tool", tool=tool)
    if not remove and not safe_path(path):
        raise ConfigError("unsafe_path", path=path)
    if not team.gate("config", "config_files", t, ask=ask, say=say):
        return ""
    s = load_settings()
    have = s.added.setdefault(tool, [])
    if remove:
        if path not in have:
            raise ConfigError("not_added", path=path)
        have.remove(path)
    elif path not in have:
        have.append(path)
    write_settings(s)
    journals.record("fichiers", "config_file", op="remove" if remove else "add", tool=tool, path=path, say=say)
    return t("config_files.done.removed" if remove else "config_files.done.added", path=path)


# ---------------------------------------------------------------------------
# The files of each tool
# ---------------------------------------------------------------------------

@dataclass
class File:
    tool: str
    path: Path
    #: main | include | client | own | system | list | prefs | conf | added
    role: str
    #: How a new text is checked: sshd | ssh | keys | bash | profile |
    #: apt_sources | apt_prefs | apt_conf | smb | cupsd | cups_files. ``pub`` is shown, never
    #: edited (a public key goes with its private one); ``private`` is never
    #: even opened (v0.45.0, asked by the user: the keys in the SSH screen).
    kind: str = ""
    #: readable | absent | unreadable | not_regular | not_opened (a private key)
    state: str = "absent"
    size: int = 0
    mode: int = 0
    owner: str = ""
    #: The file is edited by the calling account, not by root (its ~/.bashrc).
    own: bool = False
    #: Where it came from ("" for the main file): the file whose Include named it.
    via: str = ""


def _probe(f: File) -> File:
    try:
        st = os.stat(f.path)
    except FileNotFoundError:
        f.state = "absent"
        return f
    except OSError:
        f.state = "unreadable"
        return f
    import pwd
    try:
        f.owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        f.owner = str(st.st_uid)
    f.mode, f.size = stat.S_IMODE(st.st_mode), st.st_size
    if not stat.S_ISREG(st.st_mode):
        f.state = "not_regular"
        return f
    if f.kind == "private":
        # A private key is never opened by BOB, not even to see if it can be.
        f.state = "not_opened"
        return f
    if f.own and _root():
        # A file of the caller's home is never opened by root: it is read,
        # edited and written under the caller's account (bob/notepads.py).
        f.state = "readable"
        return f
    try:
        fd = os.open(f.path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
        os.close(fd)
        f.state = "readable"
    except OSError:
        f.state = "unreadable"
    return f


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(0, "not a regular file")
        data = os.read(fd, _MAX + 1)
    finally:
        os.close(fd)
    if len(data) > _MAX:
        raise OSError(0, "larger than BOB reads")
    return data


_SSH_INCLUDE = re.compile(r"^\s*include\s+(.+?)\s*$", re.I)


def _ssh_includes(path: Path, depth: int = 0, base: "Path | None" = None) -> "list[tuple[Path, Path]]":
    """(file, the file naming it) for every file an ``Include`` reaches, in the
    order sshd (or ssh) reads them: each pattern's matches sorted, relative
    ones under *base* — /etc/ssh for the system's files, ~/.ssh for a user's
    (sshd_config(5), ssh_config(5))."""
    base = base or _SSH_DIR
    if depth > 8:
        return []
    try:
        text = _read(path).decode("utf-8", "replace")
    except OSError:
        return []
    out: "list[tuple[Path, Path]]" = []
    for line in text.splitlines():
        m = _SSH_INCLUDE.match(line)
        if not m:
            continue
        for pattern in m.group(1).split():
            full = pattern if pattern.startswith("/") else str(base / os.path.expanduser(pattern))
            for match in sorted(glob.glob(os.path.expanduser(full))):
                out.append((Path(match), path))
                out += _ssh_includes(Path(match), depth + 1, base)
    return out


_SMB_INCLUDE = re.compile(r"^\s*include\s*=\s*(.+?)\s*$", re.I)


def files(tool: str, settings: "Settings | None" = None) -> "list[File]":
    """The files of *tool*, each probed (never read past its state): every
    configuration file of the tool, server and client (the user, 29 November
    2026), in the order the tool reads them."""
    if tool == "ufw":
        # v0.59.0 (B-126 lot 2) — ufw is a command tool: its rules are generated
        # by ufw (/etc/ufw/*.rules), never edited by hand. It has no file to
        # list here; its actions are the ufw screen (bob/tui/ufw_config.py).
        return []
    settings = settings or load_settings()
    from bob.sysinfo import get_user_home
    home = get_user_home()
    found: "list[File]" = []

    def add(path, role, kind, own=False, via=""):
        found.append(_probe(File(tool, Path(path), role, kind, own=own, via=str(via))))
        return found[-1]

    if tool == "ssh":
        main = add(main_path("ssh", settings), "main", "sshd")
        if main.state == "readable":
            for inc, via in _ssh_includes(main.path):
                add(inc, "include", "sshd", via=via)
        client = add(_SSH_CONFIG, "client", "ssh")
        if client.state == "readable":
            for inc, via in _ssh_includes(client.path):
                add(inc, "client_include", "ssh", via=via)
        if os.path.lexists(_SSH_KNOWN_HOSTS):
            add(_SSH_KNOWN_HOSTS, "system_hosts", "keys")
        for pub in sorted(glob.glob(str(_SSH_DIR / "ssh_host_*_key.pub"))):
            add(pub, "host_pub", "pub")
            if os.path.lexists(pub[:-4]):
                add(pub[:-4], "host_private", "private")
        found += _own_ssh(tool, home)
    elif tool == "bashrc":
        for name in _OWN_BASH:
            path = home / name
            if name == ".bashrc" or os.path.lexists(path):
                add(path, "own", "profile" if name in _SH_READ else "bash", own=True)
        add(next((p for p in _BASHRC_SYSTEM if os.path.lexists(p)), _BASHRC_SYSTEM[0]), "system", "bash")
        if os.path.lexists(_PROFILE):
            add(_PROFILE, "system", "profile")
        for p in sorted(glob.glob(str(_PROFILE_D / "*.sh"))):
            if Path(p) != bob_profile():
                add(p, "system", "profile")
        add(bob_profile(), "bob", "profile")
        for p in _BASH_LOGOUT:
            if os.path.lexists(p):
                add(p, "system", "bash")
    elif tool == "sources":
        if shutil.which("apt-get"):
            add(_APT_LIST, "list", "apt_sources")
            for p in sorted(glob.glob(str(_APT_PARTS / "*.list")) + glob.glob(str(_APT_PARTS / "*.sources"))):
                add(p, "list", "apt_sources")
            from bob import apt_knowledge as AK
            # v0.50.0 (B-078) — in the order apt reads them (measured, apt
            # 2.8.4): /etc/apt/preferences then preferences.d; apt.conf.d
            # then /etc/apt/apt.conf. BOB's own files listed even absent.
            if os.path.lexists(_APT_PREFS):
                add(_APT_PREFS, "prefs", "apt_prefs")
            names = {os.path.basename(p) for p in glob.glob(str(_APT_PREFS_D / "*"))} | {AK.BOB_PREFS_NAME}
            for name in sorted(names):
                # apt(5)'s rule: no extension, or .pref; the rest is ignored.
                if name == AK.BOB_PREFS_NAME:
                    add(_APT_PREFS_D / name, "bob", "apt_prefs")
                elif "." not in name or name.endswith(".pref"):
                    add(_APT_PREFS_D / name, "prefs", "apt_prefs")
            names = {os.path.basename(p) for p in glob.glob(str(_APT_CONF_D / "*"))} | {AK.BOB_CONF_NAME}
            for name in sorted(names):
                if name == AK.BOB_CONF_NAME:
                    add(_APT_CONF_D / name, "bob", "apt_conf")
                elif AK.apt_reads(name):
                    add(_APT_CONF_D / name, "conf", "apt_conf")
            if os.path.lexists(_APT_CONF):
                add(_APT_CONF, "conf", "apt_conf")
    elif tool == "samba":
        main = add(main_path("samba", settings), "main", "smb")
        if main.state == "readable":
            try:
                text = _read(main.path).decode("utf-8", "replace")
            except OSError:
                text = ""
            for line in text.splitlines():
                m = _SMB_INCLUDE.match(line)
                if m and "%" not in m.group(1):
                    add(m.group(1), "include", "smb", via=main.path)
    elif tool == "cups":
        add(_CUPSD_CONF, "main", "cupsd")
        add(_CUPS_FILES, "files", "cups_files")
    elif tool == "kernel":
        # v0.51.0 — sysctl's then modprobe's, each folder's .conf in the
        # order they are read; BOB's own files listed even absent. A link
        # to /etc/sysctl.conf (99-sysctl.conf on Debian) is that file.
        from bob import modprobe_knowledge as MK
        from bob.checks._run import SYSCTL_CONF
        if os.path.lexists(_SYSCTL_CONF_MAIN):
            add(_SYSCTL_CONF_MAIN, "sysctl_main", "sysctl")
        bob_sysctl = Path(SYSCTL_CONF)
        names = {os.path.basename(p) for p in glob.glob(str(_SYSCTL_D / "*.conf"))} | {bob_sysctl.name}
        for name in sorted(names):
            path = _SYSCTL_D / name
            if os.path.realpath(path) == os.path.realpath(_SYSCTL_CONF_MAIN):
                continue
            add(path, "bob" if name == bob_sysctl.name else "sysctl_d", "sysctl")
        names = {os.path.basename(p) for p in glob.glob(str(_MODPROBE_D / "*.conf"))} | {MK.BOB_FILE.name}
        for name in sorted(names):
            path = _MODPROBE_D / name
            add(path, "bob" if name == MK.BOB_FILE.name else "modprobe_d", "modprobe")
    elif tool == "grub":
        # v0.51.0 — the settings grub-mkconfig sources, in its order; the
        # scripts of /etc/grub.d written to be edited (40_custom's form);
        # BOB's superuser script, listed even absent. The distribution's
        # other scripts are code, never listed for an edit.
        from bob import grub_knowledge as G
        if os.path.lexists(G.DEFAULT):
            add(G.DEFAULT, "main", "grub_default")
        for p in sorted(glob.glob(str(G.DEFAULT_D / "*.cfg"))):
            add(p, "grub_d", "grub_default")
        for p in sorted(glob.glob(str(G.GRUB_D / "*"))):
            if Path(p) == G.SCRIPT or not os.path.isfile(p):
                continue
            try:
                custom = G.body(_read(Path(p)).decode("utf-8", "replace")) is not None
            except OSError:
                custom = False
            if custom:
                add(p, "custom", "grub_script")
        add(G.SCRIPT, "bob", "grub_script")
    elif tool == "nftables":
        # v0.59.0 (B-126 lot 1) — the one script the host loads at boot, wherever
        # nftables.service names it; listed even absent (BOB may write it). The
        # live ruleset is a thing apart, applied under arm_ruleset (lot 3).
        add(nftables_conf_path(), "main", "nftables")
    seen = {str(f.path) for f in found}
    default_kind = {"ssh": "sshd", "bashrc": "bash", "samba": "smb", "cups": "cupsd", "kernel": "sysctl",
                    "grub": "grub_default", "nftables": "nftables"}
    for added in settings.added.get(tool, []):
        if added not in seen:
            kind = default_kind.get(tool) or ("apt_sources" if added.endswith((".list", ".sources"))
                                              else "apt_prefs" if "preferences" in added else "apt_conf")
            add(added, "added", kind)
    return found


#: ~/.ssh's files BOB lists by name; the others are keys (a .pub, or a file
#: whose .pub is beside it, or id_*) or not listed.
_OWN_SSH_NAMED = {"config": ("own", "ssh"), "authorized_keys": ("own_keys", "keys"),
                  "authorized_keys2": ("own_keys", "keys"), "known_hosts": ("own_hosts", "keys")}


def _own_ssh_files(tool: str, home: Path) -> "list[File]":
    ssh = home / ".ssh"
    out: "list[File]" = []
    for name in ("config", "authorized_keys", "authorized_keys2", "known_hosts"):
        path = ssh / name
        if name in ("config", "authorized_keys", "known_hosts") or os.path.lexists(path):
            role, kind = _OWN_SSH_NAMED[name]
            out.append(_probe(File(tool, path, role, kind, own=True)))
            if name == "config" and out[-1].state == "readable":
                for inc, via in _ssh_includes(path, base=ssh):
                    out.append(_probe(File(tool, inc, "own_include", "ssh", own=True, via=str(via))))
    try:
        names = sorted(os.listdir(ssh))
    except OSError:
        names = []
    for name in names:
        if name in _OWN_SSH_NAMED or name.startswith("known_hosts"):
            continue
        if name.endswith(".pub"):
            out.append(_probe(File(tool, ssh / name, "own_pub", "pub", own=True)))
        elif name.startswith("id_") or name + ".pub" in names:
            out.append(_probe(File(tool, ssh / name, "own_private", "private", own=True)))
    return out


def _own_ssh(tool: str, home: Path) -> "list[File]":
    """The caller's ~/.ssh: as root, listed under the caller's account — a
    ~/.ssh linked to /root/.ssh would have root list root's own keys."""
    if not _root():
        return _own_ssh_files(tool, home)
    import json
    code, raw = _caller_child(lambda: json.dumps([dict(f.__dict__, path=str(f.path))
                                                  for f in _own_ssh_files(tool, home)]).encode())
    if code != 0:
        return [File(tool, home / ".ssh" / "config", "own", "ssh", "unreadable", own=True)]
    return [File(**dict(d, path=Path(d["path"]))) for d in json.loads(raw or b"[]")]


#: v0.45.0 (the user, 29 November 2026: "organise the list so it reads — keep
#: the keys clearly apart from the configuration files") — each role's group,
#: the groups in the order shown.
GROUPS = (
    ("ssh_server", ("main", "include")), ("ssh_client", ("client", "client_include")),
    ("ssh_own", ("own", "own_include")), ("ssh_access", ("own_keys", "own_hosts", "system_hosts")),
    ("ssh_host_keys", ("host_pub", "host_private")), ("ssh_own_keys", ("own_pub", "own_private")),
    ("bash_own", ()), ("bash_system", ()), ("apt_sources", ("list",)), ("apt_prefs", ("prefs",)),
    ("apt_conf", ("conf",)), ("added", ("added",)),
)


def group_of(f: File) -> str:
    if f.tool == "bashrc" and f.role in ("own", "system", "bob"):
        return "bash_own" if f.own else "bash_system"
    if f.tool == "sources" and f.role == "bob":
        return f.kind
    if f.tool == "samba" and f.role in ("main", "include"):
        return "samba"
    if f.tool == "cups" and f.role in ("main", "files"):
        return "cups"
    if f.tool == "kernel" and f.role in ("sysctl_main", "sysctl_d", "modprobe_d", "bob"):
        return "kernel_" + f.kind
    if f.tool == "grub" and f.role in ("main", "grub_d", "custom", "bob"):
        return "grub_settings" if f.kind == "grub_default" else "grub_scripts"
    if f.tool == "nftables":
        return "nftables"
    return next((g for g, roles in GROUPS if f.role in roles), "added")


def grouped(found: "list[File]") -> "list[tuple[str, list[File]]]":
    """The files under their groups, in the groups' order; each group's files
    in the order the tool reads them."""
    order = [g for g, _r in GROUPS] + ["samba", "cups", "kernel_sysctl", "kernel_modprobe", "grub_settings",
                                       "grub_scripts", "nftables"]
    out: "dict[str, list[File]]" = {}
    for f in found:
        out.setdefault(group_of(f), []).append(f)
    return [(g, out[g]) for g in sorted(out, key=order.index)]


def available(tool: str) -> "str | None":
    """Why *tool* cannot be edited on this host (the key), or None."""
    if tool == "sources" and not shutil.which("apt-get"):
        return "no_apt"
    if tool == "ssh" and not (_sshd() or shutil.which("ssh")):
        return "no_sshd"
    if tool == "samba" and not shutil.which("testparm"):
        return "no_testparm"
    if tool == "bashrc" and not shutil.which("bash"):
        return "no_bash"
    if tool == "cups" and not _cupsd():
        return "no_cupsd"
    if tool == "grub":
        from bob import grub_knowledge as G
        if not G.mkconfig():
            return "no_grub"
    if tool == "nftables" and not shutil.which("nft"):
        # v0.59.0 (B-126 lot 1) — editing the file needs nft to check it
        # (nft -c -f). The firewalld / iptables-nft safety gates belong to the
        # live apply (lot 3): editing an unloaded file changes nothing live.
        return "no_nft"
    if tool == "ufw" and not shutil.which("ufw"):
        # v0.59.0 (B-126 lot 2) — ufw drives everything through its own command.
        return "no_ufw"
    return None


def _checker(kind: str) -> "str | None":
    """Why a file of *kind* cannot be checked here (the key), or None."""
    if kind in ("pub", "private"):
        return "read_only"
    need = {"sshd": _sshd(), "ssh": shutil.which("ssh"), "keys": shutil.which("ssh-keygen"),
            "bash": shutil.which("bash"),
            "profile": shutil.which("bash") and shutil.which("sh"), "apt_sources": shutil.which("apt-get"),
            "apt_prefs": shutil.which("apt-cache"), "apt_conf": shutil.which("apt-config"),
            "smb": shutil.which("testparm"), "cupsd": _cupsd(), "cups_files": _cupsd(),
            "sysctl": "bob", "modprobe": _modprobe(), "grub_default": shutil.which("sh"),
            "grub_script": shutil.which("sh") and _grub_check(), "nftables": shutil.which("nft")}
    keys = {"sshd": "no_sshd", "ssh": "no_ssh", "keys": "no_ssh", "bash": "no_bash", "profile": "no_bash",
            "apt_sources": "no_apt", "apt_prefs": "no_apt", "apt_conf": "no_apt", "smb": "no_testparm",
            "cupsd": "no_cupsd", "cups_files": "no_cupsd", "modprobe": "no_modprobe",
            "grub_default": "no_sh", "grub_script": "no_grub_check", "nftables": "no_nft"}
    return None if need.get(kind) else keys.get(kind, "no_checker")


def _sshd() -> "str | None":
    return shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)


def _grub_check() -> "str | None":
    from bob import grub_knowledge as G
    return G.script_check()


def _modprobe() -> "str | None":
    return shutil.which("modprobe") or next((p for p in ("/usr/sbin/modprobe", "/sbin/modprobe")
                                             if os.path.exists(p)), None)


#: v0.51.0 — kmod's words for a line it skips (measured with kmod 34.2,
#: 12 December 2026: exit 0, the line ignored).
_MODPROBE_REFUSED = re.compile(r"ignoring bad line|ERROR", re.I)


def _cupsd() -> "str | None":
    return shutil.which("cupsd") or ("/usr/sbin/cupsd" if os.path.exists("/usr/sbin/cupsd") else None)


#: v0.51.0 — cupsd -t's words for a line it skipped or could not read:
#: measured with cups 2.4.10 (Debian 13, 12 December 2026), an unknown
#: directive, a boolean, a LogLevel or a number it cannot read are each said
#: ("Unknown directive FooBar on line 206 of …", "Unknown boolean value
#: maybe…", "Unknown LogLevel loud…", "Bad integer value for MaxJobs…"), the
#: file then called "OK" and the exit 0; an unclosed <Location> and an
#: unknown directive of cups-files.conf "contain errors", exit 1. Each one
#: counts: never installed. Its line on the banners' folder (cups-filters
#: absent) is said on every run: not a fault.
_CUPSD_REFUSED = re.compile(r"^(Unknown |Bad |Unexpected |Missing |Unable to )|contains errors|on line \d+ of ",
                            re.M)
_CUPSD_NOISE = ("cupsdLoadBanners:",)


# ---------------------------------------------------------------------------
# Validation of a new text, on a copy
# ---------------------------------------------------------------------------

def _run(argv: "list[str]", *, err_only: bool = False, timeout: int = _TIMEOUT) -> "tuple[int, str]":
    """Its exit code and what it said (stderr, then stdout unless *err_only*),
    in the C locale: the paths in its messages are given back their names."""
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return done.returncode, (done.stderr or "") + ("" if err_only else (done.stdout or ""))


def _run_env(argv: "list[str]", extra: "dict[str, str]") -> "tuple[int, str]":
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="", **extra)
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=_TIMEOUT, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return done.returncode, done.stderr or ""


def _run_bytes(argv: "list[str]", *, timeout: int = _TIMEOUT) -> "tuple[int, bytes]":
    """Its exit code and raw stdout — undecoded, for a binary stream like the
    data tarball ``dpkg-deb --fsys-tarfile`` writes (v0.59.0, B-125, lot 2)."""
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    try:
        done = subprocess.run(argv, capture_output=True, timeout=timeout, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return 127, b""
    return done.returncode, done.stdout or b""


#: testparm's words for a line it skipped: exit 0, the parameter ignored.
#: v0.50.0 (B-079) — a global parameter in a share too: measured with
#: testparm 4.19.5 and 4.22.11 (6 December 2026), "Global parameter server
#: signing found in service section!", exit 0, the value not applied. Found
#: by the live run: e appended one at the end of smb.conf (the last share),
#: the copy passed, the file was written.
_TESTPARM_IGNORED = re.compile(r"^(Unknown parameter encountered|Ignoring unknown parameter|WARNING: Ignoring"
                               r"|Global parameter .+ found in service section)", re.M)


def _main_of(f: File) -> "tuple[Path, Path]":
    """The file whose Include reaches *f*, and where its relative Includes are."""
    from bob.sysinfo import get_user_home
    if f.role == "own_include":
        return get_user_home() / ".ssh" / "config", get_user_home() / ".ssh"
    if f.role == "client_include":
        return _SSH_CONFIG, _SSH_DIR
    return main_path("ssh"), _SSH_DIR


def _apt_tree(work: str, f: File, text: bytes, kinds: "tuple[str, ...]") -> "dict[str, str]":
    """The apt files of *kinds* copied under *work* as apt lays them out, *f*
    replaced by *text*: {copy: real path}."""
    names: "dict[str, str]" = {}
    layout = {_APT_LIST: "sources.list", _APT_PREFS: "preferences", _APT_CONF: "apt.conf"}
    folder = {"apt_sources": "sources.list.d", "apt_prefs": "preferences.d", "apt_conf": "apt.conf.d"}
    for k in folder.values():
        os.makedirs(os.path.join(work, k), exist_ok=True)
    for g in files("sources") + ([f] if f.role == "added" else []):
        if g.kind not in kinds:
            continue
        dest = os.path.join(work, layout[g.path]) if g.path in layout else os.path.join(work, folder[g.kind], g.path.name)
        if g.path == f.path:
            data = text
        elif g.state == "readable":
            data = _read(g.path)
        else:
            continue
        with open(dest, "wb") as fh:
            fh.write(data)
        names[dest] = str(g.path)
    return names


def validate(f: File, text: bytes) -> "tuple[bool, list[str]]":
    """Whether the tool accepts *f* with *text*, and what it said (the copy's
    paths given back their real names)."""
    import tempfile
    why = _checker(f.kind)
    if why:
        return False, [why]
    with tempfile.TemporaryDirectory(prefix="bob-config-") as work:
        os.chmod(work, 0o700)
        copy = os.path.join(work, f.path.name or "file")
        with open(copy, "wb") as fh:
            fh.write(text)
        names = {copy: str(f.path)}
        if f.kind == "bash":
            code, said = _run(["bash", "-n", copy])
            ok = code == 0
        elif f.kind == "profile":
            # read by sh at a login (dash on Debian) and by bash: both must accept it.
            code, said = _run(["sh", "-n", copy])
            if code == 0:
                code, said = _run(["bash", "-n", copy])
            ok = code == 0
        elif f.kind in ("sshd", "ssh"):
            target = copy
            if f.role in ("include", "client_include", "own_include"):
                main, base = _main_of(f)
                target = os.path.join(work, main.name)
                names[target] = str(main)
                with open(target, "w", encoding="utf-8") as fh:
                    fh.write(_redirect_includes(_read(main).decode("utf-8", "replace"), f.path, copy, base))
            if f.kind == "sshd":
                code, said = _run([_sshd() or "sshd", "-t", "-f", target])
            else:
                # -G prints the configuration it reads and connects nowhere.
                code, said = _run(["ssh", "-G", "-F", target, "localhost"], err_only=True)
                said = "\n".join(ln for ln in said.splitlines() if not ln.startswith("Pseudo-terminal"))
            ok = code == 0
        elif f.kind == "keys":
            code, said, ok = _check_keys(f, text, copy, work)
        elif f.kind == "apt_sources":
            # The edited file in its place among the others: apt reads the
            # whole set, the way it would after the write.
            names = _apt_tree(work, f, text, ("apt_sources",))
            code, said = _run(["apt-get", "-o", f"Dir::Etc::SourceList={work}/sources.list", "-o",
                               f"Dir::Etc::SourceParts={work}/sources.list.d", "-o", "Debug::NoLocking=1",
                               "indextargets"], err_only=True)
            ok = code == 0
        elif f.kind == "apt_prefs":
            names = _apt_tree(work, f, text, ("apt_prefs",))
            code, said = _run(["apt-cache", "-o", f"Dir::Etc::Preferences={work}/preferences", "-o",
                               f"Dir::Etc::PreferencesParts={work}/preferences.d", "policy"], err_only=True)
            ok = code == 0
        elif f.kind == "apt_conf":
            # apt reads its configuration folder before any -o: named through
            # APT_CONFIG (measured on the Mint, 29 November 2026).
            names = _apt_tree(work, f, text, ("apt_conf",))
            main = os.path.join(work, "main.conf")
            with open(main, "w", encoding="utf-8") as fh:
                fh.write(f'Dir::Etc::Parts "{work}/apt.conf.d";\nDir::Etc::main "{work}/apt.conf";\n')
            code, said = _run_env(["apt-config", "dump"], {"APT_CONFIG": main})
            ok = code == 0
        elif f.kind == "sysctl":
            # v0.51.0 — sysctl.d(5)'s syntax, read by BOB: no command checks a
            # file without applying it (sysctl -p applies, as root).
            from bob import sysctl_knowledge as SK
            bad = SK.bad_lines(text.decode("utf-8", "replace"))
            code = 1 if bad else 0
            said = "\n".join(f"{copy}:{n}: not an assignment: {raw.strip()}" for n, raw in bad)
            ok = not bad
        elif f.kind == "grub_default":
            # v0.51.0 — grub-mkconfig sources it with /bin/sh: sh reads it first.
            code, said = _run(["sh", "-n", copy])
            ok = code == 0
        elif f.kind == "grub_script":
            # v0.51.0 — the script read by sh; what it prints into grub.cfg (40_custom's
            # form) read by grub-script-check, as grub-mkconfig reads grub.cfg before
            # installing it (measured, GRUB 2.12: "Syntax error at line N", exit 1).
            from bob import grub_knowledge as G
            code, said = _run(["sh", "-n", copy])
            printed = G.body(text.decode("utf-8", "replace"))
            # Comments only (BOB's script without a superuser): nothing for GRUB
            # to read — grub-script-check refuses it ("contains no commands and
            # will do nothing", exit 1: measured in the bench, 12 December 2026).
            if code == 0 and printed is not None and G.commands_in(printed):
                out = copy + ".grub"
                with open(out, "w", encoding="utf-8") as fh:
                    fh.write(printed)
                code, said = _run([_grub_check() or "grub-script-check", out])
                names[out] = f"{f.path} (grub.cfg)"
            ok = code == 0
        elif f.kind == "modprobe":
            code, said = _run([_modprobe() or "modprobe", "-C", copy, "-c"], err_only=True)
            ok = code == 0 and not _MODPROBE_REFUSED.search(said)
        elif f.kind == "nftables":
            # v0.59.0 (B-126 lot 1) — nft -c checks the whole script (syntax and
            # semantics) without applying it: the firewall is untouched until the
            # live apply (lot 3). The file is a complete script (flush ruleset …).
            code, said = _run(["nft", "-c", "-f", copy], err_only=True)
            ok = code == 0
        elif f.kind in ("cupsd", "cups_files"):
            # The edited file beside the real other one: cupsd reads both.
            server = copy if f.kind == "cupsd" else str(_CUPSD_CONF)
            files_ = copy if f.kind == "cups_files" else str(_CUPS_FILES)
            code, said = _run([_cupsd() or "cupsd", "-t", "-c", server, "-s", files_])
            said = "\n".join(ln for ln in said.splitlines()
                             if not ln.startswith(_CUPSD_NOISE) and not ln.endswith(" is OK."))
            ok = code == 0 and not _CUPSD_REFUSED.search(said)
        else:
            code, said = _run(["testparm", "-s", copy], err_only=True)
            ok = code == 0 and not _TESTPARM_IGNORED.search(said)
            said = "\n".join(ln for ln in said.splitlines()
                             if not ln.startswith(("Load smb config", "Loaded services", "Server role",
                                                   "Press enter")))
        for temp, real in sorted(names.items(), key=lambda kv: -len(kv[0])):
            said = said.replace(temp, real)
        # apt says each fault twice; testparm adds a line on GnuTLS to every run.
        lines = list(dict.fromkeys(ln for ln in said.splitlines()
                                   if ln.strip() and not ln.startswith("Weak crypto")))[:12]
        return ok, lines


_FINGERPRINT = re.compile(r"^\d+ (SHA256|MD5):\S+ ", re.M)


def _check_keys(f: File, text: bytes, copy: str, work: str) -> "tuple[int, str, bool]":
    """authorized_keys, known_hosts: every line not blank nor a comment must be
    a key ssh reads. ``ssh-keygen -l`` skips a line it cannot read and exits 0
    (measured on the Mint, 29 November 2026): its fingerprints are counted, one
    per line; when they fall short, each line is read alone and the ones it
    cannot read are named."""
    lines = [(n, ln) for n, ln in enumerate(text.decode("utf-8", "replace").splitlines(), 1)
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return 0, "", True                      # no key at all: a file ssh reads, empty
    code, said = _run(["ssh-keygen", "-l", "-f", copy])
    if code == 0 and len(_FINGERPRINT.findall(said)) == len(lines):
        return 0, "", True
    bad = []
    one = os.path.join(work, "one-line")
    for n, line in lines:
        with open(one, "w", encoding="utf-8") as fh:
            fh.write(line + "\n")
        c, out = _run(["ssh-keygen", "-l", "-f", one])
        if c != 0 or not _FINGERPRINT.search(out):
            bad.append(f"{f.path}: line {n}: not a key ssh reads: {line.strip()[:60]}")
        if len(bad) >= 12:
            break
    return 1, "\n".join(bad), not bad


def _redirect_includes(main: str, edited: Path, copy: str, base: "Path | None" = None) -> str:
    """The main file with each Include naming its matches one by one, *edited*
    replaced by *copy* — so the tool reads the copy where it would read the
    file, in its place in the order (measured on the Mint, 29 November 2026:
    the drop-in's own fault named with its line)."""
    base = base or _SSH_DIR
    out = []
    for line in main.splitlines(keepends=True):
        m = _SSH_INCLUDE.match(line)
        if not m:
            out.append(line)
            continue
        names = []
        for pattern in m.group(1).split():
            full = pattern if pattern.startswith("/") else str(base / os.path.expanduser(pattern))
            for match in sorted(glob.glob(os.path.expanduser(full))):
                names.append(copy if Path(match) == edited else match)
        out.append(("Include " + " ".join(names) + "\n") if names else line)
    return "".join(out)


# ---------------------------------------------------------------------------
# Copies
# ---------------------------------------------------------------------------

@dataclass
class Copy:
    name: str
    path: Path
    at: str
    by: str
    op: str
    size: int
    digest: str


def _copies_dir(f: File, home: "Path | None" = None) -> Path:
    if f.own:
        from bob.sysinfo import get_user_home
        return (home or get_user_home()) / USER_COPIES / f.tool
    return COPIES_DIR / f.tool


def _flat(path: Path) -> str:
    return str(path).strip("/").replace("/", "__") or "root"


def copies(f: File) -> "list[Copy]":
    """The copies kept of *f*, newest first (the caller's own file's read
    under that account: root does not read the caller's home)."""
    if not f.own and _in_child():
        return root_copies(f.tool, str(f.path))
    if f.own and _root():
        import json
        code, raw = _caller_child(lambda: json.dumps([c.__dict__ | {"path": str(c.path)}
                                                      for c in _copies(f)]).encode())
        if code != 0:
            return []
        return [Copy(**dict(c, path=Path(c["path"]))) for c in json.loads(raw or b"[]")]
    return _copies(f)


def _copies(f: File) -> "list[Copy]":
    import json
    d = _copies_dir(f)
    out = []
    try:
        names = sorted(os.listdir(d), reverse=True)
    except OSError:
        return []
    for name in names:
        if not name.endswith(".json") or not name.split("-", 2)[-1].startswith(_flat(f.path)):
            continue
        try:
            meta = json.loads(_read(d / name))
        except (OSError, ValueError):
            continue
        if meta.get("path") != str(f.path):
            continue
        body = d / name[:-5]
        out.append(Copy(name[:-5], body, str(meta.get("at", "")), str(meta.get("by", "")),
                        str(meta.get("op", "")), int(meta.get("size", 0) or 0), str(meta.get("digest", ""))))
    return out


def _keep_copy(f: File, text: bytes, op: str, by: str, keep: int, home: "Path | None" = None) -> "tuple[str, list[str]]":
    """Keep *text* as a copy of *f*; the copy's name and those removed past *keep*."""
    import json
    d = _copies_dir(f, home)
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    stamp = datetime.now().astimezone().strftime("%Y%m%dT%H%M%S%f")
    name = f"{stamp}-{op}-{_flat(f.path)}"
    with open(os.open(d / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as fh:
        fh.write(text)
    meta = {"path": str(f.path), "at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "by": by, "op": op, "size": len(text), "digest": digest(text)}
    with open(os.open(d / (name + ".json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600),
              "w", encoding="utf-8") as fh:
        json.dump(meta, fh)
    removed = []
    for old in _copies(f)[keep:] if keep else []:
        for p in (old.path, Path(str(old.path) + ".json")):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
        removed.append(old.name)
    return name, removed


def read_text(f: File) -> str:
    """*f*'s text — the caller's own file read under that account; a private
    key never."""
    if f.kind == "private":
        raise ConfigError("private_key", path=str(f.path))
    if not f.own and _in_child():
        return root_text(f.tool, str(f.path))
    if f.own and _root():
        code, raw = _caller_child(lambda: _read(f.path))
        if code != 0:
            raise ConfigError("unreadable", path=str(f.path), reason=raw.decode("utf-8", "replace"))
        return raw.decode("utf-8", "replace")
    try:
        return _read(f.path).decode("utf-8", "replace")
    except OSError as exc:
        raise ConfigError("unreadable", path=str(f.path), reason=exc.strerror or str(exc)) from None


def copy_text(f: File, c: Copy) -> str:
    """A copy's text — the caller's own copies read under that account."""
    if not f.own and _in_child():
        return root_copy_text(f.tool, str(f.path), c.name)
    if f.own and _root():
        code, raw = _caller_child(lambda: _read(c.path))
        if code != 0:
            raise ConfigError("copy_unreadable", name=c.name, reason=raw.decode("utf-8", "replace"))
        return raw.decode("utf-8", "replace")
    try:
        return _read(c.path).decode("utf-8", "replace")
    except OSError as exc:
        raise ConfigError("copy_unreadable", name=c.name, reason=exc.strerror or str(exc)) from None


def compare(f: File, c: Copy) -> "list[str]":
    """The copy against the file as it is now (a unified diff)."""
    if not f.own and _in_child():
        return root_compare(f.tool, str(f.path), c.name)
    if f.own and _root():
        import json
        code, raw = _caller_child(lambda: json.dumps(_compare(f, c)).encode())
        if code != 0:
            raise ConfigError("copy_unreadable", name=c.name, reason=raw.decode("utf-8", "replace"))
        return json.loads(raw)
    return _compare(f, c)


def _compare(f: File, c: Copy) -> "list[str]":
    try:
        old = _read(c.path).decode("utf-8", "replace").splitlines()
    except OSError as exc:
        raise ConfigError("copy_unreadable", name=c.name, reason=exc.strerror or str(exc)) from None
    try:
        now = _read(f.path).decode("utf-8", "replace").splitlines()
    except FileNotFoundError:
        now = []
    return list(difflib.unified_diff(old, now, f"{c.name}", str(f.path), lineterm="", n=2)) or []


# ---------------------------------------------------------------------------
# Installing
# ---------------------------------------------------------------------------

_KEPT_XATTRS = ("security.selinux", "system.posix_acl_access")


def _install(path: Path, text: bytes, before: os.stat_result) -> None:
    """Replace *path* by *text* atomically: owner, mode, SELinux context and
    ACL of the file it replaces kept (a rename alone would lose them)."""
    import secrets
    real = Path(os.path.realpath(path))
    dfd = os.open(real.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    tmp = f".{real.name}.bob-{secrets.token_hex(4)}"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
        try:
            write_all(fd, text)
            if _root():
                os.fchown(fd, before.st_uid, before.st_gid)
            os.fchmod(fd, stat.S_IMODE(before.st_mode))
            for name in _KEPT_XATTRS:
                # v0.55.0 (B-108) — an attribute the file carried must come
                # back, or nothing is installed: a lost SELinux context or ACL
                # changes who may read or run the file. Absent (ENODATA) or a
                # filesystem with no xattrs (ENOTSUP) is not an error; present
                # but unreadable, or unrestorable, is — raised here, before the
                # rename, so the original file stays as it was.
                try:
                    value = os.getxattr(real, name, follow_symlinks=False)
                except OSError as exc:
                    if exc.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                        continue
                    raise
                try:
                    os.setxattr(fd, name, value)
                except OSError as exc:
                    raise OSError(exc.errno,
                                  f"could not restore {name}: {os.strerror(exc.errno or 0)}") from exc
            os.fsync(fd)
        finally:
            os.close(fd)
        # v0.55.0 (B-108) — a last check that the file was not replaced since
        # the edit began (``_apply`` compared its content earlier; this catches
        # a concurrent tmp+rename, a new inode, in the window since). A residual
        # window remains: an in-place write keeping the same inode, in the
        # instant between this check and the rename, is not seen — no portable
        # compare-and-swap for a rename exists.
        if before.st_ino:
            try:
                now = os.stat(real.name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                now = None
            if now is not None and (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino):
                raise OSError(errno.ESTALE, "the file was replaced since the edit began")
        os.rename(tmp, real.name, src_dir_fd=dfd, dst_dir_fd=dfd)
        os.fsync(dfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dfd)
        except OSError:
            pass
        raise
    finally:
        os.close(dfd)


# ---------------------------------------------------------------------------
# Editing and restoring
# ---------------------------------------------------------------------------

@dataclass
class Outcome:
    #: written | unchanged | refused | changed | editor | failed
    kind: str
    lines: "list[str]" = field(default_factory=list)
    before: str = ""
    after: str = ""
    copy: str = ""
    #: The text the tool refused, to edit again.
    text: bytes = b""


def _record(op: str, f: File, out: Outcome, say=None, **extra) -> None:
    from bob import journals
    journals.record("fichiers", "config_file", op=op, tool=f.tool, path=str(f.path), before=out.before,
                    after=out.after, copy=out.copy, say=say, **extra)


def _caller_child(job):
    """*job* in a child become the calling account (bob/notepads.py), or here
    when there is no account behind root."""
    from bob import notepads
    return notepads._as_caller(job)


def _edit_privately(name: str, text: bytes, command: "list[str]", run_editor) -> bytes:
    """*text* edited in a private folder of the account running this, under
    *name*; the new text, or ``\0editor`` / ``\0too_big``."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="bob-config-") as private:
        copy = os.path.join(private, name)
        with open(copy, "wb") as fh:
            fh.write(text)
        if run_editor(command + [copy]) != 0:
            return b"\0editor"
        with open(copy, "rb") as fh:
            new = fh.read(_MAX + 1)
    return b"\0too_big" if len(new) > _MAX else new


def edit(f: File, t, *, start: "bytes | None" = None, run_editor=None, ask=None, say=None) -> Outcome:
    """Edit *f* through the editor; *start* the text to edit instead of the
    file's (a refused text edited again)."""
    from bob import notepads, team
    if f.kind in ("pub", "private"):
        raise ConfigError("read_only_" + f.kind, path=str(f.path))
    command = notepads.editor() if run_editor is None else ["bob-assist"]
    # v0.48.0 (B-071) — the assisted edit gives its own "editor" (the text
    # generated, on the text root read): no editor needed then.
    if command is None:
        raise ConfigError("no_editor")
    run_editor = run_editor or (lambda cmd: os.spawnvp(os.P_WAIT, cmd[0], cmd))
    if f.own:
        return _edit_own(f, t, command, run_editor, start, say)
    if _in_child():
        return _edit_split(f, t, command, run_editor, start, ask, say)
    if not _root():
        raise ConfigError("needs_root")
    if not safe_path(str(f.path)):
        raise ConfigError("unsafe_path", path=str(f.path))
    if not team.gate(ATTRIBUTES[f.tool], "config_edit", t, ask=ask, say=say):
        return Outcome("refused_team")
    before_stat, original = _begin_read(f)
    text = original if start is None else start
    code, new = _caller_child(lambda: _edit_privately(f.path.name, text, command, run_editor))
    if code != 0 or new in (b"\0editor", b"\0too_big"):
        return Outcome("editor", [new.decode("utf-8", "replace").strip("\0") if code == 0 else
                                  new.decode("utf-8", "replace")])
    return _apply(f, original, before_stat, new, "edit", t, say)


def _begin_read(f: File) -> "tuple[os.stat_result | None, bytes]":
    """The file's state and text before an edit; BOB's own bash file not yet
    made: (None, b"") — the write creates it (v0.50.0, B-077)."""
    try:
        return os.stat(f.path), _read(f.path)
    except FileNotFoundError:
        if f.role == "bob":
            return None, b""
        raise ConfigError("unreadable", path=str(f.path), reason=os.strerror(2)) from None
    except OSError as exc:
        raise ConfigError("unreadable", path=str(f.path), reason=exc.strerror or str(exc)) from None


def _create(path: Path, text: bytes, mode: int = 0o644) -> None:
    """BOB's own file made, root's, 0644 (read by every account's shell) —
    or *mode*; never over an object that appeared at its path meanwhile."""
    real = Path(os.path.realpath(path))
    dfd = os.open(real.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(real.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                     dir_fd=dfd)
        try:
            write_all(fd, text)
            os.fchmod(fd, mode)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _apply(f: File, original: bytes, before_stat, new: bytes, op: str, t, say, copy_name: str = "") -> Outcome:
    out = Outcome("unchanged", before=digest(original), after=digest(new))
    if new == original:
        return out
    ok, said = validate(f, new)
    if not ok:
        return Outcome("refused", said, out.before, out.after, text=new)
    try:
        if before_stat is None:
            if os.path.lexists(f.path):
                return Outcome("changed", [], out.before, out.after, text=new)
        elif _read(f.path) != original:
            return Outcome("changed", [], out.before, out.after, text=new)
    except OSError as exc:
        return Outcome("failed", [exc.strerror or str(exc)], out.before, out.after, text=new)
    from bob import team
    by = team._actor() or "root"
    keep = load_settings().copies
    removed: "list[str]" = []
    if keep and before_stat is not None:
        out.copy, removed = _keep_copy(f, original, op, by, keep)
    try:
        if before_stat is None:
            # v0.51.0 — BOB's GRUB script: run by grub-mkconfig only when
            # executable (measured, GRUB 2.12), and it holds the password's
            # digest: root's alone, 0700.
            _create(f.path, new, 0o700 if f.kind == "grub_script" else 0o644)
        else:
            _install(f.path, new, before_stat)
    except OSError as exc:
        return Outcome("failed", [exc.strerror or str(exc)], out.before, out.after, out.copy, text=new)
    out.kind = "written"
    # v0.48.0 (B-071) — what the timed rollback gives back, kept by root for
    # this session's reload (reload_guarded); v0.50.0 — and what a bash file
    # gives back when a new shell no longer starts (give_back_written).
    _LAST_WRITE[str(f.path)] = (f.tool, original, out.after)
    if before_stat is None:
        _CREATED.add(str(f.path))
    else:
        _CREATED.discard(str(f.path))
    _record(op, f, out, say, **({"restored": copy_name} if copy_name else {}))
    for name in removed:
        from bob import journals
        journals.record("fichiers", "config_file", op="copy_removed", tool=f.tool, path=str(f.path),
                        copy=name, say=say)
    return out


def _edit_own(f: File, t, command, run_editor, start, say, expect: "bytes | None" = None) -> Outcome:
    """The caller's own ~/.bashrc: everything under that account. *expect*:
    the text a change computed by BOB was made from — another text found
    there is "changed", never overwritten (v0.47.0, B-069)."""
    import json
    keep = load_settings().copies
    from bob.annotations import operator
    by = operator().get("login") or ""

    def job():
        import pwd
        import tempfile
        path = f.path
        try:
            before_stat = os.stat(path)
            original = _read(path)
        except FileNotFoundError:
            before_stat, original = None, b""
        if expect is not None and original != expect:
            return json.dumps({"kind": "changed", "before": digest(original), "after": digest(start or b""),
                               "copy": "", "removed": [], "text": (start or b"").decode("utf-8", "replace")}).encode()
        text = original if start is None else start
        with tempfile.TemporaryDirectory(prefix="bob-config-") as private:
            copy = os.path.join(private, path.name)
            with open(copy, "wb") as fh:
                fh.write(text)
            if run_editor(command + [copy]) != 0:
                return json.dumps({"kind": "editor"}).encode()
            with open(copy, "rb") as fh:
                new = fh.read(_MAX + 1)
        res = {"before": digest(original), "after": digest(new), "copy": "", "removed": []}
        if new == original:
            return json.dumps(dict(res, kind="unchanged")).encode()
        ok, said = validate(f, new)
        if not ok:
            return json.dumps(dict(res, kind="refused", lines=said, text=new.decode("utf-8", "replace"))).encode()
        try:
            if _read(path) != original:
                return json.dumps(dict(res, kind="changed", text=new.decode("utf-8", "replace"))).encode()
        except FileNotFoundError:
            pass
        me = by or pwd.getpwuid(os.getuid()).pw_name
        if keep and original:
            res["copy"], res["removed"] = _keep_copy(f, original, "edit", me, keep, home=Path(os.environ.get("HOME", "~")))
        if before_stat is None:
            with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644), "wb") as fh:
                fh.write(new)
        else:
            _install(path, new, before_stat)
        return json.dumps(dict(res, kind="written")).encode()

    code, raw = _caller_child(job)
    if code != 0:
        return Outcome("failed", [raw.decode("utf-8", "replace")])
    try:
        res = json.loads(raw)
    except ValueError:
        return Outcome("failed", [raw.decode("utf-8", "replace")[:200]])
    out = Outcome(res["kind"], res.get("lines", []), res.get("before", ""), res.get("after", ""),
                  res.get("copy", ""), res.get("text", "").encode())
    if out.kind == "written":
        _traced("edit", f, out, res.get("removed", []), say)
    return out


def write_own(f: File, based_on: bytes, new: bytes, t, *, say=None) -> Outcome:
    """v0.47.0 (B-069) — a text BOB computed for one of the account's own
    files (an authorized_keys line added or removed), written as an edit is:
    the tool checks it first, the former text is kept as a copy, the change
    traced; *based_on* is the text it was computed from — the file changed
    meanwhile, nothing is written."""
    if not f.own:
        raise ConfigError("needs_root")
    return _edit_own(f, t, ["bob"], lambda cmd: 0, new, say, expect=based_on)


def restore(f: File, c: Copy, t, *, ask=None, say=None) -> Outcome:
    """*f* given back the text of copy *c*: the same validation, the text it
    has now kept as a copy first, written."""
    from bob import team
    if f.kind in ("pub", "private"):
        raise ConfigError("read_only_" + f.kind, path=str(f.path))
    if f.own:
        return _restore_own(f, c, say)
    if _in_child():
        return restore_asked(f.tool, str(f.path), c.name, t, ask=ask, say=say)
    if not _root():
        raise ConfigError("needs_root")
    if not safe_path(str(f.path)):
        raise ConfigError("unsafe_path", path=str(f.path))
    if not team.gate(ATTRIBUTES[f.tool], "config_restore", t, ask=ask, say=say):
        return Outcome("refused_team")
    try:
        text = _read(c.path)
    except OSError as exc:
        raise ConfigError("copy_unreadable", name=c.name, reason=exc.strerror or str(exc)) from None
    if digest(text) != c.digest:
        raise ConfigError("copy_altered", name=c.name)
    try:
        before_stat = os.stat(f.path)
        original = _read(f.path)
    except OSError as exc:
        raise ConfigError("unreadable", path=str(f.path), reason=exc.strerror or str(exc)) from None
    return _apply(f, original, before_stat, text, "restore", t, say, copy_name=c.name)


def _restore_own(f: File, c: Copy, say) -> Outcome:
    """The caller's own file given back a copy, under that account."""
    import json
    keep = load_settings().copies
    from bob.annotations import operator
    by = operator().get("login") or ""

    def job():
        import pwd
        text = _read(c.path)
        if digest(text) != c.digest:
            return json.dumps({"kind": "copy_altered"}).encode()
        before_stat, original = os.stat(f.path), _read(f.path)
        res = {"before": digest(original), "after": digest(text), "copy": "", "removed": []}
        if text == original:
            return json.dumps(dict(res, kind="unchanged")).encode()
        ok, said = validate(f, text)
        if not ok:
            return json.dumps(dict(res, kind="refused", lines=said)).encode()
        if keep:
            res["copy"], res["removed"] = _keep_copy(f, original, "restore", by or pwd.getpwuid(os.getuid()).pw_name,
                                                     keep, home=Path(os.environ.get("HOME", "~")))
        _install(f.path, text, before_stat)
        return json.dumps(dict(res, kind="written")).encode()

    code, raw = _caller_child(job)
    if code != 0:
        return Outcome("failed", [raw.decode("utf-8", "replace")])
    res = json.loads(raw)
    if res["kind"] == "copy_altered":
        raise ConfigError("copy_altered", name=c.name)
    out = Outcome(res["kind"], res.get("lines", []), res.get("before", ""), res.get("after", ""), res.get("copy", ""))
    if out.kind == "written":
        _traced("restore", f, out, res.get("removed", []), say, restored=c.name)
    return out


# ---------------------------------------------------------------------------
# After a write: the reload, proposed
# ---------------------------------------------------------------------------

def _active(unit: str) -> bool:
    if not shutil.which("systemctl"):
        return False
    return _run(["systemctl", "is-active", "--quiet", unit])[0] == 0


def reload_command(tool: str) -> "tuple[list[str] | None, str]":
    """The command that makes the service read the file again, and a note
    key; None when there is nothing to reload (or it cannot be told)."""
    if tool == "ssh":
        for unit in ("ssh.service", "sshd.service"):
            if _active(unit):
                return ["systemctl", "reload", unit], ""
        if _active("ssh.socket"):
            return None, "reload_socket"
        if shutil.which("rc-service"):
            return ["rc-service", "sshd", "reload"], ""
        return None, "reload_unknown"
    if tool == "samba":
        for unit in ("smbd.service", "smb.service"):
            if _active(unit):
                return ["systemctl", "reload", unit], ""
        if shutil.which("rc-service") and os.path.exists("/etc/init.d/samba"):
            return ["rc-service", "samba", "reload"], ""
        return None, "reload_not_running"
    if tool == "cups":
        # cups.service cannot reload (CanReload=no, measured on Debian 13):
        # restarted; the queued jobs are kept on disk.
        if _active("cups.service"):
            return ["systemctl", "restart", "cups.service"], ""
        if shutil.which("rc-service") and os.path.exists("/etc/init.d/cupsd"):
            return ["rc-service", "cupsd", "restart"], ""
        return None, "reload_cups_not_running"
    if tool == "sources":
        return None, "reload_sources"
    if tool == "kernel":
        # v0.51.0 — every sysctl file applied in the order of the boot.
        return ["sysctl", "--system"], ""
    if tool == "grub":
        # v0.51.0 — grub.cfg made again from the files: update-grub where it
        # is (Debian's), else grub-mkconfig on the grub.cfg the audit reads.
        from bob import grub_knowledge as G
        if shutil.which("update-grub") or os.path.exists("/usr/sbin/update-grub"):
            return ["update-grub"], ""
        tool_path, cfg = G.mkconfig(), G.active_cfg()
        if tool_path and cfg:
            return [os.path.basename(tool_path), "-o", cfg], ""
        return None, "reload_grub_no_cfg"
    if tool == "nftables":
        # v0.59.0 (B-126 lot 1) — applying the file live (nft -f) replaces the
        # running ruleset and can cut the operator off. That is not an ordinary
        # reload: it is done under arm_ruleset, with an access confirmation
        # (lot 3), never here. The file edit holds at the next boot regardless.
        return None, "reload_nftables_armed"
    return None, "reload_bashrc"


def reload_for(f: File) -> "tuple[list[str] | None, str]":
    """v0.51.0 — the reload of *f*'s tool; a modprobe file has none: its
    lines hold at the module's next load."""
    if f.tool == "kernel" and f.kind == "modprobe":
        return None, "reload_modprobe"
    return reload_command(f.tool)


def reboot_note(f: File) -> str:
    """v0.56.0 (B-113) — a locale-key suffix for a change that holds only after
    a reboot, beyond reloading the service, or the empty string when the reload
    (or ``sysctl --system``) already makes it live. Regenerating grub.cfg sets
    the boot menu and the kernel command line, which the running kernel keeps
    until the next boot — so the screen says so once grub.cfg is made again.

    v0.56.0 (B-114's sibling, from the 19 December 2026 review) — a modprobe.d
    file may already be built into the initramfs (a blacklist or an option read
    at early boot): reloading the module is not enough, the initramfs is rebuilt
    (update-initramfs -u / dracut -f) and the host rebooted."""
    if f.tool == "grub":
        return "takes_effect_reboot"
    if f.tool == "kernel" and f.kind == "modprobe":
        return "takes_effect_initramfs"
    return ""


def run_reload(tool: str, command: "list[str]", say=None) -> "tuple[int, str]":
    if _in_child():
        return reload_written(tool, list(command), say=say)
    # v0.51.0 — the error output's last line: measured in the bench (12
    # December 2026), sysctl --system's last line out was "* Applying …",
    # its refusal on the error output.
    code, said = _run(command, err_only=True, **({"timeout": _GRUB_TIMEOUT} if tool == "grub" else {}))
    from bob import journals
    journals.record("fichiers", "config_file", op="reload", tool=tool, value=" ".join(command),
                    outcome=str(code), say=say)
    return code, said.strip().splitlines()[-1] if said.strip() else ""


# ---------------------------------------------------------------------------
# Help beside the lines: BOB's findings for the directives they set
# ---------------------------------------------------------------------------

#: v0.48.0 — sshd's words when the folder it runs in is absent: measured on
#: Ubuntu 26.04 (5 December 2026), ssh.service stopped behind ssh.socket —
#: systemd makes /run/sshd only when it starts the service; until then
#: ``sshd -t`` refuses every text, whatever it says.
_PRIVSEP_MISSING = "Missing privilege separation directory"


def refusal_hint(tool: str, lines, t) -> str:
    """What a refusal means when the tool's own words leave it obscure; "".
    BOB never makes that folder: it is the service manager's."""
    if tool != "ssh":
        return ""
    for ln in lines:
        if _PRIVSEP_MISSING in ln:
            path = ln.split(_PRIVSEP_MISSING, 1)[1].lstrip(" :").strip() or "/run/sshd"
            return t("config_files.hint.privsep_missing", path=path)
    return ""


def findings(tool: str, t) -> "list":
    """The findings of the audit section that reads *tool*'s files (ssh,
    samba), as the audit makes them now; [] for the others."""
    try:
        if tool == "ssh":
            from bob.checks import ssh
            return list(ssh.check_ssh(ssh.SSHSnapshot.from_system(), t).findings)
        if tool == "samba":
            from bob.checks import samba
            return list(samba.check_samba(samba.SambaSnapshot.from_system(), t).findings)
        if tool == "cups":
            from bob.checks import cups
            return list(cups.check_cups(cups.CupsSnapshot.from_system(), t).findings)
        if tool == "kernel":
            # v0.51.0 — the sections that read the kernel's settings and modules.
            from bob.checks import hardening, kernel_hardening, kexec_lockdown, module_blacklist
            return list(kernel_hardening.check_kernel_hardening(
                kernel_hardening.KernelHardeningSnapshot.from_system(), t).findings) \
                + list(hardening.check_hardening(hardening.HardeningSnapshot.from_system(), t).findings) \
                + list(kexec_lockdown.check_kexec_lockdown(kexec_lockdown.KexecLockdownSnapshot.from_system(),
                                                           t).findings) \
                + list(module_blacklist.check_module_blacklist(
                    module_blacklist.ModuleBlacklistSnapshot.from_system(), t).findings)
        if tool == "grub":
            from bob.checks import grub
            return list(grub.check_grub(grub.GrubSnapshot.from_system(), t).findings)
    except Exception:            # noqa: BLE001 — the help is help; never stops the screen
        return []
    return []


@dataclass(frozen=True)
class EditTarget:
    """v0.59.0 (B-124, lot 1) — where ``--manage-config``'s assisted editor
    opens to set an audit finding right: its *tool*, the *side* a directive
    needs (``sshd`` or ``ssh``; ``""`` for the single-file tools) and the
    *directive* key the editor positions on."""
    tool: str
    side: str
    directive: str


def edit_targets() -> "dict[str, tuple[EditTarget, ...]]":
    """{finding key → the assisted-edit targets that address it}, built from the
    ``findings`` each knowledge directive declares, over the tools whose audit
    maps to a managed file: ssh, samba, cups, kernel, grub, nftables (whose
    catalogue entry is a rule, not a directive — B-126 lot 1). A finding key
    absent from the result has no assisted edit (v0.59.0, B-124, lot 1).

    The pont (audit → assisted edit) is the reverse of this index: a finding's
    key leads to the directive that sets it right. A key may have several
    targets — two settings, or both ssh sides — so the value is a tuple, in the
    order the modules are scanned."""
    out: "dict[str, list[EditTarget]]" = {}

    def add(keys, target: EditTarget) -> None:
        for k in keys:
            bucket = out.setdefault(k, [])
            if target not in bucket:
                bucket.append(target)

    from bob import ssh_knowledge as _SK
    for side in _SK.SIDES:
        for d in _SK.directives(side):
            add(d.findings, EditTarget("ssh", side, d.key))
    from bob import samba_knowledge as _MK
    for s in _MK.settings():
        add(s.findings, EditTarget("samba", "", s.key))
    from bob import cups_knowledge as _CK
    for s in _CK.settings():
        add(s.findings, EditTarget("cups", "", s.key))
    from bob import sysctl_knowledge as _YK
    for s in _YK.settings():
        add(s.findings, EditTarget("kernel", "", s.key))
    from bob import grub_knowledge as _GK
    for s in _GK.settings():
        add(s.findings, EditTarget("grub", "", s.key))
    from bob import nftables_knowledge as _NK
    for r in _NK.rules():
        add(r.findings, EditTarget("nftables", "", r.key))
    return {k: tuple(v) for k, v in out.items()}


@dataclass(frozen=True)
class EditableFinding:
    """v0.59.0 (B-124, lot 2) — a finding of a report the assisted editor can
    set right: its *key*, a *label* to show (the fix message the report kept for
    that key, else the key itself) and the *targets* :func:`edit_targets` maps
    it to."""
    key: str
    label: str
    targets: "tuple[EditTarget, ...]"


def editable_findings(report: "Path") -> "list[EditableFinding]":
    """The ALERT/WARN findings *report* kept that lead to an assisted edit
    (v0.59.0, B-124, lot 2): its finding keys, filtered to those
    :func:`edit_targets` maps, each labelled and deduplicated. ``[]`` when the
    report keeps no finding keys (written before they were persisted, or no
    state at all) or none of them is editable."""
    from bob import compare
    baseline, _ = compare.load_report_state(report)
    keys = (baseline.finding_keys if baseline else None) or []
    labels = {f["key"]: f["message"] for f in (compare.load_report_fixes(report) or [])}
    idx = edit_targets()
    out: "list[EditableFinding]" = []
    seen: "set[str]" = set()
    for k in keys:
        if k in idx and k not in seen:
            seen.add(k)
            out.append(EditableFinding(k, labels.get(k, k), idx[k]))
    return out


#: v0.59.0 (B-124, lot 3) — the File ``--manage-config`` opens for a target: the
#: role that holds the tool's settings. ssh has two sides (server, client); the
#: kernel writes BOB's own sysctl drop-in, there is no single main file.
_TARGET_ROLE = {
    ("ssh", "sshd"): "main", ("ssh", "ssh"): "client",
    ("samba", ""): "main", ("cups", ""): "main",
    ("kernel", ""): "bob", ("grub", ""): "main",
    ("nftables", ""): "main",
}


def edit_file(target: EditTarget) -> "File | None":
    """The listed File the assisted editor opens for *target* — its tool and
    side's main file, or BOB's own sysctl file for the kernel — or None when the
    host lists none of that role (v0.59.0, B-124, lot 3)."""
    role = _TARGET_ROLE.get((target.tool, target.side))
    if role is None:
        return None
    return next((f for f in files(target.tool) if f.role == role), None)


@dataclass(frozen=True)
class PackageOrigin:
    """Whether a managed file still matches what its package shipped.

    v0.59.0 (B-125, lot 1) — offline only: it asks the package manager's own
    index and verifier, never the network. Four states, deliberately apart,
    the way ``FileOwner`` keeps "unowned" apart from "could not ask":

      * ``drifted``      — the manager owns the file and its content differs
                           from what the package shipped (an edited conffile).
      * ``pristine``     — owned, and the content still matches.
      * ``unowned``      — the manager answered, and no package owns it
                           (a file an operator added by hand).
      * ``unverifiable`` — nothing could be established: no manager, a manager
                           that cannot verify offline (pacman, apk — v1), or a
                           probe that did not answer. Never read as pristine.

    ``manager`` is the verifier that answered (``dpkg`` or ``rpm``), empty when
    none did; ``package`` the owning package when one is known.
    """

    manager: str
    package: str
    state: str


def _drift_state(verify_out: str, path: str) -> str:
    """``drifted`` when *verify_out* (``dpkg --verify`` / ``rpm -Vf``, both the
    rpm 9-column format) flags *path*'s content checksum (column 3 is ``5``),
    else ``pristine``: a file the verifier does not list is unchanged."""
    for line in verify_out.splitlines():
        parts = line.split()
        if parts and parts[-1] == path:
            flags = parts[0]
            return "drifted" if len(flags) >= 3 and flags[2] == "5" else "pristine"
    return "pristine"


def package_origin(f: File) -> PackageOrigin:
    """How *f* compares to what its owning package shipped, offline
    (v0.59.0, B-125, lot 1).

    Ownership goes through ``package_owning`` (the measured dpkg/rpm/pacman/apk
    probe); the content comparison through the distribution's own verifier.
    ``dpkg --verify`` and ``rpm -Vf`` both report a conffile whose checksum
    moved (``package_integrity`` filters those out precisely because they fire).
    pacman and apk own files but have no offline file verifier BOB models yet,
    so their files come back ``unverifiable`` with the package still named."""
    from bob.checks._run import package_owning
    owner = package_owning(str(f.path))
    if not owner.known:
        return PackageOrigin("", "", "unverifiable")
    if owner.package is None:
        return PackageOrigin("", "", "unowned")
    path = str(f.path)
    if shutil.which("dpkg"):
        _, out = _run(["dpkg", "--verify", owner.package])
        return PackageOrigin("dpkg", owner.package, _drift_state(out, path))
    if shutil.which("rpm"):
        _, out = _run(["rpm", "-Vf", path])
        return PackageOrigin("rpm", owner.package, _drift_state(out, path))
    return PackageOrigin("", owner.package, "unverifiable")


@dataclass(frozen=True)
class PristineCopy:
    """What the owning package shipped for a file, found offline — the baseline
    a drift is read against, and what a restore would put back.

    v0.59.0 (B-125, lot 2). ``data`` is the original bytes, or None when no
    offline source holds them (the honest answer, never an empty file). When
    present, ``source`` names where they came from — ``factory`` (systemd's
    ``/usr/share/factory/etc``), ``usr-etc`` (the split vendor tree), or
    ``deb-cache`` (the .deb apt still has) — and ``detail`` the path or archive.
    When absent, ``detail`` says why there was nothing to read."""

    data: "bytes | None"
    source: str
    detail: str


def _factory_candidates(path: str) -> "list[tuple[Path, str]]":
    """On-disk vendor copies to try for *path*, best first. Only ``/etc`` files
    have one: a factory tree and the ``/usr/etc`` mirror both shadow ``/etc``."""
    if not path.startswith("/etc/"):
        return []
    rest = path[len("/etc/"):]
    return [(Path(_FACTORY_ETC) / rest, "factory"), (Path(_USR_ETC) / rest, "usr-etc")]


def _cached_debs(package: str) -> "list[str]":
    """The .deb archives apt has cached for *package*, oldest name first."""
    return sorted(glob.glob(os.path.join(_APT_ARCHIVES, glob.escape(package) + "_*.deb")))


def _tar_member(tar: "tarfile.TarFile", path: str) -> "tarfile.TarInfo | None":
    """The regular-file member of *tar* at *path*, however it spells the prefix
    (``./etc/x``, ``etc/x`` and ``/etc/x`` are one file)."""
    want = path.lstrip("/")
    for m in tar.getmembers():
        name = m.name[2:] if m.name.startswith("./") else m.name
        if m.isfile() and name.lstrip("/") == want:
            return m
    return None


def _from_deb_cache(package: str, path: str) -> "PristineCopy | None":
    """*path* as the cached .deb for *package* shipped it, newest cached version
    first, or None when apt has cached none that carries the file."""
    for deb in reversed(_cached_debs(package)):
        code, data = _run_bytes(["dpkg-deb", "--fsys-tarfile", deb])
        if code != 0 or not data:
            continue
        try:
            with tarfile.open(fileobj=io.BytesIO(data)) as tar:
                member = _tar_member(tar, path)
                if member is None or member.size > _MAX:
                    continue
                stream = tar.extractfile(member)
                if stream is None:
                    continue
                return PristineCopy(stream.read(_MAX + 1)[:_MAX], "deb-cache", deb)
        except (tarfile.TarError, OSError):
            continue
    return None


def pristine_copy(f: File, origin: PackageOrigin) -> PristineCopy:
    """The bytes the owning package shipped for *f*, found offline, so a drift
    can be shown against them and set back (v0.59.0, B-125, lot 2).

    A cascade, each tier honest about not holding the file: a vendor copy
    already on disk (factory tree, then ``/usr/etc``), then — for a dpkg host —
    the .deb apt still has cached. rpm, pacman and apk hosts have no archive
    tier BOB extracts from yet, so there they fall to the on-disk tiers alone.
    Nothing is fetched; a host with a cleaned cache and no vendor tree gets a
    truthful "no offline source"."""
    path = str(f.path)
    for cand, source in _factory_candidates(path):
        try:
            return PristineCopy(_read(cand), source, str(cand))
        except OSError:
            continue
    if origin.manager == "dpkg" and origin.package:
        copy = _from_deb_cache(origin.package, path)
        if copy is not None:
            return copy
    return PristineCopy(None, "", "no offline source")


@dataclass(frozen=True)
class OriginView:
    """What ``--manage-config``'s origin panel shows for a file: its drift
    against the package, and — when drifted and an original was found offline —
    the diff to it and where it came from (v0.59.0, B-125, lot 3).

    ``state`` is the ``PackageOrigin`` state; ``diff`` the unified diff from the
    package original to the file as it is now (empty unless drifted and an
    original was found); ``available`` says a restore to the original is
    possible. When no original was found, ``detail`` says why."""

    state: str
    manager: str
    package: str
    source: str
    detail: str
    diff: "list[str]"
    available: bool


def _origin_diff(original: bytes, current: bytes, label: str, path: str) -> "list[str]":
    """The unified diff from the package *original* to *current* (what drifting
    changed; a restore would undo it), labelled with where each came from."""
    return list(difflib.unified_diff(
        original.decode("utf-8", "replace").splitlines(),
        current.decode("utf-8", "replace").splitlines(),
        label, path, lineterm="", n=2)) or []


def _origin_view(f: File) -> OriginView:
    origin = package_origin(f)
    if origin.state != "drifted":
        return OriginView(origin.state, origin.manager, origin.package, "", "", [], False)
    copy = pristine_copy(f, origin)
    if copy.data is None:
        return OriginView("drifted", origin.manager, origin.package, "", copy.detail, [], False)
    try:
        current = _read(f.path)
    except OSError as exc:
        return OriginView("drifted", origin.manager, origin.package, "", exc.strerror or str(exc), [], False)
    diff = _origin_diff(copy.data, current, copy.detail, str(f.path))
    return OriginView("drifted", origin.manager, origin.package, copy.source, copy.detail, diff, True)


def origin_view(f: File) -> OriginView:
    """How *f* compares to what its package shipped, for the origin panel — the
    drift state and, when drifted, the diff to the original. A root-only file is
    read through root (:func:`root_origin`); every other file here, offline."""
    if not f.own and _in_child():
        return root_origin(f.tool, str(f.path))
    return _origin_view(f)


def root_origin(tool: str, path: str) -> OriginView:
    """Served: the drift of a file root lists against its package, with the diff
    to the original. Gated like :func:`root_text` (B-110) — the diff reveals the
    content of a file only root may read."""
    _require_caller_full_sudo()
    return _origin_view(_listed(tool, path))


#: v0.50.0 — the findings by which a check says it did not read what it
#: judges: with one of them, no verdict on any value (DOCTRINE.md — an
#: unread source is said, never taken for a clean one).
UNREAD_KEYS = frozenset({
    "ssh.config_unreadable", "ssh.not_installed",
    "samba.conf_unreadable", "samba.conf_refused", "samba.include_per_client",
    "cups.cfg_unreadable",
    "package_authenticity.not_assessed", "package_authenticity.unreadable",
    "updates.no_apt",
})


def verdict(found, keys, match=None) -> "str | None":
    """The tone of a value from the audit's findings now (v0.50.0, asked by
    the user, 10 December 2026): ``bad`` (red) when a finding about it is an
    ALERT, ``neutral`` (yellow) a WARN, ``good`` (green) when the check ran,
    read, and raised none; None — no colour — when it did not run (*found*
    empty or None), did not read (``UNREAD_KEYS``), or only informs (INFO).
    A finding is about the value when its key is one of *keys* or starts
    with one (``ssh.permit_root_login_restricted`` is about PermitRootLogin)
    and, given *match*, ``match(finding)`` holds (a Samba share's finding
    names its share)."""
    from bob.scoring import FindingLevel
    if not found or not keys or any(getattr(f, "key", "") in UNREAD_KEYS for f in found):
        return None
    mine = [f for f in found
            if any(f.key == k or f.key.startswith((k + "_", k + ".")) for k in keys)
            and (match is None or match(f))]
    levels = {f.level for f in mine}
    if FindingLevel.ALERT in levels:
        return "bad"
    if FindingLevel.WARN in levels:
        return "neutral"
    if FindingLevel.INFO in levels:
        return None
    return "good"


def _directive(tool: str, line: str) -> str:
    s = line.strip()
    if not s or s.startswith(("#", ";", "[")):
        return ""
    if tool == "samba":
        return re.sub(r"\s+", " ", s.split("=", 1)[0]).strip().lower() if "=" in s else ""
    if tool == "cups" and s.startswith("<"):
        return ""                               # a <Location> or <Policy> block's bounds
    if tool == "grub":
        # v0.51.0 — an assignment names its variable.
        m = re.match(r"(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", s)
        return m.group(1).lower() if m else ""
    if tool == "kernel":
        # v0.51.0 — a sysctl line names its setting; a modprobe line its module.
        if "=" in s:
            return s.split("=", 1)[0].strip().lstrip("-").strip().lower()
        parts = s.split()
        return parts[1].lower() if len(parts) > 1 and parts[0].lower() in ("blacklist", "install", "options") else ""
    return s.split()[0].lower()


def marks(tool: str, text: str, found: "list") -> "dict[int, list]":
    """Line number (from 1) → the findings, not OK, whose message, detail or
    command names the directive that line sets."""
    from bob.scoring import FindingLevel
    concerned = [fd for fd in found if fd.level != FindingLevel.OK]
    out: "dict[int, list]" = {}
    for n, line in enumerate(text.splitlines(), 1):
        name = _directive(tool, line)
        if len(name) < 4:
            continue
        pattern = re.compile(r"(?<![\w-])" + re.escape(name).replace(r"\ ", r"\s*") + r"(?![\w-])", re.I)
        hits = [fd for fd in concerned if pattern.search(" ".join((fd.message, fd.detail, fd.cmd)))]
        if hits:
            out[n] = hits
    return out


# ---------------------------------------------------------------------------
# v0.46.0 (B-055 step 4, bloc D) — under ``sudo bob``, the screen runs as the
# account behind sudo or doas; root's side
# ---------------------------------------------------------------------------
# Designed with the user (3 December 2026). Root reads the files of its own
# list (:func:`files`), never the caller's own (theirs to read and write), and
# writes only from an intention: an edit it began itself (the text that comes
# back is the one exception decided: root takes it only for that edit, once,
# then checks it as in 0.45.1 — the tool's verdict, the file unchanged since
# root read it, the copy, the install, the journal), a copy found by its name
# among root's, a reload after a file of the tool was written in this session,
# root's own command. Its perimeter is asked by root.

#: The edits root began: token → (the file, the text root read, its state).
_PENDING: "dict[str, tuple[File, bytes, os.stat_result]]" = {}
_PENDING_MAX = 8
#: The tools a file was written for in this session (a reload follows one).
_WRITTEN: "set[str]" = set()
#: v0.48.0 (B-071) — per path written by root in this session: (tool, the
#: former bytes, the digest written). Read by :func:`reload_guarded`.
_LAST_WRITE: "dict[str, tuple[str, bytes, str]]" = {}
#: v0.50.0 — files the last write made (BOB's bash file): given back, removed.
_CREATED: "set[str]" = set()
#: A copy's name as :func:`_keep_copy` makes it.
_COPY_NAME = re.compile(r"\d{8}T\d{12}-(?:edit|restore)-[^/\x00-\x1f\x7f]{1,240}")
_DIGEST = re.compile(r"[0-9a-f]{64}")


def _in_child() -> bool:
    from bob import _collector
    return _collector.in_child()


def _listed(tool: str, path: str) -> File:
    """*path* as root lists it for *tool*, never one of the caller's own."""
    f = next((g for g in files(tool) if str(g.path) == path and not g.own), None) if tool in TOOLS else None
    if f is None:
        raise ConfigError("not_listed", path=path, tool=tool)
    return f


def _copy_named(f: File, name: str) -> Copy:
    c = next((c for c in copies(f) if c.name == name), None)
    if c is None:
        raise ConfigError("no_copy", name=name, path=str(f.path))
    return c


def root_text(tool: str, path: str) -> str:
    """Served: the text of a file root lists (a private key never).

    v0.55.0 (B-110) — gated like the writes (B-107): an account whose sudo or
    doas rules do not grant everything must not read, through root, the content
    of a file only root can read (a GRUB password hash in
    ``/etc/grub.d/01_bob_password``, an APT proxy credential…). The audit does
    not come here — it reads files as the account; only the ``--manage-config``
    screen asks root for a listed file's text."""
    _require_caller_full_sudo()
    return read_text(_listed(tool, path))


def root_copies(tool: str, path: str) -> "list[Copy]":
    _require_caller_full_sudo()        # v0.55.0 (B-110) — a copy is of a root-only file too
    return copies(_listed(tool, path))


def root_copy_text(tool: str, path: str, name: str) -> str:
    _require_caller_full_sudo()        # v0.55.0 (B-110)
    f = _listed(tool, path)
    return copy_text(f, _copy_named(f, name))


def root_compare(tool: str, path: str, name: str) -> "list[str]":
    _require_caller_full_sudo()        # v0.55.0 (B-110)
    f = _listed(tool, path)
    return compare(f, _copy_named(f, name))


def edit_begin(tool: str, path: str, t, *, ask=None, say=None) -> "dict | None":
    """Served (a dialog): root begins the edit of a file it lists — what
    :func:`edit` checks before the editor (a key, root, a safe path, the
    perimeter) — keeps the text it read and the file's state, and gives the
    text and a token. None: the perimeter said no."""
    import base64
    import secrets
    from bob import team
    f = _listed(tool, path)
    if f.kind in ("pub", "private"):
        raise ConfigError("read_only_" + f.kind, path=path)
    if not _root():
        raise ConfigError("needs_root")
    if not safe_path(path):
        raise ConfigError("unsafe_path", path=path)
    _require_caller_full_sudo()        # v0.55.0 (B-107)
    if not team.gate(ATTRIBUTES[tool], "config_edit", t, ask=ask, say=say):
        return None
    before_stat, original = _begin_read(f)
    while len(_PENDING) >= _PENDING_MAX:
        _PENDING.pop(next(iter(_PENDING)))
    token = secrets.token_hex(16)
    _PENDING[token] = (f, original, before_stat)
    # base64 because JSON carries no raw bytes: a config file's text crosses
    # between root and the screen's child as data. Reported by a static scanner
    # (PkgRadar, on 0.46.0) as "base64 decode combined with exec/subprocess". A
    # false positive, read on 4 December 2026: the text decoded is a config
    # file's, checked by its own tool (sshd -t, testparm…) and written as a
    # file — never executed; this module's subprocesses are those tools, the
    # editor and the services' reloads.
    # Kept as it is: another encoding would bring no security.
    return {"token": token, "text": base64.b64encode(original).decode("ascii")}


def edit_done(token: str, text: "str | None", t, *, say=None) -> "Outcome | None":
    """Served (a dialog): the text of an edit root began, base64 — taken once,
    for that edit only, then checked and written as :func:`edit` does. *text*
    None: the editor failed, the edit is dropped."""
    import base64
    import binascii
    begun = _PENDING.pop(token, None)
    if begun is None:
        raise ValueError("no edit begun under this token")
    if text is None:
        return None
    try:
        new = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("not base64") from None
    if len(new) > _MAX:
        return Outcome("editor", ["too_big"])
    f, original, before_stat = begun
    out = _apply(f, original, before_stat, new, "edit", t, say)
    if out.kind == "written":
        _WRITTEN.add(f.tool)
    return out


def _edit_split(f: File, t, command, run_editor, start, ask, say) -> Outcome:
    """The split's child: root begins the edit and takes the text back; the
    editor runs here, under the account, as it ran in 0.45.1's child."""
    import base64
    begun = edit_begin(f.tool, str(f.path), t, ask=ask, say=say)
    if begun is None:
        return Outcome("refused_team")
    original = base64.b64decode(begun["text"])
    new = _edit_privately(f.path.name, original if start is None else start, command, run_editor)
    if new in (b"\0editor", b"\0too_big"):
        edit_done(begun["token"], None, t, say=say)
        return Outcome("editor", [new.decode("utf-8", "replace").strip("\0")])
    return edit_done(begun["token"], base64.b64encode(new).decode("ascii"), t, say=say)


def restore_asked(tool: str, path: str, name: str, t, *, ask=None, say=None) -> Outcome:
    """Served (a dialog): a file root lists given back the copy root finds by
    its name — :func:`restore`'s checks and perimeter."""
    f = _listed(tool, path)
    _require_caller_full_sudo()        # v0.55.0 (B-107)
    out = restore(f, _copy_named(f, name), t, ask=ask, say=say)
    if out.kind == "written":
        _WRITTEN.add(tool)
    return out


def restore_origin(tool: str, path: str, t, *, ask=None, say=None) -> Outcome:
    """Served (a dialog), v0.59.0 (B-125, user 23 December 2026): give a managed
    file back what its package shipped. The original is the one found offline
    (:func:`pristine_copy`); it is written by the same safe path as a copy
    restore — the tool checks it, the current text is kept as a copy first, a
    failed write is rolled back. Only a file BOB lists for *tool* (never the
    caller's own), gated like the other writes (B-107); refused when the file is
    not drifted, or no offline original was found."""
    from bob import team
    f = _listed(tool, path)
    if not _root():
        raise ConfigError("needs_root")
    _require_caller_full_sudo()        # v0.55.0 (B-107)
    if not safe_path(str(f.path)):
        raise ConfigError("unsafe_path", path=str(f.path))
    origin = package_origin(f)
    if origin.state != "drifted":
        raise ConfigError("not_drifted", path=str(f.path))
    copy = pristine_copy(f, origin)
    if copy.data is None:
        raise ConfigError("no_origin", path=str(f.path))
    if not team.gate(ATTRIBUTES[tool], "config_restore", t, ask=ask, say=say):
        return Outcome("refused_team")
    try:
        before_stat = os.stat(f.path)
        original = _read(f.path)
    except OSError as exc:
        raise ConfigError("unreadable", path=str(f.path), reason=exc.strerror or str(exc)) from None
    return _apply(f, original, before_stat, copy.data, "restore", t, say, copy_name=copy.source)


def _deletable_file(f: File) -> bool:
    """A configuration drop-in ``bob --manage-config`` may delete from disk:
    root's (not the caller's own), in a known drop-in directory of its tool,
    with a known suffix — an apt source in ``/etc/apt/sources.list.d``
    (``*.list`` / ``*.sources``), or an ssh drop-in in
    ``/etc/ssh/sshd_config.d`` or ``/etc/ssh/ssh_config.d`` (``*.conf``). The
    main files (``/etc/apt/sources.list``, ``sshd_config``, ``ssh_config``)
    have the tool's own ``/etc`` directory as parent, not a drop-in directory,
    so they are editable (``e``) but never deleted here. The directories are
    read at call time (seams for the tests). v0.58.0 (user, 21 December
    2026)."""
    if f.own:
        return False
    dropins = {
        "sources": ((_APT_PARTS,), (".list", ".sources")),
        "ssh": ((_SSHD_CONFIG_D, _SSH_CONFIG_D), (".conf",)),
    }
    spec = dropins.get(f.tool)
    if spec is None:
        return False
    dirs, suffixes = spec
    return f.path.parent in dirs and f.path.suffix in suffixes


def is_deletable_file(f: File) -> bool:
    """Whether :func:`remove_config_file` would accept *f* — the screens offer
    only these for deletion."""
    return _deletable_file(f)


def _unlink_file(path: Path) -> None:
    """Remove the directory entry *path* without following a symlink for the
    leaf: the parent opened as a descriptor, the name unlinked through it (a
    link is removed, never its target). The parent is root's alone and in no
    tree another account can write — :func:`safe_path` checked it."""
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.unlink(path.name, dir_fd=dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def remove_config_file(tool: str, path: str, t, *, ask=None, say=None) -> Outcome:
    """Served (a dialog), v0.58.0 (user, 21 December 2026): delete a
    configuration drop-in from disk, a restorable copy kept first (the person's
    choice). Only a file BOB lists for *tool* that :func:`_deletable_file`
    accepts — never a main file, never a path in a tree another account can
    write. Gated like the other writes (B-107): the caller's sudo or doas must
    grant everything."""
    from bob import journals, team
    f = _listed(tool, path)
    if not _deletable_file(f):
        raise ConfigError("not_deletable", path=path)
    if not _root():
        raise ConfigError("needs_root")
    _require_caller_full_sudo()        # v0.55.0 (B-107)
    if not safe_path(str(f.path)):
        raise ConfigError("unsafe_path", path=str(f.path))
    if not team.gate(ATTRIBUTES[tool], "config_delete", t, ask=ask, say=say):
        return Outcome("refused_team")
    try:
        original = _read(f.path)
    except OSError as exc:
        raise ConfigError("unreadable", path=path, reason=exc.strerror or str(exc)) from None
    by = team._actor() or "root"
    keep = load_settings().copies
    out = Outcome("deleted", before=digest(original))
    removed: "list[str]" = []
    if keep:
        out.copy, removed = _keep_copy(f, original, "delete", by, keep)
    # B-120: an old copy _keep_copy evicted is gone from disk before the unlink;
    # journal that eviction first, so a unlink that fails cannot leave it unrecorded.
    for name in removed:
        journals.record("fichiers", "config_file", op="copy_removed", tool=tool, path=str(f.path),
                        copy=name, say=say)
    try:
        _unlink_file(f.path)
    except OSError as exc:
        return Outcome("failed", [exc.strerror or str(exc)], out.before, "", out.copy)
    _LAST_WRITE.pop(str(f.path), None)
    _CREATED.discard(str(f.path))
    _record("delete", f, out, say)
    return out


def _host_key_files(name: str) -> "list[File]":
    """The files BOB lists for the host key *name* — its private file, .pub and
    any -cert.pub, in /etc/ssh — deleted together as one key. v0.58.0 (user,
    21 December 2026)."""
    want = {name, name + ".pub", name + "-cert.pub"}
    return [f for f in files("ssh") if f.role in ("host_private", "host_pub")
            and f.path.parent == _SSH_DIR and f.path.name in want]


def is_deletable_host_key(name: str) -> bool:
    """Whether :func:`remove_host_key` would accept *name* — the screen offers
    only these for deletion."""
    return name.startswith("ssh_host_") and bool(_host_key_files(name))


def remove_host_key(name: str, t, *, ask=None, say=None) -> Outcome:
    """Served (a dialog), v0.58.0 (user, 21 December 2026): delete a host key's
    files (private, .pub, -cert.pub) from /etc/ssh, a restorable copy of each
    kept first (the person's choice). This changes the host's ssh identity —
    clients that knew it warn until their known_hosts is updated. Only a host
    key BOB lists (``ssh_host_*`` in /etc/ssh), never a path in a tree another
    account can write. Gated like the other writes (B-107): the caller's sudo
    or doas must grant everything."""
    from bob import journals, team
    if not name.startswith("ssh_host_"):
        raise ConfigError("not_a_host_key", name=name)
    group = _host_key_files(name)
    if not group:
        raise ConfigError("not_listed", path=name, tool="ssh")
    if not _root():
        raise ConfigError("needs_root")
    _require_caller_full_sudo()        # v0.55.0 (B-107)
    for f in group:
        if f.path.parent != _SSH_DIR or not safe_path(str(f.path)):
            raise ConfigError("unsafe_path", path=str(f.path))
    if not team.gate(ATTRIBUTES["ssh"], "config_delete", t, ask=ask, say=say):
        return Outcome("refused_team")
    keep = load_settings().copies
    by = team._actor() or "root"
    removed: "list[str]" = []
    for f in group:        # a restorable copy of every file first, then the unlinks
        try:
            original = _read(f.path)
        except OSError as exc:
            raise ConfigError("unreadable", path=str(f.path), reason=exc.strerror or str(exc)) from None
        if keep:
            cname, rem = _keep_copy(f, original, "delete", by, keep)
            removed += rem
    # B-120: an old copy _keep_copy evicted is gone from disk the moment it ran;
    # journal that eviction before the unlinks, so a unlink that fails mid-group
    # (a multi-file unlink is not atomic — the partial state is signalled and
    # recoverable from the copies kept first) cannot leave it unrecorded.
    for cn in removed:
        journals.record("fichiers", "config_file", op="copy_removed", tool="ssh", path=name, copy=cn, say=say)
    out = Outcome("deleted")
    for f in group:
        try:
            _unlink_file(f.path)
        except OSError as exc:
            return Outcome("failed", [exc.strerror or str(exc)])
        _LAST_WRITE.pop(str(f.path), None)
        _CREATED.discard(str(f.path))
        _record("delete", f, Outcome("deleted"), say)
    return out


def reload_written(tool: str, command: "list[str]", *, say=None) -> "tuple[int, str]":
    """Served (a dialog): the reload of a tool a file was written for in this
    session — root's own command, run only when it is the one the person was
    shown and confirmed."""
    if tool not in _WRITTEN:
        raise ValueError(f"{tool}: nothing of it written in this session")
    own, _note = reload_command(tool)
    if own != list(command):
        raise ConfigError("reload_changed", command=" ".join(own or []) or "—")
    _WRITTEN.discard(tool)
    return run_reload(tool, own, say=say)


def reload_guarded(tool: str, path: str, command: "list[str]", *, say=None) -> dict:
    """Served (a dialog), v0.48.0 (B-071): sshd's reload after a file written
    in this session, with the timed rollback armed first. Root's own
    command, run only when it is the one the person was shown. {"token",
    "how" (systemd | detached), "seconds", "code", "last"}."""
    from bob import config_rollback as R
    from bob import journals
    if not _root():
        raise ConfigError("needs_root")
    if tool != "ssh" or path not in _LAST_WRITE or _LAST_WRITE[path][0] != tool:
        raise ValueError(f"{path}: not written for sshd in this session")
    own, note = reload_command(tool)
    # sshd started by its socket (ssh.socket): no reload — the next
    # connection reads the file; the rollback is armed all the same.
    socket = own is None and note == "reload_socket" and not command
    if not socket and (own is None or own != list(command)):
        raise ConfigError("reload_changed", command=" ".join(own or []) or "—")
    _tool, before, after = _LAST_WRITE.pop(path)
    seconds = load_settings().rollback
    try:
        token, how = R.arm(tool, path, before, after, seconds)
    except (OSError, ValueError) as exc:
        # v0.48.0 (external review; decided with the user, 5 December 2026) —
        # no file of sshd's is left without its rollback: the former text
        # goes back at once, sshd not reloaded.
        reason = getattr(exc, "strerror", None) or str(exc)
        journals.record("fichiers", "config_file", op="rollback_unarmed", tool=tool, path=path,
                        value=reason, say=say)
        given = R.give_back(tool, path, before, after)
        raise ConfigError(f"rollback_unarmed_{given}", reason=reason) from None
    journals.record("fichiers", "config_file", op="rollback_armed", tool=tool, path=path,
                    value=str(seconds), say=say)
    _WRITTEN.discard(tool)      # this write's reload is this one
    if socket:
        return {"token": token, "how": how, "seconds": seconds, "code": None, "last": ""}
    code, said = _run(own)
    journals.record("fichiers", "config_file", op="reload", tool=tool, value=" ".join(own),
                    outcome=str(code), say=say)
    last = said.strip().splitlines()[-1] if said.strip() else ""
    return {"token": token, "how": how, "seconds": seconds, "code": code, "last": last}


def give_back_written(tool: str, path: str, *, say=None) -> str:
    """Served (a dialog), v0.50.0 (B-077, decided with the user, 6 December
    2026): a bash file written in this session given its former text back at
    once — a new shell no longer started after the write; B-078 — an apt
    file after which apt no longer reads its files; B-079 — a Samba file
    after which testparm no longer loads them. The file BOB made (its
    own bash or apt file) is removed. Only into the file root wrote, never over
    a later change: "done", "skipped" or "failed", each journaled."""
    from bob import config_rollback as R
    from bob import journals
    if not _root():
        raise ConfigError("needs_root")
    if tool not in ("bashrc", "sources", "samba") or path not in _LAST_WRITE or _LAST_WRITE[path][0] != tool:
        raise ValueError(f"{path}: not written for bash, apt or Samba in this session")
    _tool, before, after = _LAST_WRITE.pop(path)
    if path in _CREATED:
        _CREATED.discard(path)
        try:
            if digest(_read(Path(path))) != after:
                journals.record("fichiers", "config_file", op="rollback_skipped", tool=tool, path=path, say=say)
                return "skipped"
            os.unlink(path)
        except OSError as exc:
            journals.record("fichiers", "config_file", op="rollback_failed", tool=tool, path=path,
                            value=exc.strerror or str(exc), say=say)
            return "failed"
        journals.record("fichiers", "config_file", op="rollback_given", tool=tool, path=path, say=say)
        return "done"
    return R.give_back(tool, path, before, after)


def rollback_keep(token: str, *, say=None) -> bool:
    """Served (a dialog), v0.48.0 (B-071): the change kept. False: too
    late, the former text is already back."""
    from bob import config_rollback as R
    return R.keep(token)


def rollback_now(token: str, *, say=None) -> str:
    """Served (a dialog), v0.48.0 (B-071): the former text back at once."""
    from bob import config_rollback as R
    return R.now(token)


def ufw_status(*, say=None) -> str:
    """Served (v0.59.0, B-126 lot 3 step 1): ``ufw status verbose`` read by
    root, for the ufw screen of --manage-config. ufw needs root, so the child
    (the calling account) reads nothing on its own — the screen then says the
    state was not read. Routed to root (``_SCREENS``), it is filled in. A read
    of firewall state only: no argument crosses, no write."""
    from bob.checks import _ufw
    return _ufw.status_verbose()


#: v0.59.0 (B-126 lot 3) — ufw's IPV6=no turned on, as a fixed argv (never a
#: shell): ufw-init drops all IPv6 when IPV6=no, so an allow cannot keep an
#: IPv6 SSH path open unless IPv6 is on first (measured v0.24.2). The pattern
#: is constant — the same sed ``_ufw.enable_cmd`` prints, run as root here.
_UFW_IPV6_ON = ("sed", "-i", "-E", r"s/^IPV6[[:space:]]*=[[:space:]]*no\b.*/IPV6=yes/I", "/etc/default/ufw")


def apply_ufw_guarded(action: str, ssh_ports: "list[int] | None", t, *,
                      ipv6_off: bool = False, ask=None, say=None) -> "dict | None":
    """Served (a dialog), v0.59.0 (B-126 lot 3): a ufw hardening action applied
    live with the timed rollback armed first — the on/off switch the user asked
    for (24 December 2026), and, the same day, the default-deny-incoming and
    logging actions of the closed catalogue (:mod:`bob.ufw_knowledge`).

    *action* is ``"enable"``, ``"disable"``, ``"deny_incoming"`` or
    ``"logging"``. ``enable`` and ``deny_incoming`` can cut the operator (ufw
    denies incoming by default; the policy turns to deny), so the SSH ports are
    allowed first (``ssh_ports`` None means the listening set was not read:
    refused, as the audit's own ``enable_cmd`` declines rather than guess), and
    for ``enable`` IPv6 is turned on when ufw had it off and sshd answers over
    it (*ipv6_off*). The rollback's revert is the opposite switch for
    enable/disable, and the value ufw had **before** for the policy and logging
    actions — read here, server-side (``ufw status verbose``), never taken from
    the child — so ``default deny incoming`` is put back to the prior incoming
    policy and ``logging low`` to the prior level. ``logging`` cannot lock
    anyone out but is armed all the same (the user's choice: every action is
    reversible the same way). The rollback undoes the change unless the person,
    from a new connection, says the access still holds.

    Each command runs on its own (never a ``&&`` string — ``--fix --apply`` once
    ran one as a single argv and only the first took: see ``_ufw.enable_cmd``).
    {"token", "how", "seconds", "code", "last"}; None when the perimeter said
    no."""
    from bob import config_rollback as R
    from bob import journals
    from bob import team
    if action not in ("enable", "disable", "deny_incoming", "logging"):
        raise ValueError(f"not a ufw action: {action!r}")
    if not _root():
        raise ConfigError("needs_root")
    if shutil.which("ufw") is None:
        raise ConfigError("unavailable_no_ufw")
    _require_caller_full_sudo()
    if not team.gate(ATTRIBUTES["ufw"], "config_edit", t, ask=ask, say=say):
        return None
    pre: "list[list[str]]" = []
    if action in ("enable", "deny_incoming"):
        if ssh_ports is None:
            raise ConfigError("ufw_no_ssh_ports")
        ports = sorted(set(ssh_ports))
        if action == "enable" and ipv6_off and ports:
            pre.append(list(_UFW_IPV6_ON))
        pre += [["ufw", "allow", f"{p}/tcp"] for p in ports]
    if action in ("enable", "disable"):
        revert = "disable" if action == "enable" else "enable"
        apply_argv = ["ufw", "--force", action]
    else:
        # The revert is the value ufw has now, read server-side before the
        # change; an unreadable value is no net, so the change is refused.
        from bob import ufw_knowledge as UK
        from bob.checks import _ufw
        status = UK.read_status(_ufw.status_verbose())
        if action == "deny_incoming":
            if status.incoming not in ("allow", "deny", "reject"):
                raise ConfigError("ufw_policy_unread")
            revert = "default:" + status.incoming + ":incoming"
            apply_argv = ["ufw", "default", "deny", "incoming"]
        else:  # logging
            if status.logging not in ("off", "on", "low", "medium", "high", "full"):
                raise ConfigError("ufw_logging_unread")
            revert = "logging:" + status.logging
            apply_argv = ["ufw", "logging", "low"]
    # The allows (and the IPv6 edit) never shut anyone out — they run before
    # the rollback is armed. The change that can, runs after.
    for argv in pre:
        code, _said = _run(argv)
        journals.record("fichiers", "config_file", op="ufw", tool="ufw",
                        value=" ".join(argv), outcome=str(code), say=say)
    seconds = load_settings().rollback
    try:
        token, how = R.arm_ufw(revert, seconds)
    except (OSError, ValueError) as exc:
        # The change is not made if its rollback could not be armed: a ufw
        # enable with no net would be exactly the remote lockout lot 3 exists
        # to prevent (incidents 0.24.3 / 0.26.0). The allows above are harmless.
        reason = getattr(exc, "strerror", None) or str(exc)
        journals.record("fichiers", "config_file", op="rollback_unarmed", tool="ufw",
                        path="ufw:" + action, value=reason, say=say)
        raise ConfigError("ufw_unarmed", reason=reason) from None
    journals.record("fichiers", "config_file", op="rollback_armed", tool="ufw",
                    path="ufw:" + action, value=str(seconds), say=say)
    code, said = _run(apply_argv)
    journals.record("fichiers", "config_file", op="ufw", tool="ufw",
                    value=" ".join(apply_argv), outcome=str(code), say=say)
    last = said.strip().splitlines()[-1] if said.strip() else ""
    return {"token": token, "how": how, "seconds": seconds, "code": code, "last": last}


#: v0.59.0 (B-126, lot 3) — the standard iptables table names the iptables-nft
#: compatibility layer creates in the ip/ip6 families (ufw, docker, a hand-run
#: iptables all land here). A live ruleset holding one is iptables', not a file
#: nftables manages — the firewall-stack audit reads it the same way
#: (``firewall_stack._has_user_nft_rules``).
_IPTABLES_NFT_TABLES = frozenset({"filter", "nat", "mangle", "raw", "security"})


def _ruleset_has_iptables_nft(ruleset: str) -> bool:
    """Whether the live nft ruleset holds tables the iptables-nft layer manages:
    a standard iptables table in the ip/ip6 family, or nft's own "managed by
    iptables-nft" warning. Loading a plain nft script over such a ruleset would
    clobber it — the same hazard firewalld's gate guards against."""
    if "managed by iptables-nft" in ruleset:
        return True
    for line in ruleset.splitlines():
        m = re.match(r"\s*table\s+(?:ip|ip6)\s+(\w+)", line)
        if m and m.group(1) in _IPTABLES_NFT_TABLES:
            return True
    return False


def apply_nftables_guarded(path: str, t, *, ask=None, say=None) -> "dict | None":
    """Served (a dialog), v0.59.0 (B-126 lot 3): the nftables script loaded into
    the running kernel (``nft -f <path>``) with the ruleset rollback armed
    first. The file edit (``config_files.edit``) already holds at the next boot;
    this makes it live now, and ``nft -f`` replaces the running ruleset, so it
    can cut the operator off — hence the armed rollback and the access
    confirmation, as sshd's reload (0.48.0).

    The live ruleset is read first (``capture_ruleset``), armed to come back in
    *seconds*, then the file is loaded. A refusal rather than a blind apply when:
    the file is not the one the service loads; firewalld runs it, or iptables
    (via the iptables-nft layer: ufw, docker) manages the live ruleset — either
    owns it, and ``nft -f`` under it would fight and desync; the live ruleset
    cannot be read, or the rollback cannot be armed (no net). {"token", "how",
    "seconds", "code", "last"}; None when the perimeter said no."""
    from bob import config_rollback as R
    from bob import journals
    from bob import team
    if not _root():
        raise ConfigError("needs_root")
    if shutil.which("nft") is None:
        raise ConfigError("unavailable_no_nft")
    if path != str(nftables_conf_path()):
        raise ConfigError("nft_not_managed_path", path=path)
    # firewalld owns the kernel ruleset; loading a file under it desyncs the two.
    if _active("firewalld.service"):
        raise ConfigError("nft_firewalld")
    snapshot = R.capture_ruleset("nftables")
    if snapshot is None:
        raise ConfigError("nft_capture_failed")
    # iptables (via the iptables-nft layer: ufw, docker, a hand-run iptables)
    # owns the live ruleset; loading a plain nft script would clobber it. The
    # file still holds at the next boot — only the live load is refused.
    if _ruleset_has_iptables_nft(snapshot.decode("utf-8", "replace")):
        raise ConfigError("nft_iptables")
    _require_caller_full_sudo()
    if not team.gate(ATTRIBUTES["nftables"], "config_edit", t, ask=ask, say=say):
        return None
    seconds = load_settings().rollback
    try:
        token, how = R.arm_ruleset("nftables", snapshot, seconds)
    except (OSError, ValueError) as exc:
        # The ruleset is not loaded if its rollback could not be armed: a load
        # that cuts the operator with no net is the lockout lot 3 prevents.
        reason = getattr(exc, "strerror", None) or str(exc)
        journals.record("fichiers", "config_file", op="rollback_unarmed", tool="nftables",
                        path=path, value=reason, say=say)
        raise ConfigError("nft_unarmed", reason=reason) from None
    journals.record("fichiers", "config_file", op="rollback_armed", tool="nftables",
                    path=path, value=str(seconds), say=say)
    argv = ["nft", "-f", path]
    code, said = _run(argv, err_only=True)
    journals.record("fichiers", "config_file", op="nft_load", tool="nftables",
                    path=path, value=" ".join(argv), outcome=str(code), say=say)
    last = said.strip().splitlines()[-1] if said.strip() else ""
    return {"token": token, "how": how, "seconds": seconds, "code": code, "last": last}


def _write_own_trace(op: str, f: File, out: Outcome, removed, say, restored: str = "") -> None:
    _record(op, f, out, say, **({"restored": restored} if restored else {}))
    from bob import journals
    for name in removed:
        journals.record("fichiers", "config_file", op="copy_removed", tool=f.tool, path=str(f.path),
                        copy=name, say=say)


def _traced(op: str, f: File, out: Outcome, removed, say, restored: str = "") -> None:
    """The trace of an edit or a restore of the caller's own file — asked of
    root by the child of a split (root's journal)."""
    if _in_child():
        trace_own(op, f.tool, str(f.path), out.before, out.after, out.copy, list(removed), restored, say=say)
    else:
        _write_own_trace(op, f, out, removed, say, restored)


def trace_own(op: str, tool: str, path: str, before: str, after: str, copy: str = "",
              removed: "list[str] | None" = None, restored: str = "", *, say=None) -> None:
    """Served (a dialog): what the child did to one of the caller's own files,
    written to root's journal — checked first: one of the caller's files as
    root lists them, digests, copies' names as BOB makes them. Root cannot read
    the file (the caller's): it writes what it was told, as for the address
    book (decided alone, 3 December 2026)."""
    removed = list(removed or [])
    if op not in ("edit", "restore") or not all(_DIGEST.fullmatch(d) for d in (before, after)):
        raise ValueError("not a trace of an edit or a restore")
    if not all(_COPY_NAME.fullmatch(n) for n in [*removed, *(x for x in (copy, restored) if x)]):
        raise ValueError("not a copy's name")
    f = next((g for g in files(tool) if g.own and str(g.path) == path), None) if tool in TOOLS else None
    if f is None:
        raise ConfigError("not_listed", path=path, tool=tool)
    _write_own_trace(op, f, Outcome("written", before=before, after=after, copy=copy), removed, say, restored)
