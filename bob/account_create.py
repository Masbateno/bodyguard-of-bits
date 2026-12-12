"""v0.50.0 (B-064) — an account created from BOB.

Decided with the user (6, 10 and 11 December 2026): the account is made with
the host's own tool — ``useradd -m -s /bin/bash NAME`` (``/bin/sh`` where
there is no bash), busybox's ``adduser -D -s SHELL NAME`` where there is no
useradd — and its access is chosen when it is made:

- a password: ``passwd NAME`` runs on the terminal, it asks; BOB never sees,
  passes or writes a password;
- an SSH key: a public key pasted, written to ``~NAME/.ssh/authorized_keys``;
- none for now: no password, no key — no way in until one is given.

Measured on 11 December 2026 (Debian 13, Fedora 44, Alpine 3.24), each
fact behind a step below:

- useradd and busybox adduser both leave the password field at ``!``, which
  sshd without PAM (Alpine) reads as a locked account: a key is refused
  ("account is locked"). With ``*`` — no password can match, not locked —
  the key is accepted everywhere. So an account given a key gets ``*``
  (``usermod -p '*'``; busybox: ``chpasswd -e`` reading ``NAME:*``).
- busybox ``passwd -u`` on ``!`` leaves an EMPTY password: never used.
- useradd accepts "Bob", "1abc", "a.b", a 33-character name; BOB applies
  Debian's rule first (``NAME_RE``), decided with the user.
- busybox adduser makes the home 2755 (readable by all, setgid); useradd
  follows HOME_MODE (else UMASK) of /etc/login.defs — 0700 on Debian 13 and
  Fedora 44. A home others may read gets ``chmod 700`` (decided with the
  user), shown with the rest before anything runs.
- ``adduser -s /bin/bash`` is accepted where bash is absent: the account
  could never log in. The shell is /bin/bash only where it exists.
- ``passwd`` left without a password: code 10 (shadow) or 1 (busybox), the
  field unchanged (``!``): the account has no password.

Every step is a command shown whole before it runs, then run on the
terminal through the person's own sudo or doas (bob/tui/account_new.py);
the account is read again afterwards — a code 0 proves nothing.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass
from pathlib import Path

#: Debian adduser's default NAME_REGEX (decided with the user, 11 December
#: 2026): lowercase letters, digits, _ and -, not a digit or - first, 32 at most.
#: \Z, not $: $ matches before a final newline ("root\n" would pass).
NAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}\Z")
ACCESS = ("password", "key", "none")

LOGIN_DEFS = Path("/etc/login.defs")
USERADD_DEFAULTS = Path("/etc/default/useradd")
BASH = Path("/bin/bash")
#: busybox adduser's home mode, measured on Alpine 3.24 (busybox 1.37).
BUSYBOX_HOME_MODE = 0o2755


def _account_exists(name: str) -> bool:
    import pwd
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def _group_exists(name: str) -> bool:
    import grp
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def check_name(name: str) -> "str | None":
    """Why *name* cannot be made (``rule``, ``account_exists``,
    ``group_exists``), or None."""
    if not NAME_RE.match(name):
        return "rule"
    if _account_exists(name):
        return "account_exists"
    if _group_exists(name):
        return "group_exists"
    return None


# --------------------------------------------------------------------------
# The host
# --------------------------------------------------------------------------

def _read(path: Path) -> str:
    from bob._atomic import read_text_capped
    try:
        return read_text_capped(path)
    except (OSError, ValueError):
        return ""


def _setting(text: str, name: str, sep: str = r"\s+") -> "str | None":
    """The last ``NAME value`` (or ``NAME=value``) line of *text*, as shadow
    reads it: indented lines too, comments not."""
    found = None
    for m in re.finditer(rf"^[ \t]*{name}{sep}(\S+)", text, re.MULTILINE):
        found = m.group(1)
    return found


@dataclass(frozen=True)
class Facts:
    """What the commands depend on, read from this host."""
    tool: str               # "useradd", "adduser" (busybox) or "" (neither)
    usermod: bool
    shell: str              # /bin/bash where it exists, else /bin/sh
    home_base: str          # useradd's HOME (/etc/default/useradd), else /home
    usergroups: bool        # a group of the account's own name (USERGROUPS_ENAB)
    home_mode: "int | None"  # the mode the home will have, predicted
    mode_from: str          # "home_mode", "umask", "default", "busybox"

    @property
    def home_open(self) -> bool:
        """Others may read or enter the home made."""
        return self.home_mode is not None and bool(self.home_mode & 0o077)


def facts() -> Facts:
    defs = _read(LOGIN_DEFS)
    tool = "useradd" if shutil.which("useradd") else "adduser" if shutil.which("adduser") else ""
    usergroups = (_setting(defs, "USERGROUPS_ENAB") or "yes").lower() != "no"
    if tool == "adduser":
        mode, source = BUSYBOX_HOME_MODE, "busybox"
    else:
        raw, source = _setting(defs, "HOME_MODE"), "home_mode"
        if raw is None:
            raw, source = _setting(defs, "UMASK"), "umask"
        try:
            value = int(raw, 8) if raw is not None else None
        except ValueError:
            value = None
        if value is None:
            mode, source = 0o755, "default"         # useradd's UMASK default, 022
        else:
            mode = value & 0o777 if source == "home_mode" else 0o777 & ~value
    home = _setting(_read(USERADD_DEFAULTS), "HOME", "=") if tool == "useradd" else None
    return Facts(tool=tool, usermod=bool(shutil.which("usermod")), shell=str(BASH) if BASH.exists() else "/bin/sh",
                 home_base=(home or "/home").rstrip("/") or "/home", usergroups=usergroups,
                 home_mode=mode, mode_from=source)


# --------------------------------------------------------------------------
# The commands
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Step:
    """One command: its words, what it reads on its standard input (never a
    password: ``NAME:*`` for busybox's chpasswd), whether it asks on the
    terminal (``passwd``)."""
    argv: "tuple[str, ...]"
    stdin: "str | None" = None
    asks: bool = False

    def said(self, prefix: "list[str]") -> str:
        """The command as the person would type it."""
        words = " ".join(shlex.quote(w) for w in [*prefix, *self.argv])
        return f"echo {shlex.quote(self.stdin.rstrip())} | {words}" if self.stdin else words


def home_of(name: str, f: Facts) -> str:
    return f"{f.home_base}/{name}"


def plan(name: str, access: str, f: Facts, key_file: "str | None" = None) -> "list[Step]":
    """The commands that make *name* with *access*, in order; the password,
    which asks, last."""
    if access not in ACCESS or not NAME_RE.match(name) or not f.tool:
        raise ValueError("cannot plan")
    if access == "key" and not key_file:
        raise ValueError("no key")
    home = home_of(name, f)
    if f.tool == "useradd":
        steps = [Step(("useradd", "-m", "-s", f.shell, name))]
    else:
        steps = [Step(("adduser", "-D", "-s", f.shell, name))]
    if f.home_open:
        steps.append(Step(("chmod", "700", home)))
    if access == "key":
        # "*" instead of "!": sshd without PAM refuses a key to a "!" account.
        steps.append(Step(("usermod", "-p", "*", name)) if f.usermod
                     else Step(("chpasswd", "-e"), stdin=f"{name}:*\n"))
        owner = ("-o", name, "-g", name) if f.usergroups else ("-o", name)
        steps.append(Step(("install", "-d", "-m", "700", *owner, f"{home}/.ssh")))
        steps.append(Step(("install", "-m", "600", *owner, str(key_file), f"{home}/.ssh/authorized_keys")))
    if access == "password":
        steps.append(Step(("passwd", name), asks=True))
    return steps


# --------------------------------------------------------------------------
# Read again
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Made:
    """The account as the host gives it now (through NSS, as every login
    reads it); None where it could not be read."""
    exists: bool
    uid: "int | None" = None
    group: "str | None" = None
    shell: "str | None" = None
    home: "str | None" = None
    home_mode: "int | None" = None


def made(name: str) -> Made:
    import grp
    import pwd
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return Made(False)
    try:
        group = grp.getgrgid(pw.pw_gid).gr_name
    except KeyError:
        group = str(pw.pw_gid)
    try:
        mode = os.stat(pw.pw_dir).st_mode & 0o7777
    except OSError:
        mode = None
    return Made(True, pw.pw_uid, group, pw.pw_shell, pw.pw_dir, mode)
