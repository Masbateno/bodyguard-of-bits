"""v0.51.0 — GRUB in bob --manage-config: what each setting of
/etc/default/grub does, beside what the files say; the kernel's command
line, parameter by parameter, beside the one the running kernel was booted
with; and the superuser password.

Asked by the user (12 December 2026): GRUB in ``bob --manage-config``, the
model of SSH, Samba, Bash, APT, CUPS and the kernel; "Réglages + mot de
passe": /etc/default/grub and grub.d checked before a write,
GRUB_CMDLINE_LINUX assisted, a superuser password made by
``grub-mkpasswd-pbkdf2``, and grub.cfg made again by ``update-grub`` (or
``grub2-mkconfig``) only when proposed and confirmed — never on its own.

Measured with GRUB 2.12 (Debian 13, 12 December 2026):

* grub-mkconfig sources /etc/default/grub, then /etc/default/grub.d/*.cfg —
  a Debian addition, read from the script itself here (:func:`reads_d`),
  never assumed; the last assignment read wins, as in any shell;
* it runs only the *executable* scripts of /etc/grub.d, writes grub.cfg
  under ``umask 077`` (0600), and installs it only once
  ``grub-script-check`` accepts it ("Syntax errors are detected in
  generated GRUB config file", exit 1, the old grub.cfg kept);
* ``grub-mkpasswd-pbkdf2`` reads the password twice on its standard input
  and prints "PBKDF2 hash of your password is grub.pbkdf2.sha512.…" — and
  exits 0 even when both differ ("error: passwords don't match."): its
  words are read, never its exit code alone;
* Debian's /etc/grub.d/10_linux writes no ``--unrestricted``: with a
  superuser, every boot asks the password (:func:`entry_scripts` reads the
  scripts on each host, says what each one does).

Two halves, never mixed on the screen: the documentation (the locales,
``grub_kb.*``; bob/data/grub_settings.json) and what is measured (the files
as grub-mkconfig reads them, /proc/cmdline, the scripts, grub.cfg's date).
A value set by a shell command (`` `lsb_release …` ``, ``$VAR``) is shown
as written, never run: BOB does not evaluate the file.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "grub_settings.json"
GROUPS = ("menu", "entries", "console", "cmdline")
PARAM_GROUPS = ("memory", "cpu", "kernel", "audit")
CMDLINE_VARS = ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT")

#: Seams for the tests: the files grub-mkconfig reads, its scripts' folder,
#: BOB's own script, the running kernel's command line.
DEFAULT = Path("/etc/default/grub")
DEFAULT_D = Path("/etc/default/grub.d")
GRUB_D = Path("/etc/grub.d")
#: BOB's superuser script: run by grub-mkconfig after 00_header (its menu
#: entries come later), as 40_custom is: ``exec tail -n +3 $0`` prints the
#: rest of the file into grub.cfg — GRUB's own words, never a shell's.
SCRIPT = Path("/etc/grub.d/01_bob_password")
PROC_CMDLINE = Path("/proc/cmdline")
_TAIL = "exec tail -n +3 $0"
_MKCONFIG = ("grub-mkconfig", "grub2-mkconfig")
_MKPASSWD = ("grub-mkpasswd-pbkdf2", "grub2-mkpasswd-pbkdf2")
_SBIN = ("/usr/sbin", "/sbin", "/usr/bin")


@dataclass(frozen=True)
class Setting:
    key: str
    name: str
    group: str
    #: text | int | choice | bool | cmdline
    type: str
    values: "tuple[str, ...]" = ()
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"grub_kb.{self.key}.{part}"


@dataclass(frozen=True)
class Param:
    key: str
    #: the parameter's name, before any "="
    name: str
    #: what BOB writes
    token: str
    group: str
    #: other spellings offered (lockdown=integrity, lockdown=confidentiality)
    values: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"grub_kb.param.{self.key}.{part}"


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def settings() -> "list[Setting]":
    return [Setting(e["key"], e["name"], e["group"], e["type"], tuple(e.get("values", ())),
                    tuple(e.get("findings", ()))) for e in _data()["settings"]]


def lookup(name: str) -> "Setting | None":
    """A setting by its key or its variable's name."""
    n = name.strip()
    return next((s for s in settings() if n in (s.key, s.name)), None)


def params() -> "list[Param]":
    return [Param(e["key"], e["name"], e["token"], e["group"], tuple(e.get("values", ())))
            for e in _data()["params"]]


def weakening_tokens() -> "tuple[str, ...]":
    from bob.checks.cpu_security import _WEAKENING
    return tuple(_data()["weakening"]) + tuple(_WEAKENING)


# --------------------------------------------------------------------------
# /etc/default/grub read as sh reads it — never run
# --------------------------------------------------------------------------

_ASSIGN = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


@dataclass(frozen=True)
class Line:
    """An assignment: where (path, line from 1), the variable, its value.
    *plain*: the value is a word sh gives as written; else *value* is the
    text as written (a command, a ``$VAR``), never evaluated."""
    path: str
    number: int
    name: str
    value: str
    plain: bool = True
    #: inside an ``if``, ``case``, ``for`` or ``while``: set only when its
    #: condition holds, which BOB does not run to know
    conditional: bool = False


def _value(rest: str) -> "tuple[str, bool]":
    r = rest.strip()
    if not r or r.startswith("#"):
        return "", True
    if "`" in r or "$(" in r or ("$" in r and not r.startswith("'")):
        return r, False
    try:
        words = shlex.split(r, comments=True)
    except ValueError:
        return r, False
    if not words:
        return "", True
    if len(words) != 1:
        return r, False                         # NAME=a b: sh runs b, with NAME set
    return words[0], True


_OPEN = re.compile(r"^\s*(if|case|for|while|until)\b")
_CLOSE = re.compile(r"^\s*(fi|esac|done)\b")
#: a block opened and closed on its own line (``if …; then …; fi``)
_SHUT = re.compile(r"(?:^|[;&|\s])(?:fi|esac|done)\s*(?:#.*)?$")


def read(text: str, path: str = "") -> "list[Line]":
    """The assignments of *text*, in order; those inside a shell block
    marked conditional (measured in the bench, 12 December 2026: a
    GRUB_TIMEOUT inside ``if … fi`` was taken for the one that wins)."""
    out = []
    depth = 0
    for n, raw in enumerate(text.splitlines(), 1):
        if _CLOSE.match(raw):
            depth = max(0, depth - 1)
            continue
        if _OPEN.match(raw):
            depth += 0 if _SHUT.search(raw) else 1
            continue
        m = _ASSIGN.match(raw)
        if not m:
            continue
        value, plain = _value(m.group(2))
        out.append(Line(path, n, m.group(1), value, plain, depth > 0))
    return out


def commands(text: str) -> "list[tuple[int, str]]":
    """The lines that are neither blank, a comment nor an assignment: shell
    BOB does not run — what they set, if anything, is not known here."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s and not s.startswith("#") and not _ASSIGN.match(raw):
            out.append((n, s))
    return out


def _which(names, dirs=_SBIN) -> "str | None":
    for name in names:
        found = shutil.which(name)
        if found:
            return found
        for d in dirs:
            p = os.path.join(d, name)
            if os.path.exists(p):
                return p
    return None


def mkconfig() -> "str | None":
    return _which(_MKCONFIG)


def mkpasswd() -> "str | None":
    return _which(_MKPASSWD)


def script_check() -> "str | None":
    return _which(("grub-script-check", "grub2-script-check"), ("/usr/bin", "/bin", "/usr/sbin"))


def _read_text(path) -> str:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read(1 << 20)


def _listdir(path) -> "list[str]":
    return os.listdir(path)


def reads_d(tool: "str | None" = None) -> "bool | None":
    """Whether grub-mkconfig sources /etc/default/grub.d on this host: read
    from the script (Debian adds it); None when the script cannot be read."""
    tool = tool if tool is not None else mkconfig()
    if not tool:
        return None
    try:
        return "default/grub.d" in _read_text(tool)
    except OSError:
        return None


@dataclass
class Boot:
    """The files grub-mkconfig reads, in its order; their assignments; what
    could not be read; the shell lines BOB does not run."""
    files: "list[str]" = field(default_factory=list)
    lines: "list[Line]" = field(default_factory=list)
    unread: "list[str]" = field(default_factory=list)
    commands: "list[tuple[str, int, str]]" = field(default_factory=list)
    #: grub.d's files present but not sourced here (reads_d False)
    ignored: "list[str]" = field(default_factory=list)
    reads_d: "bool | None" = None


def boot() -> Boot:
    b = Boot(reads_d=reads_d())
    paths = [str(DEFAULT)] if os.path.lexists(DEFAULT) else []
    try:
        names = sorted(n for n in _listdir(DEFAULT_D) if n.endswith(".cfg"))
    except FileNotFoundError:
        names = []
    except OSError:
        names = []
        b.unread.append(str(DEFAULT_D))
    d = [str(DEFAULT_D / n) for n in names]
    if b.reads_d is False:
        b.ignored = d
    else:
        paths += d
    for p in paths:
        try:
            text = _read_text(p)
        except OSError:
            b.unread.append(p)
            continue
        b.files.append(p)
        b.lines += read(text, p)
        b.commands += [(p, n, s) for n, s in commands(text)]
    return b


def lines_of(s: "Setting | str", b: Boot) -> "list[Line]":
    name = s if isinstance(s, str) else s.name
    return [ln for ln in b.lines if ln.name == name]


def after(path: str, name: str, b: Boot) -> "list[Line]":
    """The lines setting *name* in files read after *path*: theirs win."""
    if path not in b.files:
        return []
    later = b.files[b.files.index(path) + 1:]
    return [ln for ln in b.lines if ln.name == name and ln.path in later]


# --------------------------------------------------------------------------
# The kernel's command line
# --------------------------------------------------------------------------

def tokens(value: str) -> "list[str]":
    return value.split()


def name_of(token: str) -> str:
    return token.split("=", 1)[0]


def of_param(p: Param, toks: "list[str]") -> "list[str]":
    return [x for x in toks if name_of(x) == p.name]


def proc_cmdline() -> "list[str] | None":
    """The running kernel's command line, None when it cannot be read."""
    try:
        return _read_text(PROC_CMDLINE).split()
    except OSError:
        return None


def weakening(toks: "list[str]") -> "list[str]":
    """The tokens that turn a protection off (``init=`` hands the boot to
    another program: said too)."""
    weak = set(weakening_tokens())
    return [x for x in toks if x in weak or x.startswith("init=")]


def with_param(value: str, p: Param, token: "str | None") -> str:
    """*value* without *p*'s tokens, then with *token* at its end (None: out)."""
    kept = [x for x in tokens(value) if name_of(x) != p.name]
    return " ".join(kept + ([token] if token else []))


# --------------------------------------------------------------------------
# A value typed, checked, written
# --------------------------------------------------------------------------

_TOKEN = re.compile(r"[A-Za-z0-9_.,:/=+@-]+")
_BAD = set('"\\$`\'')


def check_value(s: Setting, value: str) -> "str | None":
    """Why *value* cannot be written for *s* (a locale key's last part), or None."""
    v = value.strip()
    if not v and s.type != "cmdline":
        return "empty"
    if any(ord(c) < 32 for c in v) or _BAD & set(v):
        return "characters"
    if s.type == "int":
        return None if re.fullmatch(r"-?\d{1,6}", v) and int(v) >= -1 else "not_an_int"
    if s.type == "bool":
        return None if v in ("true", "false") else "not_bool"
    if s.type == "choice":
        return None if v in s.values else "not_a_choice"
    if s.type == "cmdline":
        return None if all(_TOKEN.fullmatch(x) for x in v.split()) else "not_params"
    return None


def written(s: Setting, value: str) -> str:
    v = " ".join(value.split()) if s.type == "cmdline" else value.strip()
    return f"{s.name}={v}" if s.type == "int" else f'{s.name}="{v}"'


def shell_bound(s: "Setting | str", text: str, removing: bool) -> "Line | None":
    """The line that keeps BOB from editing *s* in *text*: setting it, the
    last line that sets it when that one is the shell's (a command, or
    inside a block — changing an earlier line would not give the value);
    taking it out, any such line (deleting one inside ``if … fi`` can leave
    the block empty: a syntax error for sh). None: BOB may edit it."""
    name = s if isinstance(s, str) else s.name
    mine = [ln for ln in read(text) if ln.name == name]
    shell = [ln for ln in mine if not ln.plain or ln.conditional]
    if shell and (removing or shell[-1] is mine[-1]):
        return shell[-1]
    return None


def generate(s: "Setting | str", text: str, answer: "str | None") -> str:
    """*text* with *s* set to *answer* on the last line that sets it, or at
    the end (None: every line setting it taken out). Refused (ValueError)
    where :func:`shell_bound` says the shell holds it."""
    s = lookup(s) if isinstance(s, str) else s
    lines = text.splitlines()
    mine = [ln for ln in read(text) if ln.name == s.name]
    held = shell_bound(s, text, answer is None)
    if held is not None:
        raise ValueError(f"{s.name}: line {held.number} is the shell's")
    if answer is None:
        for ln in reversed(mine):
            del lines[ln.number - 1]
        return "\n".join(lines) + "\n" if lines else ""
    why = check_value(s, answer)
    if why:
        raise ValueError(f"{s.name} {answer!r}: {why}")
    new = written(s, answer)
    if mine:
        lines[mine[-1].number - 1] = new
    else:
        while lines and not lines[-1].strip():
            lines.pop()
        lines.append(new)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------
# The superuser: BOB's script, its hash, the scripts that write entries
# --------------------------------------------------------------------------

_USER = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
_HASH = re.compile(r"grub\.pbkdf2\.sha512\.\d+\.[0-9A-Fa-f]+\.[0-9A-Fa-f]+")
_PBKDF2_SAID = re.compile(r"PBKDF2 hash of your password is (\S+)")
_SUPERUSERS = re.compile(r'^\s*set\s+superusers\s*=\s*"?([^"\n]*)"?\s*$', re.M)
_PASSWORD = re.compile(r"^\s*password(?:_pbkdf2)?\s+(\S+)\s+(\S+)\s*$", re.M)


def good_user(name: str) -> bool:
    return bool(_USER.fullmatch(name))


def script_text(user: "str | None" = None, digest: "str | None" = None) -> str:
    """BOB's script: the superuser *user* with its pbkdf2 *digest*; neither:
    the script says no superuser (grub.cfg gets its comment only)."""
    head = (f"#!/bin/sh\n{_TAIL}\n"
            "# BOB — the GRUB superuser, written by bob --manage-config. grub-mkconfig\n"
            "# copies what follows into grub.cfg; change it from BOB.\n")
    if user is None:
        return head + "# No superuser.\n"
    if not good_user(user) or not digest or not _HASH.fullmatch(digest):
        raise ValueError("user or digest")
    return head + f'set superusers="{user}"\npassword_pbkdf2 {user} {digest}\n'


def body(text: str) -> "str | None":
    """What a script in 40_custom's form prints into grub.cfg (its lines
    from the third); None when it is not in that form."""
    lines = text.splitlines(keepends=True)
    if len(lines) < 2 or lines[1].strip() != _TAIL:
        return None
    return "".join(lines[2:])


def commands_in(printed: str) -> bool:
    """Whether what a script prints into grub.cfg holds a command: a line
    neither blank nor a comment."""
    return any(ln.strip() and not ln.strip().startswith("#") for ln in printed.splitlines())


@dataclass(frozen=True)
class Superuser:
    """What a script sets: the superusers named, the accounts given a password."""
    users: "tuple[str, ...]" = ()
    passwords: "tuple[str, ...]" = ()


def superuser_of(text: str) -> Superuser:
    printed = body(text)
    if printed is None:
        return Superuser()
    users = _SUPERUSERS.findall(printed)
    return Superuser(tuple(users[-1].replace(",", " ").split()) if users else (),
                     tuple(m[0] for m in _PASSWORD.findall(printed)))


def hash_password(password: str, *, run=None) -> str:
    """The pbkdf2 digest of *password*, by grub-mkpasswd-pbkdf2 (on its
    standard input, never on its command line). Raises ValueError with what
    the tool said when it gives none (it exits 0 on "passwords don't match")."""
    tool = mkpasswd()
    if not tool:
        raise ValueError("no_mkpasswd")
    if "\n" in password or not password:
        raise ValueError("bad_password")
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    run = run or subprocess.run
    try:
        done = run([tool], input=f"{password}\n{password}\n", capture_output=True, text=True, timeout=60, env=env)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(str(exc)) from None
    m = _PBKDF2_SAID.search(done.stdout or "")
    if not m or not _HASH.fullmatch(m.group(1)):
        # Its error first ("error: passwords don't match.", on stderr), else its last words.
        said = (done.stderr or "").strip().splitlines() or (done.stdout or "").strip().splitlines()
        raise ValueError(said[-1] if said else f"exit {done.returncode}")
    return m.group(1)


_ENTRY = re.compile(r"\bmenuentry\s+['\"]")


def executable(path) -> "bool | None":
    """Whether grub-mkconfig, as root, runs *path*: an execute bit, read
    from its mode — never os.access, which answers for the account BOB's
    screens run as (measured in the bench, 12 December 2026: BOB's 0700
    script said "not executable" to the calling account). None: no stat."""
    try:
        return bool(os.stat(path).st_mode & 0o111)
    except OSError:
        return None


@dataclass(frozen=True)
class EntryScript:
    """A script of /etc/grub.d that writes menu entries; whether they carry
    ``--unrestricted`` (None: not read)."""
    name: str
    unrestricted: "bool | None"


def entry_scripts() -> "list[EntryScript]":
    """The executable scripts of /etc/grub.d that write ``menuentry``: with
    a superuser, an entry without ``--unrestricted`` asks the password at
    every boot (GRUB's manual, "Authentication and authorisation")."""
    out = []
    try:
        names = sorted(_listdir(GRUB_D))
    except OSError:
        return out
    for name in names:
        path = GRUB_D / name
        if path == SCRIPT or name == "README" or not executable(path):
            continue
        try:
            text = _read_text(path)
        except OSError:
            out.append(EntryScript(name, None))
            continue
        # A menu entry printed (``menuentry '…'``), not a variable whose name
        # begins so (00_header's menuentry_id_option: measured, Debian 13).
        if _ENTRY.search(text):
            out.append(EntryScript(name, "--unrestricted" in text))
    return out


def active_cfg() -> "str | None":
    """The grub.cfg grub-mkconfig is asked to write: the audit's own."""
    import glob
    from bob.checks.grub import _GRUB_CFG_CANDIDATES, _GRUB_CFG_EFI_GLOB
    for cand in _GRUB_CFG_CANDIDATES:
        if os.path.lexists(cand):
            return cand
    found = sorted(glob.glob(_GRUB_CFG_EFI_GLOB))
    return found[0] if found else None


def _mtime(path) -> "float | None":
    try:
        return os.stat(path).st_mtime
    except OSError:
        return None


def newer_than_cfg(cfg: "str | None", paths: "list[str]") -> "list[str]":
    """The files changed after grub.cfg was made: not in it until it is made again."""
    made = _mtime(cfg) if cfg else None
    if made is None:
        return []
    return [p for p in paths if (_mtime(p) or 0) > made]
