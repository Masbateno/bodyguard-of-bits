"""v0.51.0 — the kernel's settings (sysctl) in bob --manage-config: what each
one does, beside the value the kernel holds now and the files that set it at
boot; and its assisted edit.

Asked by the user (12 December 2026): the kernels in ``bob --manage-config``,
"la gestion des noyaux avec les fichiers de configuration en plus", the
model of SSH, Samba, Bash, APT and CUPS. The settings are those BOB's audit
reads (bob/data/sysctl_settings.json).

Two halves, never mixed on the screen:

* **the documentation** — the kernel's (Documentation/admin-guide/sysctl):
  the texts in the locales (``sysctl_kb.<key>.what``, ``.why``, ``.danger``);
* **what is measured**: the value in /proc/sys now, read as the calling
  account; and the files systemd-sysctl applies at boot, in its order (a
  file name in an earlier directory masks the same name later on; the files
  sorted by name; within a file and across files, the last line wins) —
  ``bob.checks._run.read_sysctl_boot_files``, measured on Linux Mint 22.3.

A value set by ``sysctl -w`` lasts until the next boot; a file's value holds
only once applied (``sysctl --system``, or the boot). Both are said apart.

The edit writes BOB's file (/etc/sysctl.d/99-hardening.conf, the one its
fixes write): a value is changed on its line there, or added at its end;
taken out, its lines there go. A file read after it at boot that sets the
key again is said: its value wins at boot. Syntax is checked by BOB before
the write (sysctl.d(5): ``key = value``, ``-key = value``; measured with
systemd 257, 12 December 2026: a line without ``=`` is "not an assignment,
ignoring", exit 1); then ``sysctl --system`` is proposed, run only once
confirmed, and the values measured again.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "sysctl_settings.json"
GROUPS = ("kernel", "fs", "net")
_PROC = Path("/proc/sys")
#: /etc/sysctl.conf: read at boot only through a link in a sysctl.d folder
#: (99-sysctl.conf on Debian and Fedora). A seam for the tests.
SYSCTL_CONF = Path("/etc/sysctl.conf")


@dataclass(frozen=True)
class Setting:
    key: str
    #: the sysctl's own name, dotted
    name: str
    group: str
    #: choice | int
    type: str
    values: "tuple[str, ...]" = ()
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"sysctl_kb.{self.key}.{part}"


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
    """A setting of the base by its key or its sysctl name (``/`` or ``.``)."""
    low = norm(name)
    return next((s for s in settings() if low in (s.key, s.name)), None)


def norm(name: str) -> str:
    """A sysctl name as BOB compares it: dotted, without spaces (sysctl.d(5):
    ``/`` or ``.`` separates)."""
    return name.strip().replace("/", ".")


# --------------------------------------------------------------------------
# A file read as systemd-sysctl reads it
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Line:
    """An assignment: its file, its line (from 1), the name, the value, and
    whether a failure to set it is ignored (a leading ``-``)."""
    path: str
    number: int
    name: str
    value: str
    quiet: bool = False

    @property
    def pattern(self) -> bool:
        return any(c in self.name for c in "*?[")


def read(text: str, path: str = "") -> "list[Line]":
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;" or "=" not in line:
            continue
        name, _sep, value = line.partition("=")
        name = name.strip()
        quiet = name.startswith("-")
        name = norm(name.lstrip("-"))
        if name:
            out.append(Line(path, n, name, value.strip(), quiet))
    return out


def bad_lines(text: str) -> "list[tuple[int, str]]":
    """The lines systemd-sysctl would skip: neither blank, a comment, nor
    ``name = value`` (a name being needed)."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        name, sep, _value = line.partition("=")
        if not sep or not name.strip().lstrip("-").strip():
            out.append((n, raw.rstrip()))
    return out


#: Seams: the tests give their own directories and texts.
def _dirs() -> "tuple[str, ...]":
    from bob.checks._run import _SYSCTL_BOOT_DIRS
    return _SYSCTL_BOOT_DIRS


def _listdir(path: str) -> "list[str]":
    return os.listdir(path)


def _read_text(path: str) -> str:
    from bob.checks._run import read_text_capped
    return read_text_capped(Path(path))


@dataclass
class Boot:
    """The files applied at boot, in order, and what was not read."""
    files: "list[str]" = field(default_factory=list)
    lines: "list[Line]" = field(default_factory=list)
    unread: "list[str]" = field(default_factory=list)
    #: /etc/sysctl.conf reached through a link in a sysctl.d folder
    sysctl_conf_read: bool = False


def boot() -> Boot:
    """systemd-sysctl's files and their lines, in the order it applies them."""
    chosen: "dict[str, str]" = {}
    for directory in _dirs():
        try:
            names = sorted(_listdir(directory))
        except OSError:
            continue
        for name in names:
            if name.endswith(".conf") and name not in chosen:
                chosen[name] = f"{directory}/{name}"
    out = Boot()
    for name in sorted(chosen):
        path = chosen[name]
        if os.path.realpath(path) == os.path.realpath(SYSCTL_CONF):
            out.sysctl_conf_read = True
        try:
            text = _read_text(path)
        except (OSError, ValueError):
            out.unread.append(path)
            continue
        out.files.append(path)
        out.lines += read(text, path)
    return out


def lines_of(s: Setting, b: Boot) -> "list[Line]":
    """The exact lines that set *s* at boot, in order (a pattern line is not weighed)."""
    return [ln for ln in b.lines if ln.name == s.name]


def patterns_of(s: Setting, b: Boot) -> "list[Line]":
    """The pattern lines (``fs.protected_*``) that may set *s*: shown, never weighed."""
    import fnmatch
    return [ln for ln in b.lines if ln.pattern and fnmatch.fnmatchcase(s.name, ln.name)]


# --------------------------------------------------------------------------
# The value now
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Now:
    #: value | absent (this kernel has no such setting) | unreadable
    state: str
    value: str = ""


def _proc_read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def measure(s: Setting) -> Now:
    from bob.checks._run import sysctl_relpath
    path = _PROC / sysctl_relpath(s.name)
    try:
        return Now("value", " ".join(_proc_read(path).split()))
    except FileNotFoundError:
        return Now("absent")
    except OSError:
        return Now("unreadable")


def same(a: str, b: str) -> bool:
    """Two values the kernel takes alike (``1`` and `` 1``; ``2 0`` and ``2\\t0``)."""
    return a.split() == b.split()


# --------------------------------------------------------------------------
# A value typed, checked, written
# --------------------------------------------------------------------------

_INT = re.compile(r"-?\d{1,10}")


def check_value(s: Setting, value: str) -> "str | None":
    v = value.strip()
    if not v:
        return "empty"
    if any(ord(c) < 32 for c in v) or "#" in v or ";" in v:
        return "characters"
    if s.type == "choice":
        return None if v in s.values else "not_a_choice"
    return None if _INT.fullmatch(v) else "not_an_int"


def generate(s: Setting, text: str, answer: "str | None") -> str:
    """BOB's file *text* with *s* set to *answer* (None: its lines taken out)."""
    lines = text.splitlines()
    mine = [ln for ln in read(text) if ln.name == s.name]
    if answer is None:
        for ln in reversed(mine):
            del lines[ln.number - 1]
        return "\n".join(lines) + "\n" if lines else ""
    why = check_value(s, answer)
    if why:
        raise ValueError(f"{s.name} {answer!r}: {why}")
    new = f"{s.name} = {answer.strip()}"
    if not mine:
        while lines and not lines[-1].strip():
            lines.pop()
        return "\n".join(lines + [new]) + "\n"
    lines[mine[-1].number - 1] = new
    return "\n".join(lines) + "\n"


def conf_lines(s: Setting) -> "list[Line] | None":
    """The lines of /etc/sysctl.conf that set *s* ([] without the file;
    None: there, not read). sysctl --system reads that file last, after
    every sysctl.d folder; systemd-sysctl only through a link in one."""
    try:
        text = _read_text(str(SYSCTL_CONF))
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        return None
    return [ln for ln in read(text, str(SYSCTL_CONF)) if ln.name == s.name]


def after(path: str, b: Boot) -> "list[str]":
    """The files applied after *path* at boot (their lines win over its)."""
    if path not in b.files:
        name = os.path.basename(path)
        return [p for p in b.files if os.path.basename(p) > name]
    return b.files[b.files.index(path) + 1:]
