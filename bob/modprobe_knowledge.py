"""v0.51.0 — the kernel modules BOB's audit advises keeping from loading
(bob/checks/module_blacklist.py: CIS's rarely needed filesystems and network
protocols, and usb-storage), in bob --manage-config: whether each one is
loaded now, built into the kernel, kept from loading and by which line; and
the assisted edit of BOB's own file, /etc/modprobe.d/bob-blacklist.conf.

What the lines do, from modprobe.d(5):

* ``blacklist <module>`` — the module is not loaded through its aliases (a
  device that appears, a filesystem or a protocol asked for); ``modprobe
  <module>`` by name still loads it;
* ``install <module> /bin/false`` — modprobe runs that command instead of
  loading it: no request through modprobe loads it (``insmod`` with the
  file's path still can, as root).

BOB writes both lines for a module it keeps from loading, and takes both out
of its own file; a line in another file is said, never touched (e edits
it). A module built into the kernel (modules.builtin) is said: no
modprobe.d line stops it. A module loaded now stays loaded until it is
unloaded (``modprobe -r``) or the next boot: said, never done here.

The text is checked by ``modprobe -C <copy> -c`` before the write: measured
with kmod 34.2 (Debian 13, 12 December 2026), each line it cannot read is
"ignoring bad line starting with …" on its error output, exit 0 — counted as
a refusal by bob/config_files.py.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

#: The modules, by group, in the order the screens show them.
MODULES: "tuple[tuple[str, str], ...]" = (
    ("cramfs", "fs"), ("freevxfs", "fs"), ("jffs2", "fs"), ("hfs", "fs"), ("hfsplus", "fs"), ("udf", "fs"),
    ("dccp", "net"), ("sctp", "net"), ("rds", "net"), ("tipc", "net"),
    ("usb_storage", "usb"),
)
GROUPS = ("fs", "net", "usb")
BOB_FILE = Path("/etc/modprobe.d/bob-blacklist.conf")
_DIRS = ("/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d",
         "/lib/modprobe.d")
_PROC_MODULES = Path("/proc/modules")


def norm(name: str) -> str:
    """A module's name as modprobe compares it: ``-`` and ``_`` alike."""
    return name.strip().replace("-", "_")


@dataclass(frozen=True)
class Line:
    path: str
    number: int
    #: blacklist | install
    directive: str
    module: str
    command: str = ""

    @property
    def stops(self) -> bool:
        """An ``install`` line that runs nothing (/bin/false, /bin/true)."""
        words = self.command.split()
        return self.directive == "install" and bool(words) and os.path.basename(words[0]) in ("false", "true")


def read(text: str, path: str = "") -> "list[Line]":
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        parts = line.split()
        if len(parts) < 2 or parts[0].lower() not in ("blacklist", "install"):
            continue
        out.append(Line(path, n, parts[0].lower(), norm(parts[1]), " ".join(parts[2:])))
    return out


#: Seams: the tests give their own folders, texts and kernel.
def _listdir(path: str) -> "list[str]":
    return os.listdir(path)


def _read_text(path: str) -> str:
    from bob.checks._run import read_text_capped
    return read_text_capped(Path(path))


def _release() -> str:
    return os.uname().release


@dataclass
class State:
    files: "list[str]" = field(default_factory=list)
    lines: "list[Line]" = field(default_factory=list)
    unread: "list[str]" = field(default_factory=list)
    #: None: /proc/modules not read
    loaded: "set[str] | None" = None
    #: None: modules.builtin not read
    builtin: "set[str] | None" = None


def state() -> State:
    """modprobe.d's files in the order kmod reads them (a name in an earlier
    folder masks the same name later), the modules loaded and built in."""
    chosen: "dict[str, str]" = {}
    for directory in _DIRS:
        try:
            names = sorted(_listdir(directory))
        except OSError:
            continue
        for name in names:
            if name.endswith(".conf") and name not in chosen:
                chosen[name] = f"{directory}/{name}"
    out = State()
    for name in sorted(chosen):
        path = chosen[name]
        try:
            text = _read_text(path)
        except (OSError, ValueError):
            out.unread.append(path)
            continue
        out.files.append(path)
        out.lines += read(text, path)
    try:
        out.loaded = {norm(ln.split()[0]) for ln in _read_text(str(_PROC_MODULES)).splitlines() if ln.strip()}
    except (OSError, ValueError):
        out.loaded = None
    try:
        text = _read_text(f"/lib/modules/{_release()}/modules.builtin")
        out.builtin = {norm(os.path.basename(ln.strip())[:-3]) for ln in text.splitlines()
                       if ln.strip().endswith(".ko")}
    except (OSError, ValueError):
        out.builtin = None
    return out


def lines_of(module: str, st: State) -> "list[Line]":
    return [ln for ln in st.lines if ln.module == norm(module)]


def kept(module: str, st: State) -> str:
    """How *module* is kept from loading: ``install`` (no request loads it),
    ``blacklist`` (not by its aliases), or ``""``."""
    mine = lines_of(module, st)
    if any(ln.stops for ln in mine):
        return "install"
    if any(ln.directive == "blacklist" for ln in mine):
        return "blacklist"
    return ""


def generate(text: str, module: str, keep_out: bool) -> str:
    """BOB's file *text* with *module* kept from loading (both lines), or its
    lines taken out."""
    m = norm(module)
    lines = text.splitlines()
    mine = [ln for ln in read(text) if ln.module == m]
    for ln in reversed(mine):
        del lines[ln.number - 1]
    if keep_out:
        while lines and not lines[-1].strip():
            lines.pop()
        lines += [f"blacklist {m}", f"install {m} /bin/false"]
    return "\n".join(lines) + "\n" if lines else ""
