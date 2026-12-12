"""v0.51.0 — the kernels installed, in bob --manage-config (asked by the user,
12 December 2026: "la gestion des noyaux avec les fichiers de configuration
en plus"): each one, the one running, the newest; an old one removed
through the package manager, by the person's own sudo or doas (the B-060
brick: the command shown, confirmed, the team's perimeter asked, written to
the admin journal by root with the effect root reads itself).

Two guards, never lifted:

* the kernel running is never removed;
* no kernel is removed while the newest installed has not been booted (the
  running one is older): a newest kernel that does not start needs the
  others to come back.

A kernel is a release (``uname -r``'s words) found as a ``/boot/vmlinuz-*``
file or a ``/lib/modules`` folder; its packages are those the package
manager says own its files. With apt, the removal is first simulated
(``apt-get -s purge``, no root): a removal that would take any other package
with it is refused, those packages named. dnf and zypper remove the package
that owns the kernel's image; pacman and apk keep one kernel per package
(one flavour): their removal is not proposed here.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field

_BOOT = "/boot"
_MODULES = ("/lib/modules", "/usr/lib/modules")
_TIMEOUT = 30


def _run(argv: "list[str]") -> "tuple[int, str]":
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=_TIMEOUT, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, str(exc)
    return done.returncode, done.stdout + done.stderr


#: Seams: the tests give their own folders, release and commands.
def _listdir(path: str) -> "list[str]":
    return os.listdir(path)


def _exists(path: str) -> bool:
    return os.path.exists(path)


def _running() -> str:
    return os.uname().release


def manager() -> str:
    """apt (dpkg), dnf, zypper (rpm), pacman, apk; "" when none is found."""
    for name, probe in (("apt", "dpkg-query"), ("dnf", "dnf"), ("zypper", "zypper"), ("pacman", "pacman"),
                        ("apk", "apk")):
        if shutil.which(probe):
            return name
    return ""


def version_key(release: str) -> tuple:
    """A release ordered as ``sort -V`` would: numbers as numbers."""
    return tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in re.findall(r"\d+|[^\d]+", release))


@dataclass
class Kernel:
    release: str
    image: str = ""
    modules: str = ""
    packages: "list[str]" = field(default_factory=list)
    running: bool = False
    newest: bool = False


def releases() -> "dict[str, Kernel]":
    found: "dict[str, Kernel]" = {}
    try:
        for name in _listdir(_BOOT):
            if name.startswith("vmlinuz-") and len(name) > 8:
                rel = name[8:]
                found.setdefault(rel, Kernel(rel)).image = f"{_BOOT}/{name}"
    except OSError:
        pass
    for base in _MODULES:
        try:
            names = _listdir(base)
        except OSError:
            continue
        for rel in names:
            k = found.setdefault(rel, Kernel(rel))
            k.modules = k.modules or f"{base}/{rel}"
            if not k.image and _exists(f"{base}/{rel}/vmlinuz"):
                k.image = f"{base}/{rel}/vmlinuz"
    return found


def owners(k: Kernel, mgr: str) -> "list[str]":
    """The packages that own *k*'s image (with apt: its packages named after
    the release — image, modules, extra modules — installed)."""
    path = k.image or k.modules
    if not path or not mgr:
        return []
    if mgr == "apt":
        code, said = _run(["dpkg-query", "-S", path])
        if code != 0:
            return []
        first = said.splitlines()[0].rsplit(": ", 1)[0] if said.strip() else ""
        pkgs = {p.strip().split(":")[0] for p in first.split(",") if p.strip()}
        code, said = _run(["dpkg-query", "-W", "-f", "${Package} ${db:Status-Abbrev}\\n", f"linux-*{k.release}*"])
        if code == 0:
            for line in said.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1].startswith("ii") and \
                        re.match(r"linux-(image|modules|modules-extra|image-unsigned)-", parts[0]):
                    pkgs.add(parts[0])
        return sorted(pkgs)
    if mgr in ("dnf", "zypper"):
        code, said = _run(["rpm", "-qf", "--qf", "%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}\\n", path])
        return [ln.strip() for ln in said.splitlines() if ln.strip()][:1] if code == 0 else []
    if mgr == "pacman":
        code, said = _run(["pacman", "-Qqo", path])
        return [said.split()[0]] if code == 0 and said.split() else []
    if mgr == "apk":
        code, said = _run(["apk", "info", "--who-owns", path])
        m = re.search(r"is owned by (\S+)", said)
        return [m.group(1)] if code == 0 and m else []
    return []


def installed(mgr: "str | None" = None) -> "list[Kernel]":
    """The kernels found, newest first, with their packages."""
    mgr = manager() if mgr is None else mgr
    running = _running()
    out = sorted(releases().values(), key=lambda k: version_key(k.release), reverse=True)
    for k in out:
        k.running = k.release == running
        k.packages = owners(k, mgr)
    with_image = [k for k in out if k.image]
    if with_image:
        with_image[0].newest = True
    return out


def refusal(k: Kernel, kernels: "list[Kernel]", mgr: str) -> str:
    """Why *k* is not removed here (a locale key's last part), or ""."""
    if k.running:
        return "running"
    newest = next((x for x in kernels if x.newest), None)
    running = next((x for x in kernels if x.running), None)
    if newest is not None and running is not None and newest is not running:
        return "newest_not_booted"
    if running is None:
        return "running_unknown"
    if mgr in ("pacman", "apk"):
        return "one_per_package"
    if mgr not in ("apt", "dnf", "zypper"):
        return "no_manager"
    if not k.packages:
        return "no_package"
    return ""


def last_fallback(k: Kernel, kernels: "list[Kernel]") -> bool:
    """Removing *k* leaves only the kernel running: nothing to fall back on."""
    return [x for x in kernels if x.image and x is not k and not x.running] == []


def command(k: Kernel, mgr: str) -> "list[str]":
    """The removal, as BOB proposes it (run by the person's sudo or doas)."""
    if mgr == "apt":
        return ["apt-get", "purge", "-y"] + k.packages
    if mgr == "dnf":
        return ["dnf", "remove", "-y"] + k.packages
    if mgr == "zypper":
        return ["zypper", "--non-interactive", "remove"] + k.packages
    raise ValueError(mgr)


#: apt's simulation of a removal: what it would take, nothing removed.
SIMULATE = ("apt-get", "-s", "purge")


def simulate(k: Kernel) -> "tuple[bool, list[str]]":
    """apt's simulation of the removal: (it ran, the packages it would
    remove)."""
    code, said = _run(list(SIMULATE) + k.packages)
    if code != 0:
        return False, [ln for ln in said.splitlines() if ln.strip()][-3:]
    return True, sorted({ln.split()[1] for ln in said.splitlines() if ln.startswith(("Purg ", "Remv "))})


def is_proposed(argv: "list[str]") -> bool:
    """*argv* is a removal BOB proposes: one of :func:`command`'s forms, its
    packages names a package manager accepts (never an option)."""
    forms = (["apt-get", "purge", "-y"], ["dnf", "remove", "-y"], ["zypper", "--non-interactive", "remove"])
    for form in forms:
        if argv[:len(form)] == form:
            pkgs = argv[len(form):]
            return bool(pkgs) and all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~:-]{0,200}", p) for p in pkgs)
    return False


def asked(release: str, *, t, ask=None, say=None) -> bool:
    """Served (a dialog) — before a kernel's removal: the team's perimeter
    (``edit:kernel``), as root reads the declaration. True: go on."""
    from bob import team
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~-]{0,200}", release or ""):
        raise ValueError("not a kernel release")
    return team.gate("edit:kernel", "kernel_remove", t, ask=ask, say=say)


def ran(command: "list[str]", release: str, code: int, *, t, say=None) -> str:
    """Served (a dialog) — a removal the screen ran through the person's own
    sudo or doas, written to the admin journal (category ``noyaux``) with
    the effect root reads itself: "done" when the release is gone. Root runs
    nothing here."""
    from bob import journals
    if not is_proposed(list(command)) or type(code) is not int \
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_~-]{0,200}", release or ""):
        raise ValueError("not a kernel removal BOB proposes")
    done = "done" if release not in releases() or not releases()[release].image else "not_done"
    journals.record("noyaux", "kernel_removed", say=say, release=release, value=" ".join(command), rc=code,
                    effect=done)
    return done
