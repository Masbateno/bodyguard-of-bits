"""v0.53.0 (B-055 step 5, block A) — the account the scheduled audits run as.

Designed with the user (13 December 2026): an audit with no account behind
root ran as root from start to finish — the analysis, the report, the
webhook, the mail. A scheduled audit (the script ``--install-cron`` writes,
the team's daily summary) now splits as ``sudo bob`` does
(bob/_collector.py): root keeps the collections and a few checked writes,
the child becomes ``bob-audit`` and does the rest. Only scheduled runs: an
audit started by hand from a root login stays root. Without the account, or
with one that does not fit, the scheduled audit runs as root as before, and
its report says why.

The account (decided with the user, same evening):

- a system account of its own group, never in the team's group (``bob``);
- no login: its shell is ``nologin`` (``/bin/false`` where there is none);
- its home ``/var/lib/bob/audit``, ``0700``, its own; its reports in
  ``logs/`` there, its settings, history and baseline in ``.config/bob``
  there — nothing of root's is read.

Measured on 13 December 2026 (Debian 12 and 13, Ubuntu 24.04 and 26.04,
Linux Mint 22.3, Fedora 44, openSUSE Leap 16.0, Alpine 3.22 and 3.24, each
in a container): ``useradd --system --create-home`` made a home 0700, 0750
or 0755 depending on the host, with the skeleton files in it; busybox
``adduser -S`` made no home at all when ``/var/lib/bob`` was missing, and
returned 0. So the account is made without a home, and the home after it
with ``install -d -m 700``: on all of them, an empty 0700 folder of the
account, ``/var/lib/bob`` made 0755 root's when missing.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass
from pathlib import Path

from bob.account_create import Step

NAME = "bob-audit"
HOME = Path("/var/lib/bob/audit")
LOGS = HOME / "logs"
CONFIG = HOME / ".config" / "bob"

#: Set to "1" by what BOB schedules (the --install-cron script, the team's
#: daily summary): the run is a scheduled one.
SCHEDULED_ENV = "BOB_SCHEDULED"

#: The shells that let nobody in, the first one present used.
NO_LOGIN = ("/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false", "/usr/bin/false")

#: What root's own folder holds that the scheduled audit used, offered to be
#: copied once (decided with the user).
COPIED = ("config.conf", "ignore.yml")


def scheduled(environ=None) -> bool:
    """Whether this run is one BOB scheduled."""
    return (environ if environ is not None else os.environ).get(SCHEDULED_ENV) == "1"


@dataclass(frozen=True)
class State:
    """``why`` is "ok" (``identity`` set: uid, gid, groups) or the reason the
    account cannot be used: "absent", "root" (uid 0), "own_group" (its
    primary group is not its own), "team_group" (a member of the team's
    group), "shell" (one that lets someone in), "home" (another home than
    HOME), "home_state" (HOME missing, a link, not its own, or open to
    others)."""
    why: str
    identity: "tuple[int, int, list[int]] | None" = None


def state(team_group: "str | None" = None, _pwd=None, _grp=None, _os=None) -> State:
    import grp as _real_grp
    import pwd as _real_pwd
    _pwd = _pwd or _real_pwd
    _grp = _grp or _real_grp
    _os = _os or os
    try:
        pw = _pwd.getpwnam(NAME)
    except KeyError:
        return State("absent")
    if pw.pw_uid == 0:
        return State("root")
    try:
        own = _grp.getgrgid(pw.pw_gid).gr_name == NAME
    except KeyError:
        own = False
    if not own:
        return State("own_group")
    if team_group is None:
        from bob import team
        team_group = team.group_name()
    try:
        groups = list(_os.getgrouplist(NAME, pw.pw_gid))
    except OSError:
        groups = [pw.pw_gid]
    try:
        team_gid = _grp.getgrnam(team_group).gr_gid
    except KeyError:
        team_gid = None
    if team_gid is not None and team_gid in groups:
        return State("team_group")
    if pw.pw_shell not in NO_LOGIN:
        return State("shell")
    if pw.pw_dir.rstrip("/") != str(HOME):
        return State("home")
    import stat
    try:
        st = _os.lstat(str(HOME))
    except OSError:
        return State("home_state")
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != pw.pw_uid or st.st_mode & 0o077:
        return State("home_state")
    return State("ok", (pw.pw_uid, pw.pw_gid, groups))


def for_this_run(invoker, environ=None, _euid=None, _state=None) -> "State | None":
    """The account's state when this run should be it — root, no account
    behind root (*invoker* None), a scheduled run — else None: the run goes
    on as it is (the caller's split, or root)."""
    euid = os.geteuid() if _euid is None else _euid
    if euid != 0 or invoker is not None or not scheduled(environ):
        return None
    return (_state or state)()


def scheduled_run(account: "State | None") -> "dict | None":
    """v0.54.0 (B-102, decided with the user on 18 December 2026) — what the
    JSON and the webhook say of a scheduled audit: None, not one (or BOB
    cannot tell: a script written before 0.53.0 carries no BOB_SCHEDULED=1);
    ``{"ran_as": "bob-audit"}``; or ``{"ran_as": "root", "why": …}``, *why*
    one of State's reasons. Additive within the JSON's schema "3"."""
    if account is None:
        return None
    if account.identity is not None:
        return {"ran_as": NAME}
    return {"ran_as": "root", "why": account.why}


def said_as_root(why: str, t) -> str:
    """What a scheduled audit that stayed root says, on its error output and
    in its report: why, and — the account missing — where to create it."""
    said = t("audit_account.ran_as_root", account=NAME, why=t("audit_account.why." + why))
    return said + " " + t("audit_account.create_hint") if why == "absent" else said


def no_login_shell() -> "str | None":
    return next((s for s in NO_LOGIN if os.access(s, os.X_OK)), None)


def plan(tool: "str | None" = None, shell: "str | None" = None) -> "list[Step]":
    """The commands that make the account and its home, in order. *tool*:
    "useradd", "adduser" (busybox), or None to read this host."""
    if tool is None:
        tool = "useradd" if shutil.which("useradd") else "adduser" if shutil.which("adduser") else ""
    shell = shell or no_login_shell()
    if not tool or not shell:
        raise ValueError("cannot plan")
    if tool == "useradd":
        steps = [Step(("useradd", "--system", "--user-group", "--no-create-home",
                       "--home-dir", str(HOME), "--shell", shell, NAME))]
    else:
        steps = [Step(("addgroup", "-S", NAME)),
                 Step(("adduser", "-S", "-D", "-H", "-h", str(HOME), "-s", shell, "-G", NAME, NAME))]
    steps.append(Step(("install", "-d", "-m", "700", "-o", NAME, "-g", NAME, str(HOME))))
    return steps


def copy_plan(root_config: Path, present: "tuple[str, ...]") -> "list[Step]":
    """The commands that copy root's *present* files (names out of COPIED)
    into the account's settings folder, its own, 0600."""
    names = [n for n in COPIED if n in present]
    if not names:
        return []
    owner = ("-o", NAME, "-g", NAME)
    steps = [Step(("install", "-d", "-m", "700", *owner, str(HOME / ".config"), str(CONFIG)))]
    steps += [Step(("install", "-m", "600", *owner, str(root_config / n), str(CONFIG / n))) for n in names]
    return steps


#: The module-level paths computed from the home when the module was
#: imported — by root, before the split: (module, attribute, below
#: ~/.config/bob). The child points them at its own home again; a guard
#: (tests/test_v0530_audit_account.py) finds any such path this list misses.
_HOMED = (
    ("bob.config", "_DEFAULT_CONFIG_DIR", ""),
    ("bob.history", "_CONFIG_DIR", ""),
    ("bob.history", "_HISTORY_FILE", "history.jsonl"),
    ("bob.recurrence", "_CONFIG_DIR", ""),
    ("bob.recurrence", "_RECURRENCE_PATH", "recurrence.json"),
    ("bob.compare", "_CONFIG_DIR", ""),
    ("bob.compare", "_BASELINE_PATH", "last_baseline.json"),
    ("bob.compare", "BASELINE_PATH", "last_baseline.json"),
    ("bob.plugin_checks", "_PLUGIN_CHECKS_DIR", "checks.d"),
    ("bob.profiles", "_USER_PROFILES_DIR", "profiles"),
    ("bob.registry", "_PLUGIN_DIR", "services.d"),
    ("bob.service_control", "SELECTION", "services.conf"),
)


def rehome() -> None:
    """In the child, once it is the account: the paths above, from its home."""
    import importlib
    from bob.sysinfo import get_user_home
    base = get_user_home() / ".config" / "bob"
    for module, attribute, below in _HOMED:
        setattr(importlib.import_module(module), attribute, base / below if below else base)


def root_config_dir() -> Path:
    import pwd
    return Path(pwd.getpwuid(0).pw_dir) / ".config" / "bob"


def root_settings() -> "tuple[str, ...]":
    """Which of COPIED root's own folder holds, as regular files — names only,
    never their content (asked of root by a split's child,
    bob/_collector.py)."""
    import stat
    base = root_config_dir()
    found = []
    for name in COPIED:
        try:
            if stat.S_ISREG(os.lstat(base / name).st_mode):
                found.append(name)
        except OSError:
            pass
    return tuple(found)


@dataclass(frozen=True)
class Offer:
    """What --install-cron says of the account, and the commands it offers:
    the account's creation (it is absent) followed by the copy of root's
    settings, offered once, with the creation."""
    state: State
    create: "tuple[Step, ...]" = ()
    copy: "tuple[Step, ...]" = ()
    copied: "tuple[str, ...]" = ()


def offer() -> Offer:
    st = state()
    if st.why != "absent":
        return Offer(st)
    try:
        create = tuple(plan())
    except ValueError:
        return Offer(st)
    present = root_settings()
    return Offer(st, create, tuple(copy_plan(root_config_dir(), present)), present)
