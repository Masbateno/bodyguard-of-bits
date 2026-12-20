"""Scheduled audits as systemd timers (v0.53.0, B-055 step 5, block B).

Designed with the user on 14 December 2026, then measured:

- on a host run by systemd, a new job of ``--install-cron`` is a timer and a
  hardened service, ``/etc/systemd/system/bob-audit-<slug>.{timer,service}``,
  instead of a file of ``/etc/cron.d``; the service runs the same script
  (``/usr/local/bin/bob-<slug>``), which keeps the addresses;
- a schedule systemd cannot say exactly stays in cron, said: cron reads a
  restricted day of the month *or* a restricted day of the week, ``OnCalendar``
  both (:func:`oncalendar` returns None);
- no catching up (no ``Persistent=``): a run missed while the machine was off
  is lost, as with cron;
- a cron job already installed moves only when asked, from its menu in
  ``--manage-cron`` (:func:`to_timer`).

The service's hardening (:data:`HARDENING`) keeps only what was measured to
change nothing in the audit, nor in the mail: on a real Linux Mint 22.3
(systemd 255), each directive alone, then all together, against a bare unit
run just before — same findings, score and caps; sendmail as bob-audit under
postfix and Exim (Debian 13). Left out, measured: ``PrivateTmp`` (the audit
read the unit's own /tmp and /var/tmp as the host's), ``NoNewPrivileges`` and
``ProtectSystem=strict`` (postfix's postdrop looped, Exim refused: no mail);
``PrivateNetwork``, ``ProtectProc``, ``PrivateDevices`` were excluded before
measuring. ``ProtectHome=read-only`` left the audit as bob-audit unchanged,
but without that account the audit runs as root (block A) and writes its
settings in /root and its reports where root's log_dir says, often under
/home: under it, a fatal error every run, code 3, no report (measured on the
Mint; the user's choice, 14 December 2026: left out).

Then on a real Fedora 44 (SELinux enforcing, auditd, podman, a SATA disk;
systemd 259), the same way: ``ProtectKernelModules`` hid /usr/lib/modules
(9531 files the file-capability scan no longer read: left out, and without
CAP_SYS_MODULE in the set no module can be loaded anyway); smartctl needs
CAP_SYS_RAWIO (without it, SMART "unknown"); ``podman ps`` as root needs
CAP_SYS_ADMIN (without it podman believes itself rootless and fails) and the
``@mount`` calls (fsopen: killed by the filter, a core dump each run) — the
user's choice, 14 December 2026: see everything, both granted. No SELinux
denial. Each capability was measured needed: removed, ports lose their
process (SYS_PTRACE), firewall rules are unreadable (NET_ADMIN), homes and
auth.log unread (the DAC pair), "could not give up root" (SETUID, SETGID),
audit rules unreadable (AUDIT_CONTROL). CAP_SYSLOG changed nothing on either
host (BOB reads no kernel log; ``ProtectKernelLogs`` closes it anyway): left
out.

Then on a real Ubuntu Server 26.04 (MicroK8s with Calico and kube-proxy,
snaps, iptables-nft beside iptables-legacy tables; systemd 259):
iptables-legacy opens a raw socket — without CAP_NET_RAW, "Permission
denied", the legacy tables (242 rules) unread and the input policy unknown,
said but not seen; with it, the audit reads them as a bare unit does.
MicroK8s' tools are snaps: snap-confine checks it holds CAP_SYS_CHROOT,
CAP_CHOWN, CAP_FOWNER and CAP_SYS_RESOURCE and stops otherwise — the pods
unread ("ctr" could not list them); with them, the 13 containers listed, as
bare. Same rule as podman (the user's "see everything"). No AppArmor denial,
no core dump; the real timer: success, report written. ``systemd-analyze
security``: 9.4 UNSAFE bare, 3.9 OK with the Mint's set, 4.7 OK after Fedora,
5.0 MEDIUM with the fourteen capabilities.

Last, with the fourteen: a real Debian 13 (systemd 257) and a real openSUSE
Leap 16 (SELinux enforcing, firewalld, postfix) — the audit as a bare unit's,
no denial, the real timer run, the mail queued by postdrop as without the
unit. Nothing to add.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

UNIT_DIR = Path("/etc/systemd/system")
PREFIX = "bob-audit-"

#: The [Service] lines every scheduled audit runs under (and the team's daily
#: summary, bob/team_mail.py). Directives known to systemd 252 (Debian 12) and
#: later: an unknown one would be ignored, silently.
HARDENING = (
    "ProtectSystem=full",
    "ReadWritePaths=-/var/lib/bob -/var/log/bob",
    "UMask=0077",
    "ProtectKernelTunables=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "RestrictNamespaces=yes",
    "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service @mount",
    "MemoryDenyWriteExecute=yes",
    # B-055 step 5-C (v0.57.0): attach the shipped AppArmor profile to the
    # scheduled-audit unit, best-effort. The leading `-` means systemd ignores
    # it when AppArmor is absent or the profile is not loaded (pip install with
    # no load step, Fedora/Alpine) — the unit then runs exactly as before. The
    # profile (bob/data/apparmor/bob-audit) ships in complain mode; it enforces
    # nothing until a per-distro measurement opts in with aa-enforce.
    "AppArmorProfile=-bob-audit",
    "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_NET_ADMIN "
    "CAP_SETUID CAP_SETGID CAP_AUDIT_CONTROL CAP_SYS_RAWIO CAP_SYS_ADMIN CAP_NET_RAW "
    "CAP_SYS_CHROOT CAP_CHOWN CAP_FOWNER CAP_SYS_RESOURCE",
)

_SUCCESS = "SuccessExitStatus=1 2\n"

#: The team's daily summary writes the team journal as root (bob/fix_journal.py:
#: its group, then ``chattr +a``): three capabilities more than an audit.
TEAM_CAPS = ("CAP_CHOWN", "CAP_FOWNER", "CAP_LINUX_IMMUTABLE")


def hardening(extra_caps: "tuple[str, ...]" = ()) -> str:
    """The [Service] lines, the capability set widened by *extra_caps*."""
    lines = []
    for line in HARDENING:
        if line.startswith("CapabilityBoundingSet="):
            more = [c for c in extra_caps if c not in line.split("=", 1)[1].split()]
            line += "".join(" " + c for c in more)
        lines.append(line)
    return "\n".join(lines) + "\n"


_DAYS = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")
_PART = re.compile(r"(\*|\d+)(?:-(\d+))?(?:/(\d+))?")


def available() -> bool:
    """Whether this host runs systemd (as sd_booted) and has systemctl."""
    return Path("/run/systemd/system").is_dir() and bool(shutil.which("systemctl"))


def _field(text: str, lo: int, hi: int, dow: bool = False) -> "str | None":
    """One cron field in systemd's words, or None when it cannot be said exactly."""
    if text == "*":
        return "*"
    out = []
    for part in text.split(","):
        m = _PART.fullmatch(part)
        if not m:
            return None
        a, b, step = m.groups()
        if a == "*":
            if step is None:
                return "*"
            a, b = lo, b or hi
        first = int(a)
        last = int(b) if b is not None else (hi if step else first)
        if not (lo <= first <= last <= hi):
            return None
        if dow:
            if step:
                return None
            names = {_DAYS[d % 7] for d in range(first, last + 1)}
            out.append(",".join(sorted(names, key=_DAYS.index)))
        elif step:
            out.append(",".join(str(v) for v in range(first, last + 1, int(step))))
        elif first == last:
            out.append(str(first))
        else:
            out.append(f"{first}..{last}")
    return ",".join(out)


def oncalendar(expr: str) -> "str | None":
    """The ``OnCalendar=`` of the cron expression *expr*, firing at the same
    minutes; None when systemd cannot say it (both days restricted, a stepped
    day of the week, a malformed field). Checked against ``systemd-analyze
    calendar``: 40 next runs identical for each of 12 shapes (14 December 2026)."""
    fields = expr.split()
    if len(fields) != 5:
        return None
    minute, hour, dom, month, dow = fields
    if dom != "*" and dow != "*":
        return None                       # cron: either day; systemd: both
    parts = (_field(minute, 0, 59), _field(hour, 0, 23), _field(dom, 1, 31),
             _field(month, 1, 12), _field(dow, 0, 7, dow=True))
    if None in parts:
        return None
    minute, hour, dom, month, dow = parts
    return ("" if dow == "*" else dow + " ") + f"*-{month}-{dom} {hour}:{minute}:00"


def _clean(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", text).strip()


def unit_texts(slug: str, raw_name: str, notify_email: str, schedule_expr: str,
               script_path, created: str) -> "tuple[str, str]":
    """The service and the timer of the job *slug*. The timer's comments hold
    what ``--manage-cron`` lists (name, addresses, the schedule in cron's words);
    raises ValueError when the schedule cannot be a timer."""
    calendar = oncalendar(schedule_expr)
    if calendar is None:
        raise ValueError(f"no OnCalendar says {schedule_expr!r} exactly")
    name = _clean(raw_name)
    email = re.sub(r"[\x00-\x1f\x7f]+", "", notify_email)
    service = (f"# BOB — the scheduled audit {name!s} (bob --install-cron)\n"
               "[Unit]\nDescription=BOB: scheduled audit " + name + "\n\n"
               "[Service]\nType=oneshot\n"
               f"ExecStart={script_path}\n"
               # The audit's exit codes 1 and 2 say it ran and found warnings
               # or alerts (bob/__main__.py): the unit succeeded. Measured
               # (Debian 13, 14 December 2026): without this, every audit with
               # an alert left its service "failed". 3, a technical error,
               # stays a failure, seen in systemctl --failed.
               + _SUCCESS + hardening())
    timer = (f"# BOB timer — generated {created[:10]} by bob --install-cron\n"
             f"# name: {name}\n"
             f"# email: {email}\n"
             f"# schedule: {' '.join(schedule_expr.split())}\n"
             f"# created: {created}\n"
             "[Unit]\nDescription=BOB: scheduled audit " + name + "\n\n"
             f"[Timer]\nOnCalendar={calendar}\n\n"
             "[Install]\nWantedBy=timers.target\n")
    return service, timer


#: How long one systemctl call may take. A daemon-reload took 6.6 s on a real
#: Ubuntu Server 26.04 (797 units, MicroK8s and snaps, load 15) and more than
#: 30 s right after an audit there: at 30 s the new timer was refused and
#: removed (measured, 14 December 2026). No operation of the collector has a
#: deadline of its own.
SYSTEMCTL_TIMEOUT = 120


def _systemctl(*args: str) -> "str | None":
    """None when it worked, else what it said."""
    try:
        done = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=SYSTEMCTL_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        return str(exc)
    return None if done.returncode == 0 else (done.stderr.strip().splitlines() or ["rc " + str(done.returncode)])[-1]


def _paths(slug: str) -> "tuple[Path, Path]":
    return UNIT_DIR / f"{PREFIX}{slug}.service", UNIT_DIR / f"{PREFIX}{slug}.timer"


def timer_path(slug: str) -> Path:
    """Where the timer of *slug* is written."""
    return _paths(slug)[1]


def write(slug: str, raw_name: str, notify_email: str, schedule_expr: str, script_path) -> Path:
    """Write the job's two units, then enable and start its timer, and read
    back that it is enabled. Raises OSError (with what systemd said); on a
    failure after writing, the units are removed again. Returns the timer."""
    from bob._atomic import atomic_write
    from bob.annotations import operator, who_label
    who = _clean(who_label(operator())) or "?"
    created = f"{datetime.now().astimezone().isoformat(timespec='seconds')} by {who}"
    service, timer = unit_texts(slug, raw_name, notify_email, schedule_expr, script_path, created)
    service_path, timer_path = _paths(slug)
    atomic_write(service_path, service, mode=0o644)
    atomic_write(timer_path, timer, mode=0o644)
    why = (_systemctl("daemon-reload") or _systemctl("enable", "--now", timer_path.name)
           or _systemctl("is-enabled", "--quiet", timer_path.name))
    if why:
        _remove_units(slug)
        raise OSError(why)
    return timer_path


def _remove_units(slug: str) -> None:
    service_path, timer_path = _paths(slug)
    _systemctl("disable", "--now", timer_path.name)
    for path in (timer_path, service_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
    _systemctl("daemon-reload")


def withdraw(slug: str) -> str:
    """v0.53.0 — the timer of *slug* taken back after a move that could not
    finish (its cron line stayed): "" once it is disabled and both units are
    gone, else what stood in the way. Unlike ``_remove_units``, every failure
    is kept: the caller says whether two schedules now run."""
    service_path, timer_path = _paths(slug)
    why = _systemctl("disable", "--now", timer_path.name)
    for path in (timer_path, service_path):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            why = why or str(exc)
    return why or _systemctl("daemon-reload") or ""


def slug_of(timer_path: Path) -> str:
    return timer_path.name[len(PREFIX):-len(".timer")]


def remove(entry) -> None:
    """The job's timer stopped and disabled, its two units removed."""
    _remove_units(slug_of(entry.cron_path))


def _rewrite(entry, *, schedule_expr: "str | None" = None, email: "str | None" = None) -> str:
    """The timer of *entry* written again with a new schedule or addresses;
    "" or what went wrong."""
    from bob._atomic import atomic_write
    try:
        text = entry.cron_path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return str(exc)
    if schedule_expr is not None:
        calendar = oncalendar(schedule_expr)
        if calendar is None:
            return f"no OnCalendar says {schedule_expr!r} exactly"
        text = re.sub(r"^# schedule: .*$", lambda _: f"# schedule: {schedule_expr}", text, flags=re.MULTILINE)
        text = re.sub(r"^OnCalendar=.*$", lambda _: f"OnCalendar={calendar}", text, flags=re.MULTILINE)
    if email is not None:
        text = re.sub(r"^# email: .*$", lambda _: f"# email: {email}", text, flags=re.MULTILINE)
    try:
        atomic_write(entry.cron_path, text, mode=0o644)
    except OSError as exc:
        return str(exc)
    if schedule_expr is not None:
        why = _systemctl("daemon-reload") or _systemctl("restart", entry.cron_path.name)
        if why:
            return why
    return ""


def set_schedule(entry, schedule_expr: str) -> str:
    return _rewrite(entry, schedule_expr=schedule_expr)


def set_email(entry, email: str) -> str:
    return _rewrite(entry, email=email)


def parse(timer_path: Path):
    """A CronEntry from a BOB timer, or None when it is not one of ours."""
    from bob.cron._parse import SCRIPT_DIR, CronEntry
    try:
        text = timer_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    def line(key: str) -> str:
        m = re.search(rf"^# {key}: (.*)$", text, re.MULTILINE)
        return m.group(1).strip() if m else ""
    schedule_expr = line("schedule")
    if not text.startswith("# BOB timer") or len(schedule_expr.split()) != 5:
        return None
    slug = slug_of(timer_path)
    minute_s, hour_s = schedule_expr.split()[:2]
    try:
        hour, minute, simple = int(hour_s), int(minute_s), True
    except ValueError:
        hour, minute, simple = 0, 0, False
    made = re.search(r"^# created: (\S+) by (.+)$", text, re.MULTILINE)
    gen = re.search(r"^# BOB timer — generated (\S+)", text, re.MULTILINE)
    return CronEntry(name=line("name") or slug, schedule_expr=schedule_expr, hour=hour, minute=minute,
                     script_path=SCRIPT_DIR / f"bob-{slug}", cron_path=timer_path, email=line("email"),
                     time_simple=simple, timer=True, generated=gen.group(1) if gen else "",
                     created_at=made.group(1) if made else "",
                     created_by=made.group(2).strip() if made else "")


def installed() -> list:
    """Every BOB timer of UNIT_DIR, as CronEntry."""
    entries = []
    for path in sorted(UNIT_DIR.glob(f"{PREFIX}*.timer")):
        entry = parse(path)
        if entry is not None:
            entries.append(entry)
    return entries


# ---------------------------------------------------------------------------
# What the screens say (bob/cron/_manage.py, bob/tui/cron.py)
# ---------------------------------------------------------------------------

def tag(entry, t) -> str:
    """The job's scheduler beside it in --manage-cron: a timer always; cron
    only on a systemd host, where it is the one that can still move."""
    if getattr(entry, "timer", False):
        return f"  [{t('manage_cron.timer_tag')}]"
    if available():
        return f"  [{t('manage_cron.cron_tag')}]"
    return ""


def movable(entry) -> bool:
    """Whether --manage-cron offers to move *entry* to a timer."""
    return (not getattr(entry, "timer", False) and not getattr(entry, "legacy", False)
            and available() and oncalendar(entry.schedule_expr) is not None)


def move_text(entry, t) -> str:
    """What moving *entry* does, shown before it is asked: the files, the
    commands, and the order (the cron job removed last)."""
    slug = entry.crontab_slug or entry.cron_path.name[len("bob-"):]
    service, timer = _paths(slug)
    return t("manage_cron.to_timer_what", service=str(service), timer=str(timer),
             calendar=oncalendar(entry.schedule_expr) or "", script=str(entry.script_path),
             unit=timer.name, cron=str(entry.cron_path))
