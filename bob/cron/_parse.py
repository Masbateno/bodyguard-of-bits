"""CronEntry data + parsing + validation + day/MTA helpers.

Extracted from bob/cron.py in v0.6.0 (#14 split). Standalone — no other
bob.cron submodule imports. The CronEntry dataclass and its parsing layer
form the foundation that ``_io`` (file patching), ``_install`` (wizard),
and ``_manage`` (CRUD) all build on.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path

_log = logging.getLogger(__name__)

CRON_DIR = Path("/etc/cron.d")
SCRIPT_DIR = Path("/usr/local/bin")

# Legacy paths created by v0.12 --install-cron
LEGACY_CRON_PATH = CRON_DIR / "bob"
LEGACY_SCRIPT_PATH = SCRIPT_DIR / "bob-nightly"

_DAYS_EN = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
_DAYS_FR = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]

@dataclass
class CronEntry:
    """Represents an installed BOB cron job."""

    name: str
    schedule_expr: str  # e.g. "0 3 * * *"
    hour: int
    minute: int
    script_path: Path
    cron_path: Path
    email: str = ""
    legacy: bool = False  # True if this is a pre-v0.13 cron
    # M-1 (v0.7.0): False when the minute/hour fields aren't plain integers
    # (e.g. ``*/15``, ``0-23/3``). In that case hour=0, minute=0 are placeholders
    # for UI defaults and ``schedule_expr`` is the only source of truth.
    time_simple: bool = True
    #: v0.26.0 — set when the job is a block of root's crontab
    #: (/etc/crontabs/root, BusyBox crond) rather than a file of /etc/cron.d.
    crontab_slug: str = ""
    #: v0.43.0 — what the header says of the job's birth: the date of the
    #: "generated" line (every version), and since 0.43.0 the "created" line
    #: (time and account). A claim of the file; the cron journal holds the trace.
    generated: str = ""
    created_at: str = ""
    created_by: str = ""
    #: v0.53.0 (B-055 block B) — set when the job is a systemd timer
    #: (bob/cron/_timer.py); cron_path is then its ``.timer``.
    timer: bool = False

    @property
    def key(self) -> str:
        """One identity per job: crontab jobs share a file."""
        return f"{self.cron_path}#{self.crontab_slug}" if self.crontab_slug else str(self.cron_path)

def _runs_as_root(script: "Path | str") -> bool:
    """v0.53.0 (B-055 step 5, block A) — whether *script* was written before
    0.53.0: no ``BOB_SCHEDULED=1`` on a line that runs, so its audit stays
    root (and mails as root) until --install-cron writes it again. Read
    without following a link, a regular file only, its first 64 KiB; unread,
    nothing is said (False)."""
    import os
    import stat
    try:
        fd = os.open(str(script), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        text = os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return False
    finally:
        os.close(fd)
    return re.search(r"^[^#\n]*\bBOB_SCHEDULED=1 ", text, re.MULTILINE) is None


#: The seam the screens read through (tests/conftest.py: never the host's).
runs_as_root = _runs_as_root


def list_installed_crons() -> list[CronEntry]:
    """Return all installed BOB cron entries."""
    entries: list[CronEntry] = []
    seen: set[Path] = set()

    # v0.13+ named crons: /etc/cron.d/bob-*
    for cron_path in sorted(CRON_DIR.glob("bob-*")):
        entry = parse_cron_file(cron_path)
        if entry:
            entries.append(entry)
            seen.add(cron_path)

    # Legacy v0.12 cron: /etc/cron.d/bob (no suffix)
    if LEGACY_CRON_PATH.exists() and LEGACY_CRON_PATH not in seen:
        entry = parse_cron_file(LEGACY_CRON_PATH, legacy=True)
        if entry:
            entries.append(entry)

    # v0.26.0 — blocks of root's crontab (BusyBox crond, /etc/crontabs/root).
    from bob.cron import _crontab
    for slug, body in _crontab.blocks():
        entry = _parse_crontab_block(slug, body)
        if entry:
            entries.append(entry)

    # v0.53.0 — systemd timers (bob/cron/_timer.py).
    from bob.cron import _timer
    entries.extend(_timer.installed())

    return entries

def _origin(text: str) -> dict:
    """The header's account of the job's birth (see CronEntry)."""
    gen = re.search(r"^# BOB cron — generated (\S+)", text, re.MULTILINE)
    made = re.search(r"^# created: (\S+) by (.+)$", text, re.MULTILINE)
    return {"generated": gen.group(1) if gen else "",
            "created_at": made.group(1) if made else "",
            "created_by": made.group(2).strip() if made else ""}


def _parse_crontab_block(slug: str, body: str) -> "CronEntry | None":
    """A CronEntry from a BOB block of root's crontab (no user field)."""
    from bob.cron import _crontab
    parsed = _crontab.parse_line(body)
    if parsed is None:
        _log.warning("crontab block bob-%s has no recognisable cron line; skipping", slug)
        return None
    schedule_expr, script = parsed
    name_match = re.search(r"^# name: (.+)$", body, re.MULTILINE)
    email_match = re.search(r"^# email: (.*)$", body, re.MULTILINE)
    minute_s, hour_s = schedule_expr.split()[:2]
    try:
        hour, minute, time_simple = int(hour_s), int(minute_s), True
    except ValueError:
        hour, minute, time_simple = 0, 0, False
    return CronEntry(
        name=name_match.group(1).strip() if name_match else slug,
        schedule_expr=schedule_expr, hour=hour, minute=minute,
        script_path=Path(script), cron_path=_crontab.ROOT_CRONTAB,
        email=email_match.group(1).strip() if email_match else "",
        time_simple=time_simple, crontab_slug=slug, **_origin(body),
    )

def parse_cron_file(path: Path, legacy: bool = False) -> CronEntry | None:
    """Parse a BOB cron file and return a CronEntry, or None if unrecognised."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    # Extract name from metadata comment (v0.13+) or derive from filename
    name_match = re.search(r"^# name: (.+)$", text, re.MULTILINE)
    if name_match:
        name = name_match.group(1).strip()
    elif legacy:
        name = "nightly"
    else:
        stem = path.name
        if stem.startswith("bob-"):
            stem = stem[len("bob-"):]
        name = stem or path.name

    # Extract email from metadata comment
    email_match = re.search(r"^# email: (.*)$", text, re.MULTILINE)
    email = email_match.group(1).strip() if email_match else ""

    # Extract cron expression line (format: "M H DOM MON DOW  root  /path/script")
    cron_match = re.search(
        r"^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+root\s+(.+)$",
        text,
        re.MULTILINE,
    )
    if not cron_match:
        # M-1 (v0.7.0): pre-fix, returning None here was silent — a malformed
        # bob-* cron file (non-root user, missing column, partial overwrite)
        # was simply omitted from list_installed_crons(). Log a warning so
        # operators can see why a BOB cron has "disappeared" from the wizard.
        _log.warning(
            "cron file %s has no recognisable BOB cron line "
            "(expected 5 schedule fields + 'root' + command); skipping",
            path,
        )
        return None

    minute_s, hour_s, dom, month, dow, script = cron_match.groups()
    script = script.strip()
    schedule_expr = f"{minute_s} {hour_s} {dom} {month} {dow}"

    try:
        hour = int(hour_s)
        minute = int(minute_s)
        time_simple = True
    except ValueError:
        # M-1 (v0.7.0): pre-fix, hour=0/minute=0 fallback was silent — the
        # reschedule wizard then showed "00:00" as the current time even when
        # the cron expression was e.g. "*/15 * * * *", misleading the user.
        # Now: flag the entry as non-simple, log explicitly, and let the UI
        # adapt (see bob.cron._manage / bob.tui.cron).
        _log.info(
            "cron file %s uses non-integer time fields (minute=%r hour=%r); "
            "schedule_expr=%r is the source of truth, hour/minute are placeholders",
            path, minute_s, hour_s, schedule_expr,
        )
        hour, minute = 0, 0
        time_simple = False

    return CronEntry(
        name=name,
        schedule_expr=schedule_expr,
        hour=hour,
        minute=minute,
        script_path=Path(script),
        cron_path=path,
        email=email,
        legacy=legacy,
        time_simple=time_simple,
        **_origin(text),
    )

def cron_to_human(expr: str, lang: str = "en") -> str:
    """Convert a 5-field cron expression to a human-readable description."""
    parts = expr.strip().split()
    if len(parts) != 5:
        return expr

    minute, hour, dom, month, dow = parts
    days_list = _DAYS_EN if lang == "en" else _DAYS_FR

    try:
        time_str = f"{int(hour):02d}:{int(minute):02d}"
    except ValueError:
        time_str = f"{hour}:{minute}"

    if dom == "*" and month == "*" and dow == "*":
        # Every day
        if lang == "fr":
            return f"tous les jours à {time_str}"
        return f"every day at {time_str}"

    if dom == "*" and month == "*" and dow != "*" and re.fullmatch(r"[\d,]+", dow):
        # Specific days of the week (simple numeric values only — not ranges or expressions)
        day_names = _parse_day_names(dow, days_list)
        if lang == "fr":
            return f"tous les {', '.join(day_names)} à {time_str}"
        return f"every {', '.join(day_names)} at {time_str}"

    if dom != "*" and month == "*" and dow == "*":
        # Specific days of the month
        day_nums = _parse_dom(dom)
        if lang == "fr":
            days_fmt = ", ".join(str(d) for d in day_nums)
            return f"le {days_fmt} de chaque mois à {time_str}"
        days_fmt = ", ".join(_ordinal(d) for d in day_nums)
        return f"the {days_fmt} of every month at {time_str}"

    # Fallback: raw expression
    if lang == "fr":
        return f"expression personnalisée : {expr}"
    return f"custom expression: {expr}"

def build_schedule_expr(
    choice: int,
    hour: int,
    minute: int,
    week_days: list[int] | None = None,
    month_days: list[int] | None = None,
    custom_expr: str | None = None,
) -> str:
    """
    Build a cron schedule expression from wizard answers.

    Args:
        choice:      1=daily, 2=week days, 3=month days, 4=custom expression
        hour:        0-23
        minute:      0-59
        week_days:   list of 1-7 (1=Mon, 7=Sun) for choice 2
        month_days:  list of 1-31 for choice 3
        custom_expr: full 5-field expression for choice 4

    Returns:
        5-field cron expression string
    """
    if choice == 1:
        return f"{minute} {hour} * * *"
    if choice == 2:
        dow = ",".join(str(d) for d in sorted(week_days or []))
        return f"{minute} {hour} * * {dow}"
    if choice == 3:
        dom = ",".join(str(d) for d in sorted(month_days or []))
        return f"{minute} {hour} {dom} * *"
    if choice == 4:
        return (custom_expr or "").strip()
    raise ValueError(f"Invalid choice: {choice}")

def make_slug(name: str) -> str:
    """Convert a free-form name to a filesystem-safe slug."""
    slug = name.lower().strip()
    slug = re.sub(r"[^a-z0-9]+", "-", slug)
    slug = slug.strip("-")
    return slug or "custom"

def suggest_name(existing_names: list[str]) -> str:
    """Suggest a cron name that does not conflict with existing ones."""
    for candidate in ("nightly", "daily", "weekly", "monthly"):
        if candidate not in existing_names:
            return candidate
    i = 2
    while f"audit-{i}" in existing_names:
        i += 1
    return f"audit-{i}"

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _parse_day_names(dow: str, days_list: list[str]) -> list[str]:
    """Parse a DOW field (1-7, Mon=1) into a list of day names."""
    result = []
    for part in dow.split(","):
        part = part.strip()
        if part.isdigit():
            idx = (int(part) - 1) % 7
            result.append(days_list[idx])
        else:
            result.append(part)
    return result

def _parse_dom(dom: str) -> list[int]:
    """Parse a DOM field into a sorted list of day-of-month integers."""
    result = []
    for part in re.split(r"[,\s]+", dom.strip()):
        if part.isdigit():
            result.append(int(part))
    return sorted(result)

def _ordinal(n: int) -> str:
    """Return the English ordinal string for an integer (1st, 2nd, 3rd, …)."""
    suffix = (
        "th"
        if 11 <= (n % 100) <= 13
        else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    )
    return f"{n}{suffix}"

# ---------------------------------------------------------------------------
# Cron expression validator
# ---------------------------------------------------------------------------

_CRON_FIELD_BOUNDS = (
    ("minute",       0, 59),
    ("hour",         0, 23),
    ("day of month", 1, 31),
    ("month",        1, 12),
    ("day of week",  0, 7),  # 0 and 7 both = Sunday
)

def _validate_cron_field(field: str, name: str, lo: int, hi: int) -> str:
    """Validate one cron field. Returns "" on success or an error message.

    Accepts the standard syntax: ``*``, ``N``, ``N-M``, ``*/K``, ``N-M/K``,
    and comma-separated lists of the above. Rejects out-of-range numbers
    that the original isdigit-only check let through (e.g. ``0-1000`` or
    ``*/200``).
    """
    for chunk in field.split(","):
        if not chunk:
            return f"{name} has an empty entry"
        # Step: BASE/K
        if "/" in chunk:
            base, _, step_s = chunk.partition("/")
            if not step_s.isdigit() or int(step_s) < 1:
                return f"{name} step {step_s!r} must be a positive integer"
            # I-3 (v0.6.1): bound K against the field range. Pre-fix, `*/200`
            # for minute (0-59) passed validation; cron then interpreted it
            # as "every 200 minutes" which never fires (rolls over hourly).
            if int(step_s) > (hi - lo + 1):
                return f"{name} step {step_s!r} exceeds field range ({hi - lo + 1})"
            chunk = base
        # Range: N-M
        if "-" in chunk and chunk != "*":
            lo_s, _, hi_s = chunk.partition("-")
            if not (lo_s.isdigit() and hi_s.isdigit()):
                return f"{name} range {chunk!r} must be numeric"
            n, m = int(lo_s), int(hi_s)
            if not (lo <= n <= hi and lo <= m <= hi):
                return f"{name} range {chunk!r} out of bounds ({lo}-{hi})"
            if n > m:
                return f"{name} range {chunk!r} reversed"
            continue
        # Wildcard
        if chunk == "*":
            continue
        # Plain integer
        if chunk.isdigit():
            n = int(chunk)
            if not (lo <= n <= hi):
                return f"{name} value {n} out of range ({lo}-{hi})"
            continue
        return f"{name} value {chunk!r} not understood"
    return ""

def _validate_custom_cron(expr: str) -> str:
    """
    Validate a 5-field cron expression entered by the user.

    Each field is checked for syntax (``*``, ``N``, ``N-M``, ``N-M/K``,
    comma-separated lists) and bounds — minute 0-59, hour 0-23, dom 1-31,
    month 1-12, dow 0-7. Out-of-range numbers (e.g. ``0-1000``, ``*/200``)
    are rejected.

    Returns:
        Empty string if valid; a human-readable error message otherwise.
    """
    if not re.match(r"^\S+\s+\S+\s+\S+\s+\S+\s+\S+$", expr):
        return "expected 5 fields: minute hour dom month dow"
    fields = expr.split()
    # strict=True documents the invariant the regex above already
    # guarantees (exactly 5 fields; _CRON_FIELD_BOUNDS has 5 entries).
    # It cannot fire today — if someone adds a 6th bound without
    # touching the regex it fails loudly instead of silently
    # validating only the first five.
    for value, (name, lo, hi) in zip(fields, _CRON_FIELD_BOUNDS, strict=True):
        err = _validate_cron_field(value, name, lo, hi)
        if err:
            return err
    return ""

# ---------------------------------------------------------------------------
# MTA detection
# ---------------------------------------------------------------------------

def _detect_mta() -> tuple[bool, str]:
    """Detect whether a sendmail-compatible MTA is available.

    Returns (available, name) where name is the MTA product if identifiable,
    or "" when sendmail is found but the provider cannot be determined.
    """
    import shutil
    if not shutil.which("sendmail"):
        return False, ""
    for name, check in [
        ("Postfix", lambda: Path("/etc/postfix/main.cf").exists()),
        ("Exim",    lambda: bool(shutil.which("exim4") or shutil.which("exim"))),
        ("msmtp",   lambda: bool(shutil.which("msmtp"))),
        ("ssmtp",   lambda: bool(shutil.which("ssmtp"))),
    ]:
        if check():
            return True, name
    return True, ""


# ---------------------------------------------------------------------------
# What the installed job will actually report, and to whom
# ---------------------------------------------------------------------------

#: The config the scheduled audit reads. A cron entry runs as root, so a
#: webhook saved by the operator's own user is invisible to it — the wizard
#: already writes ``log_dir`` here for the same reason.
ROOT_CONFIG_PATH = Path("/root/.config/bob/config.conf")


def describe_reporting(notify_emails, offline: bool,
                       root_config_path: "Path | None" = None) -> tuple[str, str, dict]:
    """Say how the job being installed will reach its operator.

    Returns ``(glyph, locale_key, format_kwargs)``.

    Until v0.17.0 the wizard said one thing on this subject — *"sendmail
    available — notifications will be delivered"* — and said it only when an
    address had been entered. Both halves were wrong. The presence of a
    sendmail binary establishes nothing about delivery: a Postfix installed
    and never configured satisfies ``shutil.which`` and drops every message.
    And a job installed with no address at all got no notice whatsoever, while
    the generated script's *only* channel is that email — so it wrote a log to
    disk on a schedule and told nobody, forever, in silence.

    The remaining channel is the webhook, which a scheduled audit does fire,
    but only by reading root's saved config and only when the job is online.
    Both conditions are checked here rather than asserted, because getting
    this wrong is the same mistake in a new place.
    """
    if notify_emails:
        available, name = _detect_mta()
        # v0.44.0 (decided with the user, 27 November 2026) — ℹ, not ✔: a
        # transport present is not a delivery proven, as the text itself says;
        # a ✔ (green on screen) affirmed what nothing measured.
        if available:
            return "ℹ", "install_cron.mta_found", {"mta": name or "sendmail"}
        return "⚠", "install_cron.mta_missing", {}

    url = ""
    try:
        from bob.config import UserConfig
        url = UserConfig.load(path=root_config_path or ROOT_CONFIG_PATH).get_webhook_url()
    except (OSError, ValueError):
        url = ""

    if not url:
        return "⚠", "install_cron.reports_nobody", {}
    if offline:
        return "⚠", "install_cron.reports_webhook_offline", {}
    # v0.44.0 (decided with the user, 27 November 2026) — ℹ, as for the mail
    # transport: a webhook saved is not a POST received; the text asks for
    # --test-webhook because nothing here has measured it.
    return "ℹ", "install_cron.reports_webhook", {}
