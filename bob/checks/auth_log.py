"""
SSH login analysis for BOB.

Parses /var/log/auth.log (and auth.log.1 if available) to identify
successful SSH logins, source IPs, and unusual access patterns.

UFW logs show what was *blocked*. This check shows what *got through* —
successful logins, top source IPs, and logins from public IP addresses.

Split into two parts:
  1. AuthLogSnapshot.from_system() — collects data via file reads.
  2. check_auth_log(snapshot, t)   — pure logic, returns CheckResult.
"""

from __future__ import annotations

import ipaddress
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from bob.checks._run import TranslationFunc, _C_LOCALE_ENV, _identity_t, path_exists
from bob.scoring import CheckResult
from bob._atomic import read_text_capped

_LOG_PATHS: list[Path] = [
    Path("/var/log/auth.log"),
    Path("/var/log/auth.log.1"),
    Path("/var/log/secure"),       # RHEL/CentOS
    Path("/var/log/secure.1"),
]

# The programs OpenSSH logs authentication under. Until 9.7 that was `sshd`
# alone. OpenSSH 9.8 moved the per-connection work into `sshd-session`, and
# from then on "Accepted", "Failed password" and "Invalid user" are all
# written by it — measured on OpenSSH 10.0p2 (Raspbian 13): every one of 21
# accepted logins, 44 invalid-user attempts and 3 wrong passwords carried the
# identifier `sshd-session`, while `sshd` itself wrote only its per-source
# penalty drops. Querying `sshd` alone left BOB counting zero of each.
#
# `sshd-auth` is the upstream name of the authentication binary OpenSSH 10.0
# split out. It wrote nothing on Debian's 10.0p2; it is listed because a
# distribution that lets it log would otherwise reopen the same blind spot.
_SSHD_IDENTIFIERS = ("sshd", "sshd-session", "sshd-auth")
_SSHD_TAG = r"sshd(?:-session|-auth)?\[\d+\]:"

# v0.53.0 (B-098) — the time stamp of a line, in either form rsyslog writes:
# the traditional "Dec 14 09:11:23", or RFC 3339 "2026-12-14T09:11:23.077098+01:00",
# rsyslog's default on Ubuntu 24.04 and later (Linux Mint 22 among them). Until
# 0.52.0 only the first was read: on those hosts not one line matched, and the
# audit said no SSH login and no failure while auth.log held a hundred of each
# day (measured on a real Mint 22.3, 14 December 2026) — brute force unseen.
_STAMP = (r"(?:\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
          r"|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)")

# Matches: "Apr 18 10:23:45 host sshd-session[pid]: Accepted publickey for user from 1.2.3.4 port 12345 ssh2"
# and the same line stamped "2026-04-18T10:23:45.123456+02:00".
_ACCEPTED_RE = re.compile(
    r"^(" + _STAMP + r")\s+\S+\s+" + _SSHD_TAG + r"\s+"
    r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+\d+",
    re.MULTILINE,
)
_FAILED_RE = re.compile(
    r"^" + _STAMP + r"\s+\S+\s+" + _SSHD_TAG + r"\s+"
    r"(?:Failed\s+\S+\s+for(?:\s+invalid\s+user)?\s+\S+\s+from"
    r"|\bInvalid\s+user\s+\S+\s+from)",
    re.MULTILINE,
)

_BRUTE_FORCE_THRESHOLD = 50

_JOURNAL_ACCEPTED_CMD = (
    "sudo journalctl " + " ".join(f"-t {i}" for i in _SSHD_IDENTIFIERS)
    + " --no-pager | grep 'Accepted' | tail -20"
)

_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

#: v0.44.0 (B-055) — what journalctl prints on stderr, C locale, when the account
#: sees only its own messages. Measured on Fedora 44 (26 November 2026), as an
#: account in none of adm, systemd-journal, wheel: exit 0, "-- No entries --" on
#: stdout, and "Hint: You are currently not seeing messages from other users
#: and the system." — BOB read that as "no SSH login".
_JOURNAL_PARTIAL_HINT = "not seeing messages from other users"


class JournalText(str):
    """journald's output, and whether journalctl said this account sees only
    its own messages (v0.44.0). A plain ``str`` — what a test stub returns —
    reads as not partial."""
    partial: bool = False


def _read_auth_from_journald(max_days: int = 90) -> str:
    """
    Read SSH authentication events from journald.

    Fallback for systems without /var/log/auth.log (Debian 13+ with journald-only
    logging). Uses --output=short to produce syslog-format lines compatible with
    the existing _ACCEPTED_RE / _FAILED_RE regexes.

    The 90-day default is intentional and **independent of `--log-days`** (which
    controls UFW log analysis in `bob/checks/logs.py`). UFW logs are noisy and a
    narrow 7-day default avoids burying the report; SSH brute-force attempts can
    be slow and sporadic over months, so we need a wider window to catch them.

    Returns:
        Raw log content, or empty string if journald is unavailable.
    """
    try:
        result = subprocess.run(
            [
                "journalctl",
                *(arg for ident in _SSHD_IDENTIFIERS for arg in ("-t", ident)),
                "--no-pager",
                "--output=short",
                f"--since={max_days} days ago",
            ],
            capture_output=True,
            text=True,
            timeout=30,
            env=_C_LOCALE_ENV,
        )
        if result.returncode == 0:
            text = JournalText(result.stdout)
            stderr = getattr(result, "stderr", "")
            text.partial = isinstance(stderr, str) and _JOURNAL_PARTIAL_HINT in stderr
            return text
    except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
        pass
    return ""

def _is_private(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _PRIVATE_NETWORKS)
    except ValueError:
        # Not an IP literal. sshd logs a *hostname* here whenever UseDNS is on,
        # and the capture is `from (\S+) port`, so this is the ordinary shape of
        # a remote login on such a host — not log noise.
        #
        # Until v0.15.0 this returned True, "private", to keep noise out of the
        # summary. The effect was that a host with UseDNS enabled reported no
        # public SSH logins at all: every one of them arrived as a hostname and
        # was filed as internal, and the `auth_log.public_login` warning could
        # not fire. A machine accepting logins from the internet was told it
        # accepted none.
        #
        # An unresolvable name is not evidence of a private origin. The same
        # question is already answered the other way elsewhere in this tool —
        # `DockerPort.is_public` assumes public on an unrecognised address — and
        # two helpers disagreeing about "is this address public" is exactly how
        # one of them ends up wrong. A false alarm naming a source the operator
        # can read is recoverable; a silence is not.
        return False

@dataclass
class LoginEntry:
    """A single successful SSH login."""
    method:  str   # publickey, password, etc.
    user:    str
    source:  str   # IP address
    is_public: bool

@dataclass
class AuthLogSnapshot:
    """
    Successful SSH login data collected from auth.log.

    Attributes:
        entries:        List of recent successful login entries.
        log_available:  True if at least one auth log file was readable.
        days_analysed:  Approximate number of days covered by the log.
    """
    entries:       list[LoginEntry] = field(default_factory=list)
    log_available: bool = False
    days_analysed: int  = 0
    failed_count:  int  = 0
    # "auth.log" or "journald" — the command BOB offers has to read the same
    # place it did: /var/log/auth.log does not exist on a journald-only host.
    source:        str  = "auth.log"
    #: v0.44.0 (B-055) — False when journalctl said this account sees only its
    #: own messages: the system's (sshd's) are hidden, so no login is not known.
    journal_readable: bool = True

    @classmethod
    def from_text(cls, text: str) -> AuthLogSnapshot:
        """Parse auth.log content from a string. Useful for testing."""
        snap = cls(log_available=True)
        snap.days_analysed = _estimate_days(text)
        for m in _ACCEPTED_RE.finditer(text):
            src = m.group(4)
            snap.entries.append(LoginEntry(
                method=m.group(2),
                user=m.group(3),
                source=src,
                is_public=not _is_private(src),
            ))
        snap.failed_count = len(_FAILED_RE.findall(text))
        return snap

    @classmethod
    def from_system(cls, max_lines: int = 50_000) -> AuthLogSnapshot:
        """
        Parse auth.log for successful SSH logins.

        Reads up to max_lines lines from the most recent auth.log files
        to avoid stalling on very large logs.
        """
        snap = cls()
        lines_read: list[str] = []

        for path in _LOG_PATHS:
            if not path_exists(path):
                continue
            try:
                text = read_text_capped(path, encoding="utf-8", errors="replace")
                lines_read.extend(text.splitlines())
                snap.log_available = True
                if len(lines_read) >= max_lines:
                    break
            except OSError:
                continue

        if not snap.log_available:
            # Fallback: journald (Debian 13+ without /var/log/auth.log)
            journald_text = _read_auth_from_journald()
            partial = getattr(journald_text, "partial", False)
            if journald_text.strip():
                snap = cls.from_text(journald_text)
                snap.source = "journald"
                snap.journal_readable = not partial
                return snap
            return snap

        combined = "\n".join(lines_read[-max_lines:])
        snap.days_analysed = _estimate_days(combined)

        for m in _ACCEPTED_RE.finditer(combined):
            src = m.group(4)
            snap.entries.append(LoginEntry(
                method=m.group(2),
                user=m.group(3),
                source=src,
                is_public=not _is_private(src),
            ))
        snap.failed_count = len(_FAILED_RE.findall(combined))

        return snap

# ---------------------------------------------------------------------------
# Check logic
# ---------------------------------------------------------------------------

def check_auth_log(snapshot: AuthLogSnapshot, t: TranslationFunc | None = None) -> CheckResult:
    """
    Analyse recent SSH logins and flag public-IP access.

    Reports:
    - Total successful logins and top source IPs
    - Warning when a public IP has successfully authenticated
    """
    _t = t if t is not None else _identity_t
    result = CheckResult()

    if not snapshot.log_available:
        result.info(
            message=_t("auth_log.not_available"),
            key="auth_log.not_available",
        )
        return result

    if not snapshot.journal_readable:
        # v0.44.0 (B-055) — the journal answered, but with this account's own
        # messages only: no login seen is not no login (measured on Fedora).
        result.info(
            message=_t("auth_log.journal_partial"),
            detail=_t("auth_log.journal_partial_detail"),
            key="auth_log.journal_partial",
        )
        return result

    entries = snapshot.entries
    days    = snapshot.days_analysed

    # Brute force check independent of successful logins
    if snapshot.failed_count >= _BRUTE_FORCE_THRESHOLD:
        result.warn(
            message=_t("auth_log.brute_force",
                       count=snapshot.failed_count,
                       days=days),
            nature="improvement",
            cmd="sudo fail2ban-client status sshd",
            cmd_type="check",
            key="auth_log.brute_force",
        )

    if not entries:
        result.ok(
            message=(_t("auth_log.no_logins_no_range")
                     if days == 0
                     else _t("auth_log.no_logins", days=days)),
            key="auth_log.no_logins",
        )
        return result

    # Top source IPs
    ip_counts: Counter = Counter(e.source for e in entries)
    top_ips = ip_counts.most_common(3)

    public_entries = [e for e in entries if e.is_public]
    public_ips = sorted({e.source for e in public_entries})

    result.info(
        message=_t("auth_log.summary",
                   count=len(entries),
                   days=days,
                   top=", ".join(f"{ip} ({n})" for ip, n in top_ips)),
        key="auth_log.summary",
    )

    if public_ips:
        result.warn(
            message=_t("auth_log.public_login",
                       ips=", ".join(public_ips),
                       count=len(public_entries)),
            nature="improvement",
            cmd=(_JOURNAL_ACCEPTED_CMD if snapshot.source == "journald"
                 else "sudo grep 'Accepted' /var/log/auth.log | tail -20"),
            cmd_type="check",
            key="auth_log.public_login",
        )

    return result

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _estimate_days(text: str) -> int:
    """Estimate how many calendar days the log content spans."""
    # v0.53.0 (B-098) — RFC 3339 stamps carry the year: the span is counted
    # on the dates themselves, whatever order the files were read in. Kept in
    # reading order (dict, not set): a set's order changes with each run's
    # string hashing, which let a last-minus-first span pass its test one run
    # in three (measured on the mutation bench, 17 December 2026).
    iso = dict.fromkeys(m.group(0) for m in re.finditer(r"^\d{4}-\d{2}-\d{2}(?=T)", text, re.MULTILINE))
    if iso:
        from datetime import date
        days = []
        for d in iso:
            try:
                days.append(date.fromisoformat(d))
            except ValueError:
                continue
        if days:
            return (max(days) - min(days)).days + 1
    months = {
        "jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
        "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12,
    }
    dates: list[tuple[int, int]] = []
    for m in re.finditer(r"^(\w{3})\s+(\d{1,2})\s", text, re.MULTILINE):
        mon = months.get(m.group(1).lower())
        day = int(m.group(2))
        if mon:
            dates.append((mon, day))
    if not dates:
        return 0
    first, last = dates[0], dates[-1]
    if last[0] < first[0]:  # year wrap
        return max(1, (last[0] + 12 - first[0]) * 30 + last[1] - first[1] + 1)
    return max(1, (last[0] - first[0]) * 30 + last[1] - first[1] + 1)
