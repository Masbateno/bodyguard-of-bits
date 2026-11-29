"""v0.45.0 (B-055 step 3) — with a team, the ``-d`` reports are the team's.

Decided with the user (28 November 2026): when a team is declared and its
group ``bob`` exists, new reports go to ``/var/lib/bob/reports`` — root's,
group ``bob``, ``2770`` (setgid: a report made there is the group's), each
report ``0640``; the team reads them without root. Without a team nothing
changes; older reports stay where they are. The audit runs as the calling
account (bob/_collector.py), so the kernel decides who may write there: an
account outside the group keeps its own folder, and is told why.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

#: Where the team's reports go (a seam for the tests).
DIR = Path("/var/lib/bob/reports")
_DIR_MODE = 0o2770
REPORT_MODE = 0o640
_ROOT_UID = 0


def team_gid() -> "int | None":
    """The group ``bob``'s id when a team is declared and the group exists."""
    import grp
    from bob import team
    try:
        if team.load() is None:
            return None
        return grp.getgrnam(team.GROUP).gr_gid
    except (team.TeamError, KeyError, OSError):
        return None


def ensure() -> "Path | None":
    """Root, before the audit splits: the folder made, or brought back to
    root:bob 2770; None without a team (nothing is made)."""
    gid = team_gid()
    if gid is None or os.geteuid() != 0:
        return None
    DIR.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    try:
        os.mkdir(DIR, _DIR_MODE)
    except FileExistsError:
        pass
    fd = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != _ROOT_UID:
            return None                         # not root's: not BOB's to repair
        if st.st_gid != gid:
            os.fchown(fd, _ROOT_UID, gid)
        if stat.S_IMODE(st.st_mode) != _DIR_MODE:
            os.fchmod(fd, _DIR_MODE)            # an explicit mode: mkdir's is umasked
    finally:
        os.close(fd)
    return DIR


def for_me() -> "tuple[Path | None, bool]":
    """(the shared folder, whether this account may write there) — the
    kernel's answer; (None, False) without a team."""
    if team_gid() is None or not DIR.is_dir():
        return None, False
    return DIR, os.access(DIR, os.W_OK | os.X_OK)


def is_shared(directory: Path) -> bool:
    try:
        return os.path.realpath(directory) == os.path.realpath(DIR)
    except OSError:
        return False
