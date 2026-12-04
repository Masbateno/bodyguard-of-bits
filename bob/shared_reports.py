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
_ROOT_GID = 0


def team_gid() -> "int | None":
    """The team's group's id when a team is declared and the group exists —
    never an account's own (v0.45.1, B-061)."""
    from bob import team
    try:
        if team.load() is None:
            return None
        group = team.team_group()
        return None if group is None else group.gr_gid
    except (team.TeamError, OSError):
        return None


def close_personal() -> "list[Path]":
    """Root: the folders 0.45.0 gave to an account's personal group, taken
    back, their content kept (v0.45.1, B-061): the reports' becomes root's
    alone, 0700; the journals' goes back to the journals' group, each journal
    following when it is next opened. Returns the folders closed by this
    call; a folder that is not root's, or not that group's, is left as it is."""
    from bob import fix_journal, team
    group, owners = team.find_group()
    if not owners or os.geteuid() != 0:
        return []
    closed = []
    for folder, gid, mode in ((DIR, _ROOT_GID, 0o700), (fix_journal.DIR, fix_journal._group_id(), None)):
        try:
            fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        try:
            st = os.fstat(fd)
            if st.st_uid != _ROOT_UID or st.st_gid != group.gr_gid:
                continue
            if mode is not None:
                os.fchmod(fd, mode)             # closed first, then given back
            os.fchown(fd, _ROOT_UID, gid)
            closed.append(Path(folder))
        finally:
            os.close(fd)
    return closed


def regroup(old_gid: int, new_gid: int) -> "tuple[int, list[str]]":
    """Root, at a change of the team's group (v0.46.0, B-066, decided with
    the user on 4 December 2026): the reports in the folder that carry
    *old_gid*, given to *new_gid*. The folder is 2770: a member may leave a
    link or a hard link to another file there, so each name is opened
    without following a link, and only a regular file with one link is
    changed; any other entry of the old group is left and named. Returns
    ``(changed, left)``."""
    if os.geteuid() != _ROOT_UID:
        return 0, []
    try:
        dfd = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        return 0, []
    changed, left = 0, []
    try:
        if os.fstat(dfd).st_uid != _ROOT_UID:
            return 0, []                        # not root's: not BOB's to repair
        for name in sorted(os.listdir(dfd)):
            shown = "".join(c if c.isprintable() else "?" for c in name)
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                try:
                    if os.stat(name, dir_fd=dfd, follow_symlinks=False).st_gid == old_gid:
                        left.append(shown)      # a link: never followed
                except OSError:
                    pass
                continue
            try:
                st = os.fstat(fd)
                if st.st_gid != old_gid:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    left.append(shown)
                    continue
                os.fchown(fd, -1, new_gid)
                changed += 1
            finally:
                os.close(fd)
    finally:
        os.close(dfd)
    return changed, left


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
