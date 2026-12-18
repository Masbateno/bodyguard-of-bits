"""v0.40.0 — the journal of ``--fix --apply``: one entry for each command run.

Decided with the user (19 and 20 November 2026, B-031): every command
``--fix --apply`` launches leaves a dated entry naming who launched it, the
finding it answered, the exact command, and what came of it — applied, failed,
timed out, or ran without its effect being confirmed. The entry is written in
two lines: one before the command starts, one with its outcome. A command
during which BOB dies — the firewall fix that cuts the SSH session BOB runs in,
a power cut — still shows, as started with no known outcome. One file for the host,
whoever ran BOB: ``/var/log/bob/fixes.journal``. An entry is never changed;
a note can be added to it (dated, its author recorded), never edited or
withdrawn.

Who did it: the same measure as the notes on a report (bob/annotations.py) —
the account the kernel's login uid names, the ``SUDO_USER``/``DOAS_USER``
claim beside it.

Who can write it: root, the only account that runs ``--fix --apply``. The
journal is root's, mode 0640, group ``adm`` where the host has it (the group
that reads the system's logs), so an administrator reads it without root.
The directory is root's too, 0750, same group. A journal not owned by root is
said not to be BOB's, and nothing is written to it.

What it can show: each line carries the digest of the line before it — the
whole line, text included, since nothing here is ever purged. A line changed,
removed from the middle or reordered outside BOB breaks the chain at that line.
The digests are no signature: root can rewrite the file and recompute them.
Lines removed from the end, or the file deleted, leave no trace in the file
itself. Hence the witness: each entry is also sent to the system log
(journald or syslog, through ``/dev/log``) with its line's digest, so that
erasing a trace means rewriting the system log too. Where the host has no
system log socket, the entry says it went without a witness.

Unlike the notes, a journal changed outside BOB still receives new entries: a
command that changed the system must leave a trace, and refusing to write
would leave none. The break stays visible at its line.
"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
import secrets
import socket
import stat
import struct
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from bob._atomic import write_all

#: Where the journal lives (a seam for the tests).
DIR = Path("/var/log/bob")
NAME = "fixes.journal"
_VERSION = 1
#: Bounds on what one entry keeps.
MAX_COMMAND = 4000
MAX_ERROR = 500
MAX_TEXT = 2000
#: The whole journal is read at most this far (bytes).
MAX_FILE = 16 << 20
_JOURNAL_UID = 0
_JOURNAL_MODE = 0o640
_DIR_MODE = 0o750
#: The group that reads the system's logs on Debian, Ubuntu, Mint, Kali.
_GROUP = "adm"
#: The system log socket the witness is sent to (a seam for the tests).
_SYSLOG_SOCKET = Path("/dev/log")
STATUSES = ("ok", "failed", "timeout", "unconfirmed")
#: An entry with no outcome line: started, and nothing more is known.
STARTED = "started"
#: The name the witness carries in the system log (SYSLOG_IDENTIFIER).
WITNESS_TAG = "bob-fix"
#: The append-only attribute (``chattr +a``): FS_APPEND_FL, read and set
#: through FS_IOC_GETFLAGS / FS_IOC_SETFLAGS — the generic ioctl encoding
#: (x86, Arm), whose size field is that of a C long.
_FS_APPEND_FL = 0x20
_LONG = struct.calcsize("l")
_FS_IOC_GETFLAGS = (2 << 30) | (_LONG << 16) | (ord("f") << 8) | 1
_FS_IOC_SETFLAGS = (1 << 30) | (_LONG << 16) | (ord("f") << 8) | 2

#: v0.44.0 (B-050) — the size ceiling of every journal kept this way (this one,
#: and team, cron, admin — bob/journals.py). Decided with the user (27 November
#: 2026): 8 MiB by default, settable up to 16 MiB — the size BOB reads a file
#: to, so a journal always stays readable — through ``bob --journals max-size``.
#: Past it, the journal is **archived, never cut**: a last line says so, the
#: file becomes ``<name>.0001`` (``.0002``…, never renamed again), and the new
#: journal's first line chains onto that last line — the archives and the
#: journal, read end to end, are one chain. BOB deletes an archive only when asked (v0.45.0: delete_archives).
CEILING_DEFAULT = 8 << 20
CEILING_MAX = MAX_FILE
#: Below this a single entry (command, message, error) might not fit.
CEILING_MIN = 64 << 10
#: How far back the archives are read, newest first, for a viewer (bytes): on a
#: small machine (a Pi Zero's 512 MiB) a long history is not read whole; the
#: archives left unread are counted and said.
CHAIN_BUDGET = 32 << 20
_ARCHIVE_DIGITS = 4
#: What a rotation line may differ by from the one measured beforehand (a
#: longer archive number, a different second): kept free under the ceiling.
_ROTATE_SLACK = 64


class FixJournalError(Exception):
    """Why nothing was written: *key* names it, *vars* fill its message."""

    def __init__(self, key: str, **vars_: object) -> None:
        super().__init__(key)
        self.key = key
        self.vars = vars_


@dataclass
class Note:
    id: str
    at: str
    who: dict
    text: str


@dataclass
class Entry:
    id: str
    at: str
    who: dict
    finding: str
    message: str
    command: str
    how: str
    witness: str
    action: "dict | None" = None
    #: v0.46.0 (B-065) — launched by ``--fix --apply -y``, without confirmation.
    unasked: bool = False
    status: str = STARTED
    rc: "int | None" = None
    error: str = ""
    seconds: "float | None" = None
    ended: str = ""
    notes: "list[Note]" = field(default_factory=list)
    #: The ids of every line that makes the entry: its start, its outcome,
    #: its notes — what the witness check looks up.
    lines: "list[str]" = field(default_factory=list)


@dataclass
class Line:
    """One line of the journal as it reads: what the witness is checked against."""
    number: int
    kind: str
    id: str
    at: str
    digest: str
    body: str
    witness: str
    append_only: "bool | None"


@dataclass
class Journal:
    entries: "list[Entry]"
    seen: "list[Line]" = field(default_factory=list)
    lines: int = 0
    intact: bool = True
    broken_at: "int | None" = None      # 1-based line where the chain first fails
    unreadable: "str | None" = None     # a key: link, denied, not_regular, too_large — else the system's words
    foreign_owner: "str | None" = None  # not owned by root: not written by BOB
    #: v0.44.0 (B-050) — the files read, oldest first, each with the number of
    #: its first line in the chain; and the oldest archives left unread.
    files: "list[tuple[str, int]]" = field(default_factory=list)
    skipped: int = 0
    #: v0.45.0 (B-050) — the deletion of the oldest archives, when recorded.
    deleted: "dict | None" = None


def path() -> Path:
    return DIR / NAME


def _canonical(event: dict) -> bytes:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_GENESIS = _digest(b"bob-fixes\0")


def body_digest(event: dict) -> str:
    """The digest of what an entry says, its link to the line before left
    out: when a falsifier recomputes the chain after changing one line, every
    later line's digest changes, but not what those lines say — the witness
    carries both, so the check tells the line changed from the lines only
    re-chained after it."""
    return _digest(_canonical({k: v for k, v in event.items() if k != "prev"}))


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _group_id() -> int:
    """The journals' group: ``bob`` when a team is declared and the group
    exists — v0.45.0 (B-055 step 3, decided with the user, 28 November 2026:
    the team reads its journals without ``adm``) — else ``adm``, else root's."""
    import grp
    if _team_declared():
        from bob.team import team_group
        group = team_group()          # never an account's personal group (v0.45.1, B-061)
        if group is not None:
            return group.gr_gid
    try:
        return grp.getgrnam(_GROUP).gr_gid
    except KeyError:
        return 0


def _team_declared() -> bool:
    """Whether a team declaration exists (read, not trusted beyond that)."""
    try:
        from bob import team
        decl = team.load()
    except Exception:  # noqa: BLE001 — a declaration that cannot be read: as before
        return False
    return decl is not None


def _regroup(fd: int, st) -> None:
    """A journal (or its directory) of root's brought to the journals' group
    when it is not — the team declared after it was made, or removed."""
    gid = _group_id()
    if st.st_uid != _JOURNAL_UID or st.st_gid == gid:
        return
    try:
        os.fchown(fd, _JOURNAL_UID, gid)
    except PermissionError:
        # v0.45.1 — measured on a real Alpine (ext4): the kernel refuses to
        # change the group of an append-only file, root's own included. A
        # journal could no longer be written once its group had to change.
        # The attribute is taken off for the change, and put back.
        if not _append_only(fd):
            raise
        _clear_append_only(fd)
        try:
            os.fchown(fd, _JOURNAL_UID, gid)
        finally:
            _set_append_only(fd)


def _owner_name(uid: int) -> str:
    from bob.annotations import _account
    return _account(uid) or f"uid {uid}"


# ---------------------------------------------------------------------------
# Reading
# ---------------------------------------------------------------------------

def parse(raw: str, start: "str | None" = None) -> Journal:
    """The journal rebuilt from its text, its chain checked line by line.
    *start*: the digest its first line must follow — the genesis by default;
    the first line's own link when the oldest archives were not read."""
    entries: "dict[str, Entry]" = {}
    order: "list[str]" = []
    journal = Journal(entries=[])
    prev = start or _GENESIS
    for number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        journal.lines += 1
        try:
            event = json.loads(line)
        except ValueError:
            event = None
        if not isinstance(event, dict) or event.get("prev") != prev:
            if journal.intact:
                journal.intact, journal.broken_at = False, number
            if not isinstance(event, dict):
                continue
        prev = _digest(_canonical(event))
        kind = event.get("kind")
        if isinstance(event.get("id"), str):
            flag = event.get("append_only")
            journal.seen.append(Line(
                number=number, kind=str(kind), id=event["id"], at=str(event.get("at", "")),
                digest=prev, body=body_digest(event), witness=str(event.get("witness", "")),
                append_only=flag if isinstance(flag, bool) else None))
        if kind == "run" and isinstance(event.get("id"), str):
            entry = Entry(
                id=event["id"], at=str(event.get("at", "")), who=event.get("by") or {},
                finding=str(event.get("finding", "")), message=str(event.get("message", "")),
                command=str(event.get("command", "")), how=str(event.get("how", "")),
                witness=str(event.get("witness", "")), lines=[event["id"]],
                action=event.get("action") if isinstance(event.get("action"), dict) else None,
                unasked=event.get("unasked") is True)
            if entry.id not in entries:
                order.append(entry.id)
            entries[entry.id] = entry
        elif kind == "result" and event.get("of") in entries:
            entry = entries[event["of"]]
            status = str(event.get("status", ""))
            entry.status = status if status in STATUSES else "failed"
            entry.rc, entry.seconds = event.get("rc"), event.get("seconds")
            entry.error, entry.ended = str(event.get("error", "")), str(event.get("at", ""))
            entry.lines.append(str(event.get("id", "")))
        elif kind == "note" and event.get("of") in entries:
            entries[event["of"]].lines.append(str(event.get("id", "")))
            entries[event["of"]].notes.append(
                Note(id=str(event.get("id", "")), at=str(event.get("at", "")),
                     who=event.get("by") or {}, text=str(event.get("text", ""))))
    journal.entries = [entries[i] for i in order]
    return journal


def load() -> Journal:
    """The journal as it stands, its archives before it; absent is empty."""
    chain = read_chain()
    if chain.raw is None:
        return Journal(entries=[], intact=False, unreadable=chain.why)
    journal = parse(chain.raw, chain.start)
    journal.files, journal.skipped, journal.deleted = chain.files, chain.skipped, chain.deleted
    if chain.foreign:
        journal.intact = False
        journal.foreign_owner = chain.foreign
    return journal


# ---------------------------------------------------------------------------
# v0.44.0 (B-050) — the ceiling, the archives, a chain over several files
# ---------------------------------------------------------------------------

def ceiling() -> int:
    """The ceiling in bytes: the one set (``bob --journals max-size``), else
    8 MiB. An unreadable setting is the default — never no ceiling."""
    try:
        from bob import journals as J
        return J.load_settings().max_size or CEILING_DEFAULT
    except Exception:  # noqa: BLE001 — a setting not read leaves the default
        return CEILING_DEFAULT


def archive_names(name: "str | None" = None, directory: "Path | None" = None) -> "list[str]":
    """The archives of journal *name*, oldest first (``<name>.0001``…).
    Raises OSError when the directory cannot be listed."""
    name = name or NAME
    found = []
    for entry in os.listdir(str(directory or DIR)):
        head, dot, number = entry.rpartition(".")
        if dot and head == name and len(number) >= _ARCHIVE_DIGITS and number.isdigit():
            found.append((int(number), entry))
    return [entry for _n, entry in sorted(found)]


@dataclass
class ChainText:
    raw: "str | None"
    why: "str | None" = None
    foreign: "str | None" = None
    files: "list[tuple[str, int]]" = field(default_factory=list)
    skipped: int = 0
    start: "str | None" = None
    #: v0.45.0 (B-050) — the deletion of the oldest archives the chain records
    #: and now starts from (its event), when there was one; else None.
    deleted: "dict | None" = None


def read_chain(name: "str | None" = None, genesis: "str | None" = None) -> ChainText:
    """Journal *name* and its archives as one text, oldest first, read back
    newest first within CHAIN_BUDGET. One file unreadable makes the whole
    unreadable, said why (a chain with a hole is not read as whole)."""
    from bob.annotations import _read_raw
    name = name or NAME
    try:
        names = archive_names(name)
    except FileNotFoundError:
        names = []
    except OSError:
        names = []                      # the active file's read says why
    order = names + [name]
    texts: "list[tuple[str, str]]" = []
    foreign, total, skipped = None, 0, 0
    for index in range(len(order) - 1, -1, -1):
        file = order[index]
        raw, why, uid = _read_raw(DIR / file, MAX_FILE)
        if raw is None:
            return ChainText(raw=None, why=why)
        if texts and total + len(raw) > CHAIN_BUDGET:
            skipped = index + 1
            break
        if raw and uid is not None and uid != _JOURNAL_UID and foreign is None:
            foreign = _owner_name(uid)
        texts.insert(0, (file, raw))
        total += len(raw)
    files, number, parts = [], 1, []
    for file, raw in texts:
        files.append((file, number))
        text = raw if not raw or raw.endswith("\n") else raw + "\n"
        number += text.count("\n")
        parts.append(text)
    start = genesis
    if skipped:
        # The oldest archives not read: the chain is checked from the first
        # line read, which is taken as it says it follows (said by the viewer).
        first = next((ln for ln in "".join(parts).splitlines() if ln.strip()), "")
        try:
            start = json.loads(first).get("prev")
        except (ValueError, AttributeError):
            start = None
    deleted = None
    if not skipped and parts:
        # v0.45.0 (B-050) — the oldest archives deleted through BOB: the first
        # line kept follows the digest the deletion recorded before it ran.
        # Anything else that removed the beginning still breaks the chain.
        lines = "".join(parts).splitlines()
        first = next((ln for ln in lines if ln.strip()), "")
        try:
            begins = json.loads(first).get("prev")
        except (ValueError, AttributeError):
            begins = None
        if begins and begins != (genesis or _GENESIS):
            for ln in lines:
                if '"archives_deleted"' not in ln:
                    continue
                try:
                    event = json.loads(ln)
                except ValueError:
                    continue
                if event.get("kind") == "archives_deleted" and event.get("start") == begins:
                    start, deleted = begins, event
    return ChainText(raw="".join(parts), foreign=foreign, files=files, skipped=skipped, start=start,
                     deleted=deleted)


def delete_archives(count: int, *, name: "str | None" = None, genesis: "str | None" = None,
                    tag: "str | None" = None, describe=None) -> dict:
    """v0.45.0 (B-050, decided with the user) — delete the *count* oldest
    archives of journal *name* (this one by default), root only. Only the
    oldest, in one run: a hole in the middle could not be told from a
    falsification. The deletion is written first, in the journal itself —
    which archives, and the digest the first line kept follows — so the chain
    then reads as starting there; then each archive loses its append-only
    attribute and is unlinked. Returns the event written."""
    if os.geteuid() != _JOURNAL_UID:
        raise FixJournalError("needs_root")
    names = archive_names(name)
    if not 1 <= count <= len(names):
        raise FixJournalError("archives_count", count=count, have=len(names))
    doomed = names[:count]
    kept = names[count] if count < len(names) else (name or NAME)
    from bob.annotations import _read_raw
    raw, why, _uid = _read_raw(DIR / kept, MAX_FILE)
    first = next((ln for ln in (raw or "").splitlines() if ln.strip()), "")
    try:
        begins = json.loads(first).get("prev")
    except (ValueError, AttributeError):
        begins = None
    if not begins:
        raise FixJournalError("archives_unlinked", file=kept)
    # The id of the last line deleted: the witness of the lines up to it, in
    # the system log's order, belongs to the deleted archives (fix_witness).
    last_raw, _why, _u = _read_raw(DIR / doomed[-1], MAX_FILE)
    last = next((ln for ln in reversed((last_raw or "").splitlines()) if ln.strip()), "")
    try:
        through = json.loads(last).get("id")
    except (ValueError, AttributeError):
        through = None
    event = {"kind": "archives_deleted", "id": secrets.token_hex(6), "archives": doomed, "start": begins,
             "through": through}
    written = _append(event, name=name, genesis=genesis, tag=tag, describe=describe)
    dfd = _open_dir()
    try:
        for archive in doomed:
            fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise FixJournalError("not_regular")
                _clear_append_only(fd)
            finally:
                os.close(fd)
            os.unlink(archive, dir_fd=dfd)
    finally:
        os.close(dfd)
    return written


def line_label(files: "list[tuple[str, int]]", number: int, t) -> str:
    """Where a chain read over *files* breaks, said for a reader: the line;
    with archives, its file and its line there; at a file's first line, that
    it does not follow the line before it — measured as root on the test Mint
    (27 November 2026): an archive deleted read only "line 1"."""
    if not files:
        return str(number)
    file, local = where(files, number)
    if local == 1:
        return t("journals.line_not_following", line=number, file=file)
    if len(files) <= 1:
        return str(number)
    return t("journals.line_in_file", line=number, file=file, local=local)


def where(files: "list[tuple[str, int]]", number: int) -> "tuple[str, int]":
    """Line *number* of a chain read over *files*: the file, and its line there."""
    current = (files[0] if files else (NAME, 1))
    for file, first in files:
        if first <= number:
            current = (file, first)
    return current[0], number - current[1] + 1


def days(journal: Journal) -> "list[tuple[str, list[Entry]]]":
    """The entries grouped by local day, the most recent day first; within a
    day, in the order they were run (decided with the user: one day, one
    line of the list)."""
    by_day: "dict[str, list[Entry]]" = {}
    for entry in journal.entries:
        try:
            day = datetime.fromisoformat(entry.at).astimezone().date().isoformat()
        except ValueError:
            day = entry.at[:10] or "?"
        by_day.setdefault(day, []).append(entry)
    return sorted(by_day.items(), key=lambda item: item[0], reverse=True)


# ---------------------------------------------------------------------------
# Writing (root only)
# ---------------------------------------------------------------------------

def _open_dir() -> int:
    """The journal's directory, created root's (0750, group adm) when absent;
    a link at its name, or a directory root does not own, is refused."""
    gid = _group_id()
    try:
        os.mkdir(str(DIR), _DIR_MODE)
        created = True
    except FileExistsError:
        created = False
    try:
        dfd = os.open(str(DIR), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise FixJournalError("link") from None
        raise
    st = os.fstat(dfd)
    if created:
        os.fchown(dfd, _JOURNAL_UID, gid)
        os.fchmod(dfd, _DIR_MODE)
    elif st.st_uid != _JOURNAL_UID:
        os.close(dfd)
        raise FixJournalError("foreign_owner", owner=_owner_name(st.st_uid))
    else:
        try:
            _regroup(dfd, st)
        except BaseException:
            os.close(dfd)
            raise
    return dfd


def _open_locked(name: "str | None" = None) -> "tuple[int, int]":
    """v0.43.0 — *name*: another journal in the same directory (the team
    journal, bob/team_journal.py), written the same way."""
    if os.geteuid() != _JOURNAL_UID:
        raise FixJournalError("needs_root")
    dfd = _open_dir()
    fd = -1
    try:
        try:
            fd = os.open(name or NAME, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                         _JOURNAL_MODE, dir_fd=dfd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise FixJournalError("link") from None
            raise
        fcntl.flock(fd, fcntl.LOCK_EX)
        st = os.fstat(fd)
        # v0.44.0 (B-050) — archived while we waited for the lock: what we
        # hold is an archive now, no longer the journal. Reopen, bounded.
        for _attempt in range(20):
            try:
                now = os.stat(name or NAME, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                now = None
            if now is not None and (now.st_ino, now.st_dev) == (st.st_ino, st.st_dev):
                break
            os.close(fd)
            fd = -1                  # not ours any more, should the next open fail
            fd = os.open(name or NAME, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC,
                         _JOURNAL_MODE, dir_fd=dfd)
            fcntl.flock(fd, fcntl.LOCK_EX)
            st = os.fstat(fd)
        else:
            raise FixJournalError("busy")
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise FixJournalError("not_regular")
        if st.st_size == 0:
            os.fchown(fd, _JOURNAL_UID, _group_id())
            os.fchmod(fd, _JOURNAL_MODE)
        elif st.st_uid != _JOURNAL_UID:
            raise FixJournalError("foreign_owner", owner=_owner_name(st.st_uid))
        else:
            _regroup(fd, st)
        return fd, dfd
    except BaseException:
        # v0.45.1 — the journal too: left open, it kept its lock, and the next
        # write of the same process waited for it without end (measured).
        if fd >= 0:
            os.close(fd)
        os.close(dfd)
        raise


def _last_digest(fd: int, genesis: "str | None" = None, dfd: "int | None" = None,
                 name: "str | None" = None) -> str:
    """The digest of the journal's last line, the genesis for an empty one —
    v0.44.0: for an empty journal that has archives, the last archive's last
    line (a journal left empty after its archive was made goes on the chain)."""
    size = os.fstat(fd).st_size
    if size == 0 and dfd is not None:
        try:
            archives = archive_names(name)
        except OSError:
            archives = []
        if archives:
            try:
                afd = os.open(archives[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
            except OSError:
                return genesis or _GENESIS
            try:
                return _last_digest(afd, genesis)
            finally:
                os.close(afd)
    if size == 0:
        return genesis or _GENESIS
    window = min(size, 1 << 20)
    data = os.pread(fd, window, size - window).decode("utf-8", errors="replace")
    lines = [ln for ln in data.splitlines() if ln.strip()]
    if not lines:
        return genesis or _GENESIS
    try:
        event = json.loads(lines[-1])
    except ValueError:
        return _digest(lines[-1].encode())
    return _digest(_canonical(event)) if isinstance(event, dict) else _digest(lines[-1].encode())


def _flags(fd: int) -> int:
    buf = bytearray(8)
    fcntl.ioctl(fd, _FS_IOC_GETFLAGS, buf, True)
    return struct.unpack_from("i", buf)[0]


def _append_only(fd: int) -> bool:
    try:
        return bool(_flags(fd) & _FS_APPEND_FL)
    except OSError:
        return False


def _set_append_only(fd: int) -> bool:
    """``chattr +a`` on the journal: the kernel then refuses to rewrite or
    truncate it, root included, until the attribute is taken off — which
    needs a deliberate act, and leaves the attribute missing for BOB to see.
    False where the file system has no such attribute (tmpfs, overlayfs) or
    BOB lacks the right to set it (CAP_LINUX_IMMUTABLE, inside a container)."""
    try:
        flags = _flags(fd)
        if not flags & _FS_APPEND_FL:
            buf = bytearray(8)
            struct.pack_into("i", buf, 0, flags | _FS_APPEND_FL)
            fcntl.ioctl(fd, _FS_IOC_SETFLAGS, buf, False)
        return bool(_flags(fd) & _FS_APPEND_FL)
    except OSError:
        return False


def _clear_append_only(fd: int) -> None:
    """``chattr -a``, for the archive to be made: the kernel refuses to link or
    rename an append-only file. Put back on the archive right after."""
    flags = _flags(fd)
    if flags & _FS_APPEND_FL:
        buf = bytearray(8)
        struct.pack_into("i", buf, 0, flags & ~_FS_APPEND_FL)
        fcntl.ioctl(fd, _FS_IOC_SETFLAGS, buf, False)


def _rotate(fd: int, dfd: int, name: str, prev: str, stamp) -> "tuple[int, dict | None]":
    """Archive the journal *fd* holds: link it under the next archive name
    (never over an existing one), write the line that says so — its last —
    put the append-only attribute back on it, and open the new journal.
    Returns the new journal's descriptor (locked) and the archive's last
    event; when the archive cannot be made, the same descriptor and None
    (the entry is then written past the ceiling: a trace is never dropped)."""
    try:
        existing = archive_names(name)
    except OSError:
        existing = []
    number = int(existing[-1].rpartition(".")[2]) + 1 if existing else 1
    archive = f"{name}.{number:0{_ARCHIVE_DIGITS}d}"
    try:
        _clear_append_only(fd)
    except OSError:
        pass                            # no such attribute here: the link says
    try:
        os.link(name, archive, src_dir_fd=dfd, dst_dir_fd=dfd, follow_symlinks=False)
    except OSError:
        _set_append_only(fd)
        return fd, None
    os.unlink(name, dir_fd=dfd)
    rotated = {"kind": "rotate", "id": secrets.token_hex(6), "archive": archive,
               "ceiling": ceiling()}
    stamp(rotated)
    rotated["append_only"] = bool(_set_append_only(fd))
    rotated["prev"] = prev
    write_all(fd, (json.dumps(rotated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                   + "\n").encode())
    os.fsync(fd)
    _set_append_only(fd)
    new = os.open(name, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  _JOURNAL_MODE, dir_fd=dfd)
    fcntl.flock(new, fcntl.LOCK_EX)
    os.fchown(new, _JOURNAL_UID, _group_id())
    os.fchmod(new, _JOURNAL_MODE)
    os.close(fd)                        # the archive's lock: a waiter reopens the journal
    return new, rotated


def append_only_now() -> "bool | None":
    """Whether the journal carries the append-only attribute now; None when
    it cannot be told (absent, unreadable, no such attribute here)."""
    try:
        fd = os.open(str(path()), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        return bool(_flags(fd) & _FS_APPEND_FL)
    except OSError:
        return None
    finally:
        os.close(fd)


def _has_witness() -> bool:
    try:
        return stat.S_ISSOCK(os.stat(_SYSLOG_SOCKET).st_mode)
    except OSError:
        return False


def _send_witness(event: dict, digest: str, tag: "str | None" = None,
                  describe=None) -> None:
    """One line in the system log for *event*: best effort, never fatal."""
    try:
        import syslog
        syslog.openlog(tag or WITNESS_TAG, syslog.LOG_PID, syslog.LOG_AUTHPRIV)
        syslog.syslog(syslog.LOG_NOTICE, (describe or witness_message)(event, digest))
        syslog.closelog()
    except Exception:  # noqa: BLE001 — a witness that cannot be written must not stop a fix
        pass


def witness_message(event: dict, digest: str) -> str:
    """The witness line for *event*: its kind, id and the digest of its
    journal line first (what the check reads back), then what a person
    reading the system log needs — who, what came of it, the command."""
    head = f"{event['kind']} id={event['id']} sha256={digest} body={body_digest(event)}"
    by = json.dumps(event.get("by", {}), sort_keys=True, separators=(",", ":"))
    if event["kind"] == "run":
        return (f"{head} by={by} finding={event.get('finding', '')} "
                f"cmd={event.get('command', '')[:500]!r}")
    if event["kind"] == "result":
        return f"{head} of={event.get('of')} status={event.get('status')} rc={event.get('rc')}"
    if event["kind"] == "rotate":
        return f"{head} archive={event.get('archive')} ceiling={event.get('ceiling')} by={by}"
    return f"{head} of={event.get('of')} by={by}"


def _append(event: dict, *, name: "str | None" = None, genesis: "str | None" = None,
            tag: "str | None" = None, describe=None) -> dict:
    """Write *event* as the journal's next line. v0.43.0 — *name*, *genesis*,
    *tag* and *describe* (the witness line) name another journal kept the same
    way; left out, this one."""
    fd, dfd = _open_locked(name)
    rotated = None

    def stamp(ev: dict) -> None:
        ev.update(v=_VERSION, at=_now(), by=_operator(), host=socket.gethostname())
        ev["witness"] = "syslog" if _has_witness() else "none"

    def encoded(ev: dict) -> bytes:
        return (json.dumps(ev, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode()

    try:
        stamp(event)
        event["append_only"] = _set_append_only(fd)
        event["prev"] = _last_digest(fd, genesis, dfd, name or NAME)
        line = encoded(event)
        size = os.fstat(fd).st_size
        # v0.44.0 (B-050) — past the ceiling, the journal is archived first.
        # Room is kept for the line that says so, which the archive receives
        # last: an archive never exceeds the ceiling, so one at 16 MiB — the
        # size BOB reads a file to — stays readable. Found after the external
        # review of the 0.44.0 changelog: measured archives of 65,736 and
        # 65,407 bytes for a 64 KiB ceiling (the rotation line on top).
        limit = ceiling()
        probe = {"kind": "rotate", "id": "0" * 12, "archive": f"{name or NAME}.{'9' * _ARCHIVE_DIGITS}",
                 "ceiling": limit}
        stamp(probe)
        probe.update(append_only=False, prev="0" * 64)
        reserve = len(encoded(probe)) + _ROTATE_SLACK
        if size and size + len(line) + reserve > limit:
            fd, rotated = _rotate(fd, dfd, name or NAME, event["prev"], stamp)
            if rotated is not None:
                event["append_only"] = _set_append_only(fd)
                event["prev"] = _digest(_canonical(rotated))
                line = encoded(event)
        write_all(fd, line)
        os.fsync(fd)
    finally:
        os.close(fd)
        os.close(dfd)
    if rotated is not None and rotated["witness"] == "syslog":
        if tag is None and describe is None:
            _send_witness(rotated, _digest(_canonical(rotated)))
        else:
            _send_witness(rotated, _digest(_canonical(rotated)), tag, describe)
    if event["witness"] == "syslog":
        if tag is None and describe is None:
            _send_witness(event, _digest(_canonical(event)))
        else:
            _send_witness(event, _digest(_canonical(event)), tag, describe)
    return event


def _operator() -> dict:
    from bob.annotations import operator
    return operator()


def check_writable(name: "str | None" = None) -> None:
    """Raise FixJournalError when the journal cannot take an entry — asked
    before the first command, so that no command runs without one."""
    fd, dfd = _open_locked(name)
    os.close(fd)
    os.close(dfd)


def start(*, finding: str, message: str, command: str, how: str,
          action: "dict | None" = None, unasked: bool = False) -> str:
    """A command about to run: its entry, written before it starts. Returns
    the entry's id, for :func:`finish`. *how* is ``shell`` (the command ran as
    written) or ``native`` (BOB's own code carried out *action*, the command
    being its written form — see bob/_sysctl_apply.py). v0.46.0 (B-065) —
    *unasked*: launched by ``--fix --apply -y``, nobody having confirmed it;
    written only when true, so an entry of an earlier version reads the same."""
    event = {
        "kind": "run", "id": secrets.token_hex(6),
        "finding": finding, "message": message[:MAX_TEXT],
        "command": command[:MAX_COMMAND], "how": how,
    }
    if action:
        event["action"] = action
    if unasked:
        event["unasked"] = True
    return _append(event)["id"]


def finish(entry_id: str, *, status: str, rc: "int | None", error: "bytes | str",
           seconds: "float | None") -> dict:
    """What came of the command *entry_id* names."""
    if isinstance(error, bytes):
        error = error.decode("utf-8", errors="replace")
    return _append({
        "kind": "result", "id": secrets.token_hex(6), "of": entry_id,
        "status": status if status in STATUSES else "failed",
        "rc": rc, "error": error.strip()[:MAX_ERROR], "seconds": seconds,
    })


def record(*, finding: str, message: str, command: str, how: str, status: str,
           rc: "int | None", error: "bytes | str", seconds: "float | None") -> str:
    """Both lines at once — for a command whose outcome is already known."""
    entry_id = start(finding=finding, message=message, command=command, how=how)
    finish(entry_id, status=status, rc=rc, error=error, seconds=seconds)
    return entry_id


def add_note(entry_id: str, text: str) -> dict:
    """A note on an entry: added, never edited or withdrawn."""
    from bob.annotations import clean_text
    text = clean_text(text)[:MAX_TEXT]
    if not text:
        raise FixJournalError("empty")
    if not any(e.id == entry_id for e in load().entries):
        raise FixJournalError("no_entry")
    return _append({"kind": "note", "id": secrets.token_hex(6), "of": entry_id, "text": text})
