"""v0.45.0 (B-052) — the team's notepads: one open to the team, one per member.

Asked by the user (23 November 2026) and designed with the user (27-28
November 2026). In ``/var/lib/bob/notepads`` (root's, 0755):

- ``equipe.md``, the team's: root's, read and written by every account of the
  team declaration (bob/team.py), each through its own ACL entry, kept up to
  date when the team changes; no other account reads it;
- ``<account>.md``, one per member: that member's, private (0600) until its
  owner or the master gives an account the right to read it, or to write it.

The rights are **POSIX ACLs**, set by BOB itself after a confirmation — an
exception, written in CONVENTIONS.md, to "accounts and sudoers said, never
executed": these are BOB's own files, and an ACL is undone as it was set. The
kernel applies them; BOB never decides who reads what.

Reading needs no root (the ACL is enough). Writing and changing rights go
through ``sudo``: the team journal, where each one is written (never the text:
who, which notepad, the size before and after), is root's. The editor, and the
rewrite of the notepad, run under **the calling account**, never root — the
kernel checks that account's right to write (decided with the user).

Measured on the real Alpine 3.24, Fedora 44 and Linux Mint 22.3 (27 November
2026): an ACL set through ``system.posix_acl_access`` is applied; ``chmod 600``
by the owner sets the mask to ``---`` and every reader loses access while their
entries stay listed (so BOB reads *effective* rights, entry and mask, and says a
reducing mask); with an ACL the mode's group bits are the mask (the owning
group is read from the ACL itself); a notepad replaced by a rename loses its ACL
and is born 0644 (0664 on Mint) — BOB rewrites in place, and says a notepad
whose ACL is gone or whose mode grew. Nothing here is secret: root reads every
notepad (the secret is B-047).
"""

from __future__ import annotations

import os
import stat
import struct
from dataclasses import dataclass, field
from pathlib import Path

from bob._atomic import write_all

#: Where the notepads live (a seam for the tests).
DIR = Path("/var/lib/bob/notepads")
TEAM = "equipe"
SUFFIX = ".md"
_MAX = 1 << 20
_XATTR = "system.posix_acl_access"
#: Who owns the directory and the team's notepad (a seam for the tests).
_ROOT_UID = 0

# The kernel's ACL format (linux/posix_acl_xattr.h): a version, then entries
# of (tag u16, perm u16, id u32), little-endian.
_VERSION = 2
_USER_OBJ, _USER, _GROUP_OBJ, _GROUP, _MASK, _OTHER = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
_UNDEFINED = 0xFFFFFFFF
R, W = 4, 2


class NotepadError(Exception):
    """Why nothing was done: *key* under ``notepads.err.``, *vars* fill it."""

    def __init__(self, key: str, **vars_: object) -> None:
        super().__init__(key)
        self.key = key
        self.vars = vars_


@dataclass
class Acl:
    """A file's access ACL: the three base classes, named users and groups, the mask."""
    user_obj: int = R | W
    group_obj: int = 0
    other: int = 0
    users: "dict[int, int]" = field(default_factory=dict)
    groups: "dict[int, int]" = field(default_factory=dict)
    mask: "int | None" = None

    def encode(self) -> bytes:
        out = [struct.pack("<I", _VERSION), struct.pack("<HHI", _USER_OBJ, self.user_obj, _UNDEFINED)]
        out += [struct.pack("<HHI", _USER, p, uid) for uid, p in sorted(self.users.items())]
        out.append(struct.pack("<HHI", _GROUP_OBJ, self.group_obj, _UNDEFINED))
        out += [struct.pack("<HHI", _GROUP, p, gid) for gid, p in sorted(self.groups.items())]
        if self.users or self.groups:
            mask = self.mask if self.mask is not None else self.needed_mask()
            out.append(struct.pack("<HHI", _MASK, mask, _UNDEFINED))
        out.append(struct.pack("<HHI", _OTHER, self.other, _UNDEFINED))
        return b"".join(out)

    def needed_mask(self) -> int:
        """The mask that cuts nothing from the named entries and the owning group."""
        m = self.group_obj
        for p in list(self.users.values()) + list(self.groups.values()):
            m |= p
        return m & (R | W | 1)


def decode(raw: bytes) -> Acl:
    if len(raw) < 4 or (len(raw) - 4) % 8 or struct.unpack("<I", raw[:4])[0] != _VERSION:
        raise ValueError("not a POSIX ACL")
    acl = Acl()
    for off in range(4, len(raw), 8):
        tag, perm, ident = struct.unpack("<HHI", raw[off:off + 8])
        if tag == _USER_OBJ:
            acl.user_obj = perm
        elif tag == _USER:
            acl.users[ident] = perm
        elif tag == _GROUP_OBJ:
            acl.group_obj = perm
        elif tag == _GROUP:
            acl.groups[ident] = perm
        elif tag == _MASK:
            acl.mask = perm
        elif tag == _OTHER:
            acl.other = perm
    return acl


def from_mode(mode: int) -> Acl:
    """The minimal ACL a file without one has: its mode's three classes."""
    return Acl(user_obj=(mode >> 6) & 7, group_obj=(mode >> 3) & 7, other=mode & 7)


def read_acl(target) -> "tuple[Acl, bool]":
    """*target*'s ACL (a path, not followed, or a descriptor) and whether it has
    one of its own; a file without one gets its mode's (measured: the group
    bits are the mask only when an ACL exists)."""
    st = os.stat(target, follow_symlinks=False) if not isinstance(target, int) else os.fstat(target)
    try:
        raw = os.getxattr(target, _XATTR, follow_symlinks=False) if not isinstance(target, int) \
            else os.getxattr(target, _XATTR)
    except OSError:
        return from_mode(st.st_mode), False
    acl = decode(raw)
    return acl, bool(acl.users or acl.groups or acl.mask is not None)


def effective(acl: Acl, uid: int, gids: "set[int]", owner: int, group: int) -> int:
    """What the kernel lets *uid* (in *gids*) do with a file of *owner*:*group*
    under *acl* — the POSIX.1e order: owner, named user (and mask), groups
    (and mask), other. Root is not asked: root reads every notepad."""
    mask = acl.mask if acl.mask is not None else 7
    if uid == owner:
        return acl.user_obj
    if uid in acl.users:
        return acl.users[uid] & mask
    matched = [acl.group_obj] if group in gids else []
    matched += [p for g, p in acl.groups.items() if g in gids]
    if matched:
        best = 0
        for p in matched:
            best |= p
        return best & mask
    return acl.other


# ---------------------------------------------------------------------------
# The notepads, as they are
# ---------------------------------------------------------------------------

@dataclass
class Notepad:
    name: str                     # "equipe" or the member's account
    path: Path
    exists: bool = False
    owner: int = -1
    group: int = -1
    mode: int = 0
    size: int = 0
    acl: Acl = field(default_factory=Acl)
    has_acl: bool = False
    #: What the reader may do, by the kernel's rules (R | W bits).
    mine: int = 0
    #: What is wrong with it, as keys under ``notepads.problem.``.
    problems: "list[str]" = field(default_factory=list)

    @property
    def is_team(self) -> bool:
        return self.name == TEAM


def path_of(name: str) -> Path:
    return DIR / (name + SUFFIX)


def _ids(name: str) -> "tuple[int, int] | None":
    import pwd
    try:
        pw = pwd.getpwnam(name)
    except KeyError:
        return None
    return pw.pw_uid, pw.pw_gid


def reader() -> "tuple[int, set[int]]":
    """Who reads: the account behind sudo or doas, else this process."""
    from bob._sandbox import _invoker_identity
    who = _invoker_identity()
    if who is not None:
        uid, gid, groups = who
        return uid, set(groups) | {gid}
    return os.getuid(), set(os.getgroups()) | {os.getgid()}


def members(decl) -> "list[str]":
    """The team's accounts: the master and every declared member."""
    return sorted({decl.master, *decl.members} - {""})


def look(name: str, decl=None, who: "tuple[int, set[int]] | None" = None) -> Notepad:
    """One notepad as it is on disk, with what the reader may do and what is wrong."""
    pad = Notepad(name=name, path=path_of(name))
    try:
        st = os.stat(pad.path, follow_symlinks=False)
    except FileNotFoundError:
        return pad
    except OSError:
        pad.problems.append("unreadable")
        return pad
    pad.exists = True
    if not stat.S_ISREG(st.st_mode):
        pad.problems.append("not_regular")
        return pad
    pad.owner, pad.group, pad.mode, pad.size = st.st_uid, st.st_gid, st.st_mode, st.st_size
    try:
        pad.acl, pad.has_acl = read_acl(str(pad.path))
    except (OSError, ValueError):
        pad.problems.append("acl_unreadable")
    uid, gids = who or reader()
    pad.mine = effective(pad.acl, uid, gids, pad.owner, pad.group) & (R | W)
    expected_owner = _ROOT_UID if pad.is_team else (_ids(name) or (-1, -1))[0]
    if pad.owner != expected_owner:
        pad.problems.append("owner")
    if pad.acl.other & (R | W):
        pad.problems.append("open_to_all")      # measured: a rename gives 0644 / 0664
    if pad.acl.mask is not None and pad.acl.mask & pad.acl.needed_mask() != pad.acl.needed_mask():
        pad.problems.append("mask")             # measured: chmod 600 cuts every reader
    if pad.is_team and decl is not None:
        if not pad.has_acl and members(decl):
            pad.problems.append("acl_gone")
        else:
            want = {u for u in (_ids(a) for a in members(decl)) if u}
            have = {uid for uid, p in pad.acl.users.items() if p & (R | W) == (R | W)}
            if {u for u, _g in want} - have:
                pad.problems.append("team_out_of_date")
    return pad


def all_pads(decl, who=None) -> "list[Notepad]":
    """The team's notepad, then each member's, as they are."""
    return [look(TEAM, decl, who)] + [look(a, decl, who) for a in members(decl)]


# ---------------------------------------------------------------------------
# What root does, after a confirmation
# ---------------------------------------------------------------------------

def team_acl(decl) -> Acl:
    """The team notepad's ACL: root's, read and written by every member."""
    acl = Acl(user_obj=R | W, group_obj=0, other=0)
    for account in members(decl):
        ids = _ids(account)
        if ids:
            acl.users[ids[0]] = R | W
    acl.mask = acl.needed_mask()
    return acl


def setfacl_command(path: Path, acl: Acl) -> str:
    """The ``setfacl`` command that sets *acl*, shown before BOB sets it."""
    import pwd

    def user(uid):
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    def perm(p):
        return ("r" if p & R else "-") + ("w" if p & W else "-") + "-"
    parts = [f"u::{perm(acl.user_obj)}"] + [f"u:{user(u)}:{perm(p)}" for u, p in sorted(acl.users.items())]
    parts += [f"g::{perm(acl.group_obj)}"]
    if acl.users or acl.groups:
        parts.append(f"m::{perm(acl.mask if acl.mask is not None else acl.needed_mask())}")
    parts.append(f"o::{perm(acl.other)}")
    return f"setfacl --set {','.join(parts)} {path}"


@dataclass
class Step:
    """One thing the setup would do, said before it is done."""
    what: str                      # "dir", "create"
    name: str = ""
    owner: str = "root"
    command: str = ""


def plan(decl) -> "list[Step]":
    """What is missing, in the order it would be made: the directory, the
    team's notepad, each member's."""
    steps: "list[Step]" = []
    if not DIR.exists():
        steps.append(Step("dir", command=f"install -d -m 0755 -o root -g root {DIR}"))
    for name in [TEAM] + members(decl):
        if path_of(name).exists() or os.path.islink(path_of(name)):
            continue
        if name == TEAM:
            acl = team_acl(decl)
            steps.append(Step("create", TEAM, "root", setfacl_command(path_of(TEAM), acl)))
        elif _ids(name):
            steps.append(Step("create", name, name,
                              f"install -m 0600 -o {name} -g {name} /dev/null {path_of(name)}"))
    return steps


def _dir_fd() -> int:
    """The notepads' directory, opened without following a link, root's."""
    fd = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    st = os.fstat(fd)
    if st.st_uid != _ROOT_UID or st.st_mode & 0o022:
        os.close(fd)
        raise NotepadError("dir_not_roots", path=str(DIR))
    return fd


def _set_and_read_back(fd: int, acl: Acl) -> None:
    """Set *acl* and read it back. Found by the tests (28 November 2026): an
    ACL left with no named entry is stored by the kernel as the mode alone —
    nothing to read back as an ACL (ENODATA): it is read back as the mode."""
    os.setxattr(fd, _XATTR, acl.encode())
    back, _has = read_acl(fd)
    if (back.users, back.user_obj, back.other) != (acl.users, acl.user_obj, acl.other):
        raise NotepadError("not_applied")


def setup(decl, t, record) -> "list[str]":
    """Make what :func:`plan` says, root only; each notepad made is read back
    and written to the team journal (*record*: kind, **data). Returns what was
    made, said."""
    if os.geteuid() != 0:
        raise NotepadError("needs_root")
    done: "list[str]" = []
    if not DIR.exists():
        DIR.mkdir(mode=0o755, parents=True)
        os.chown(DIR, 0, 0)
        os.chmod(DIR, 0o755)
        done.append(t("notepads.done.dir", path=str(DIR)))
    dfd = _dir_fd()
    try:
        for step in plan(decl):
            if step.what != "create":
                continue
            fd = os.open(step.name + SUFFIX, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                         | os.O_CLOEXEC, 0o600, dir_fd=dfd)
            try:
                if step.name == TEAM:
                    os.fchown(fd, 0, 0)
                    _set_and_read_back(fd, team_acl(decl))
                else:
                    uid, gid = _ids(step.name)
                    os.fchown(fd, uid, gid)
                    os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            record("notepad", op="create", notepad=step.name)
            done.append(t("notepads.done.create", notepad=label(step.name, t)))
    finally:
        os.close(dfd)
    return done


def sync_team(decl, t, record) -> "str | None":
    """The team notepad's ACL brought back to the team's accounts — after a
    member is added or removed. Root only; None when there is nothing to do."""
    if os.geteuid() != 0 or not path_of(TEAM).exists():
        return None
    want = team_acl(decl)
    dfd = _dir_fd()
    try:
        fd = os.open(TEAM + SUFFIX, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        have, _ = read_acl(fd)
        # The whole ACL: measured on the real Fedora (28 November 2026), a team
        # notepad opened to every account by a chmod o+r was "nothing to do"
        # when only the named entries and the mask were compared.
        if (have.users, have.groups, have.mask, have.user_obj, have.group_obj, have.other) \
                == (want.users, want.groups, want.mask, want.user_obj, want.group_obj, want.other):
            return None
        _set_and_read_back(fd, want)
    finally:
        os.close(fd)
    record("notepad", op="team_sync", notepad=TEAM, accounts=members(decl))
    return t("notepads.done.team_sync")


def set_rights(name: str, account: str, rights: int, decl, t, record) -> str:
    """Give *account* *rights* (R, W, both, or 0 to take them back) on member
    *name*'s notepad; the mask follows, so it cuts nothing. Root only."""
    if os.geteuid() != 0:
        raise NotepadError("needs_root")
    if name == TEAM:
        raise NotepadError("team_follows_team")
    ids = _ids(account)
    if ids is None:
        raise NotepadError("no_account", account=account)
    dfd = _dir_fd()
    try:
        fd = os.open(name + SUFFIX, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotepadError("not_regular", notepad=name)
        acl, _ = read_acl(fd)
        if ids[0] == st.st_uid:
            raise NotepadError("is_owner", account=account)
        if rights & (R | W):
            acl.users[ids[0]] = rights & (R | W)
        else:
            acl.users.pop(ids[0], None)
        acl.mask = acl.needed_mask() if acl.users or acl.groups else None
        acl.other = 0
        _set_and_read_back(fd, acl)
    finally:
        os.close(fd)
    record("notepad", op="rights", notepad=name, account=account,
           read=bool(rights & R), write=bool(rights & W))
    return t("notepads.done.rights", notepad=label(name, t), account=account,
             rights=rights_text(rights, t))


def repair(name: str, decl, t, record) -> str:
    """A notepad's mask brought back to what its entries give, and nothing open
    to every account — measured: an owner's ``chmod 600`` cuts every reader,
    while their entries stay listed. The team's notepad is brought back to the
    team. Root only."""
    if os.geteuid() != 0:
        raise NotepadError("needs_root")
    if name == TEAM:
        return sync_team(decl, t, record) or t("notepads.done.nothing", notepad=label(name, t))
    dfd = _dir_fd()
    try:
        fd = os.open(name + SUFFIX, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd)
    finally:
        os.close(dfd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise NotepadError("not_regular", notepad=name)
        acl, _ = read_acl(fd)
        acl.mask = acl.needed_mask() if acl.users or acl.groups else None
        acl.other = 0
        _set_and_read_back(fd, acl)
    finally:
        os.close(fd)
    record("notepad", op="repair", notepad=name)
    return t("notepads.done.repair", notepad=label(name, t))


# v0.46.0 (B-055 step 4, bloc A — decided with the user, 3 December 2026: root
# checks the perimeter itself). What the screen asks root for: each action
# behind the team's perimeter, checked where it is carried out. None: abandoned
# or refused — said, and written to the team journal by the perimeter.

def _within(action: str, t, ask, say, owner: "str | None" = None, decl=None) -> bool:
    from bob import team
    if owner is not None and team._actor() in (owner, decl.master):
        return True                    # a notepad's owner, or the master: theirs to open
    return team.gate("equipe", action, t, ask=ask, say=say)


def setup_asked(decl, t, record, *, ask=None, say=None) -> "list[str] | None":
    """:func:`setup` behind the perimeter, then its steps confirmed."""
    if not _within("notepads_setup", t, ask, say):
        return None
    steps = plan(decl)
    question = t("team_tui.notepads_confirm", count=len(steps)) + " " + " ; ".join(s.command for s in steps)
    if ask is None or not ask(question):
        return None
    return setup(decl, t, record)


def set_rights_asked(name: str, changes: "dict[str, int]", decl, t, record, *,
                     ask=None, say=None) -> "list[str] | None":
    """:func:`set_rights` for each account of *changes* — behind the perimeter,
    asked once, unless the author owns the notepad or is the master."""
    if not _within("notepad_rights", t, ask, say, owner=name, decl=decl):
        return None
    return [set_rights(name, account, rights, decl, t, record) for account, rights in changes.items()]


def repair_asked(name: str, decl, t, record, *, ask=None, say=None) -> "str | None":
    """:func:`repair` behind the same perimeter as the rights: a mask brought
    back gives its readers their rights again (0.45.1 did not check it)."""
    if not _within("notepad_rights", t, ask, say, owner=name, decl=decl):
        return None
    return repair(name, decl, t, record)


def label(name: str, t) -> str:
    return t("notepads.team") if name == TEAM else t("notepads.of", account=name)


def rights_text(rights: int, t) -> str:
    if rights & R and rights & W:
        return t("notepads.rights.rw")
    if rights & R:
        return t("notepads.rights.r")
    if rights & W:
        return t("notepads.rights.w")
    return t("notepads.rights.none")


# ---------------------------------------------------------------------------
# Reading and editing, as the calling account
# ---------------------------------------------------------------------------

def _drop(identity) -> None:
    """In a child: become the calling account (as the plugins do, 0.44.0)."""
    uid, gid, groups = identity
    # v0.55.0 (B-105) — a fork of root: never traceable by the account on the
    # way (bob/_collector.become); ids or flag not as asked → exit 97.
    from bob._collector import become
    try:
        become(uid, gid, groups)
    except OSError:
        os._exit(97)
    # sudo leaves root's HOME: the editor would write its history there.
    import pwd
    try:
        pw = pwd.getpwuid(uid)
        os.environ.update(HOME=pw.pw_dir, USER=pw.pw_name, LOGNAME=pw.pw_name)
    except KeyError:
        pass


def _as_caller(job) -> "tuple[int, bytes]":
    """Run *job* (a function returning bytes) in a child under the calling
    account when BOB is root for someone; its exit code and what it returned."""
    from bob._sandbox import _invoker_identity
    identity = _invoker_identity() if os.geteuid() == 0 else None
    if identity is None:
        try:
            return 0, job()
        except OSError as exc:
            return 1, (exc.strerror or type(exc).__name__).encode()
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover — the child, measured on the test hosts
        os.close(rfd)
        code = 0
        try:
            _drop(identity)
            out = job()
        except OSError as exc:
            code, out = 1, (exc.strerror or type(exc).__name__).encode()
        except BaseException:  # noqa: BLE001 — a child never returns into BOB
            code, out = 2, b""
        try:
            write_all(wfd, out[:_MAX])
        finally:
            os._exit(code)
    os.close(wfd)
    chunks = []
    while True:
        chunk = os.read(rfd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    os.close(rfd)
    _pid, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), b"".join(chunks)


def read_text(name: str) -> str:
    """A notepad's text, read as the calling account: the kernel decides."""
    def job():
        fd = os.open(path_of(name), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(0, "not a regular file")
            return os.read(fd, _MAX)
        finally:
            os.close(fd)
    code, out = _as_caller(job)
    if code != 0:
        raise NotepadError("cannot_read", notepad=name, reason=out.decode("utf-8", "replace"))
    return out.decode("utf-8", "replace")


def editor() -> "list[str] | None":
    """The editor: $VISUAL, $EDITOR, else nano, else vi (measured: nano is
    missing on Alpine, vi is busybox's)."""
    import shlex
    import shutil
    for var in ("VISUAL", "EDITOR"):
        value = os.environ.get(var, "").strip()
        if value:
            return shlex.split(value)
    for name in ("nano", "vi"):
        found = shutil.which(name)
        if found:
            return [found]
    return None


#: v0.46.0 (B-055 step 4) — root's own measure of a notepad when an edit
#: begins: its size, and when it was last written.
_EDITS: "dict[str, tuple[int, int]]" = {}


def edit_begin(name: str) -> int:
    """Root: the notepad's size before an edit, measured by root and kept for
    :func:`edit_done`."""
    if os.geteuid() != 0:
        raise NotepadError("needs_root")
    st = os.stat(path_of(name), follow_symlinks=False)
    _EDITS[name] = (st.st_size, st.st_mtime_ns)
    return st.st_size


def edit_done(name: str, t, record) -> str:
    """Root: an edit written to the team journal, its sizes measured by root.
    Nothing is written for a notepad whose edit did not begin here, or that
    was not written since (asked of root by the child of a split: an edit
    only the account that wrote it can claim)."""
    if os.geteuid() != 0:
        raise NotepadError("needs_root")
    begun = _EDITS.pop(name, None)
    st = os.stat(path_of(name), follow_symlinks=False)
    if begun is None or st.st_mtime_ns == begun[1]:
        return t("notepads.edit.unchanged", notepad=label(name, t))
    record("notepad", op="edit", notepad=name, before=begun[0], after=st.st_size)
    return t("notepads.done.edit", notepad=label(name, t), before=begun[0], after=st.st_size)


def edit(name: str, t, record, run_editor=None) -> str:
    """Edit a notepad: root only (the journal), the rest as the calling account.

    In a child under that account: the notepad read (the kernel checks the
    right to read), copied to a private file, the editor run on the copy, and —
    if the text changed — the notepad rewritten **in place** (``O_TRUNC``: its
    inode and ACL kept; a rename would lose them, measured). The kernel checks
    the right to write. Root then writes who, which notepad and the sizes to
    the team journal — never the text.

    v0.46.0 (B-055 step 4) — in the child of a split, the editing is already
    the calling account's; root measures and writes the journal
    (:func:`edit_begin`, :func:`edit_done`)."""
    command = editor()
    if command is None:
        raise NotepadError("no_editor")
    edit_begin(name)
    run_editor = run_editor or (lambda cmd: os.spawnvp(os.P_WAIT, cmd[0], cmd))

    def job():
        import tempfile
        path = path_of(name)
        fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(0, "not a regular file")
            text = os.read(fd, _MAX)
            with tempfile.TemporaryDirectory(prefix="bob-notepad-") as private:
                copy = os.path.join(private, name + SUFFIX)
                with open(copy, "wb") as fh:
                    fh.write(text)
                if run_editor(command + [copy]) != 0:
                    return b"editor"
                with open(copy, "rb") as fh:
                    new = fh.read(_MAX + 1)
            if len(new) > _MAX:
                return b"too_big"
            if new == text:
                return b"unchanged"
            os.lseek(fd, 0, os.SEEK_SET)
            os.ftruncate(fd, 0)
            write_all(fd, new)
            return b"written"
        finally:
            os.close(fd)

    code, out = _as_caller(job)
    if code != 0:
        raise NotepadError("cannot_write", notepad=name, reason=out.decode("utf-8", "replace"))
    outcome = out.decode()
    if outcome != "written":
        return t(f"notepads.edit.{outcome}", notepad=label(name, t))
    return edit_done(name, t, record)
