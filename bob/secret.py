"""v0.50.0 (B-047) — the team's secret notepad: a front to ``pass``.

Asked by the user (23 November 2026), designed with the user (29 November
and 6 December 2026), decided on 11 December 2026 after a measure. BOB never
encrypts anything itself and captures none of pass's output: ``pass`` (and
gpg) run on the person's own terminal, under the person's own account and
key.

- One store for the team, ``/var/lib/bob/secret`` (root's, 0770), opened by
  POSIX ACLs to the accounts holding the attribute ``secret`` — set by root
  after a confirmation, as the notepads' (bob/notepads.py), recursively: an
  entry made before a member came is opened to them too.
- Each account declares its own key (``--team key FINGERPRINT``, in the team
  declaration). The entries are encrypted for the holders that declared one;
  a holder without a key cannot decrypt them (said); the store's ACL still
  lets them see the entries' names and their encrypted files.
- The public keys live in a keyring inside the store (``.bob-keys.kbx``, each
  holder adds their own); every ``pass`` gets ``--keyring`` and
  ``--trust-model always`` — measured: gpg in batch mode refuses a key it does
  not trust ("Unusable public key"), and pass says only "Password encryption
  aborted". A recipient is pinned by its full fingerprint: a key swapped in
  the keyring cannot take its place.
- The recipients file (``.gpg-id``) is signed by a master
  (``PASSWORD_STORE_SIGNING_KEY`` on every call, decided with the user) —
  measured: a member could swap it (the folder is theirs to write) and every
  later edit would be encrypted for them alone; signed, a swapped, re-signed
  or planted ``.gpg-id`` is refused by pass itself. Only a master
  re-encrypts, then.
- The editor is set from a measure (Mint 22.3, 11 December 2026): vim keeps
  the text in ``~/.viminfo``, nano (``historylog`` on in Mint's
  /etc/nanorc) what was searched in ``search_history``; ``vim -i NONE -n``
  and ``nano -I`` leave nothing outside /dev/shm. Any other editor is
  refused, the reason said (decided with the user).
- pass writes the clear text in /dev/shm; without it, in /tmp — on disk, and
  without a terminal, unasked (measured). BOB refuses to edit then.

Limits, said on the screen: root can read an entry while it is open; a
member taken out keeps what they read (and any copy made before); the
entries' names are not encrypted; gpg-agent keeps a passphrase for a while.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
from dataclasses import dataclass, field
from pathlib import Path

#: The store (a seam for the tests).
DIR = Path("/var/lib/bob/secret")
KEYRING = ".bob-keys.kbx"
GPG_ID = ".gpg-id"
SHM = Path("/dev/shm")
#: Entries read at most (a store is a team's secrets, not a database).
MAX_ENTRIES = 500
_ROOT_UID = 0
_ENTRY_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._@+-]*(/[A-Za-z0-9_][A-Za-z0-9._@+-]*)*")
#: The editors measured, by their real name (``readlink -f``), and the words
#: that keep them from writing the text outside /dev/shm.
EDITORS = {"vim": ("-i", "NONE", "-n"), "vim.basic": ("-i", "NONE", "-n"), "nano": ("-I",)}
ACTIONS = ("show", "edit", "new", "delete", "reencrypt", "key")


class SecretError(Exception):
    """Why nothing was done: *key* under ``secret.err.``, *vars* fill it."""

    def __init__(self, key: str, **vars_: object) -> None:
        super().__init__(key)
        self.key = key
        self.vars = vars_


# ---------------------------------------------------------------------------
# Who
# ---------------------------------------------------------------------------

def holders(decl) -> "list[str]":
    """The accounts holding ``secret``: every master, and the members given it."""
    from bob import team
    return sorted(set(team.masters(decl)) | {a for a, attrs in decl.members.items() if team.SECRET in attrs})


def recipients(decl) -> "dict[str, str]":
    """Each holder that declared a key: account → fingerprint."""
    return {a: decl.keys[a] for a in holders(decl) if a in decl.keys}


def without_key(decl) -> "list[str]":
    return [a for a in holders(decl) if a not in decl.keys]


def signers(decl) -> "list[str]":
    """The masters' fingerprints: the keys that sign the recipients."""
    from bob import team
    return [decl.keys[m] for m in team.masters(decl) if m in decl.keys]


def valid_entry(name: str) -> bool:
    """A name pass takes and no tool reads as an option or a path out of the
    store: letters, digits, ``._@+-``, folders by ``/``, never ``..``."""
    return isinstance(name, str) and 0 < len(name) <= 200 and _ENTRY_RE.fullmatch(name) is not None \
        and ".." not in name.split("/")


# ---------------------------------------------------------------------------
# The tools
# ---------------------------------------------------------------------------

def tool() -> "str | None":
    return shutil.which("pass")


def shm_ok() -> bool:
    """Whether pass can keep the clear text in memory (/dev/shm)."""
    try:
        return SHM.is_dir() and os.access(SHM, os.W_OK | os.X_OK)
    except OSError:
        return False


def editor() -> "tuple[str, list[str] | None]":
    """The person's editor (VISUAL, EDITOR, then the system's ``editor``) and
    the command BOB runs it with; None when it was not measured."""
    chosen = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "editor"
    words = chosen.split()
    found = shutil.which(words[0]) if words else None
    if not found:
        return chosen, None
    # v0.50.0 (the user, 11 December 2026) — the program itself is run and
    # shown: "/usr/bin/editor -I" named nano through Debian's alternatives.
    path = os.path.realpath(found)
    real = os.path.basename(path)
    extra = EDITORS.get(real)
    return real, ([path, *extra] if extra is not None else None)


def env(decl, edit_with: "list[str] | None" = None, tty: "str | None" = None) -> "dict[str, str]":
    """What every pass call gets on top of the person's environment."""
    out = {
        "PASSWORD_STORE_DIR": str(DIR),
        "PASSWORD_STORE_GPG_OPTS": f"--keyring {DIR / KEYRING} --trust-model always",
        "PASSWORD_STORE_SIGNING_KEY": " ".join(signers(decl)),
    }
    if edit_with:
        out["EDITOR"] = " ".join(edit_with)
    if tty:
        out["GPG_TTY"] = tty
    return out


def argv(action: str, decl, entry: str = "") -> "list[str]":
    """The pass command of *action* (``show``, ``edit``, ``new``, ``delete``,
    ``reencrypt``)."""
    if action in ("show", "edit", "new", "delete") and not valid_entry(entry):
        raise SecretError("bad_entry", entry=entry)
    if action == "show":
        return ["pass", "show", entry]
    if action in ("edit", "new"):
        return ["pass", "edit", entry]
    if action == "delete":
        return ["pass", "rm", "-f", entry]
    if action == "reencrypt":
        fprs = list(recipients(decl).values())
        if not fprs:
            raise SecretError("no_recipient")
        return ["pass", "init", *fprs]
    raise SecretError("bad_action", action=action)


# ---------------------------------------------------------------------------
# What the store holds, read as the person (nothing decrypted)
# ---------------------------------------------------------------------------

def pkesk_keyids(data: bytes) -> "list[str] | None":
    """The key IDs an OpenPGP message is encrypted for, from its first
    packets (public-key encrypted session keys, version 3) — read without
    gpg, which would try to decrypt and ask the passphrase. None when the
    message does not start as one."""
    ids: "list[str]" = []
    i = 0
    while i < len(data):
        b = data[i]
        if not b & 0x80:
            return None
        if b & 0x40:                                   # new format
            tag = b & 0x3F
            if i + 1 >= len(data):
                return None
            l0 = data[i + 1]
            if l0 < 192:
                length, head = l0, 2
            elif l0 < 224:
                if i + 2 >= len(data):
                    return None
                length, head = ((l0 - 192) << 8) + data[i + 2] + 192, 3
            elif l0 == 255:
                if i + 5 >= len(data):
                    return None
                length, head = int.from_bytes(data[i + 2:i + 6], "big"), 6
            else:
                return ids or None                     # partial body: past the session keys
        else:                                          # old format
            tag, kind = (b >> 2) & 0x0F, b & 0x03
            if kind == 3:
                return ids or None
            n = (1, 2, 4)[kind]
            if i + n >= len(data):
                return None
            length, head = int.from_bytes(data[i + 1:i + 1 + n], "big"), 1 + n
        if tag != 1:
            return ids or None
        body = data[i + head:i + head + length]
        if len(body) < 10:
            return None
        ids.append(body[1:9].hex().upper() if body[0] == 3 else "?")
        i += head + length
    return ids or None


def key_ids(run=None) -> "dict[str, set[str]]":
    """The keyring's keys: primary fingerprint → the key IDs that encrypt
    (primary or subkeys marked ``e``), from ``gpg --with-colons``."""
    import subprocess
    run = run or subprocess.run
    try:
        done = run(["gpg", "--batch", "--with-colons", "--no-default-keyring", "--keyring",
                    str(DIR / KEYRING), "--list-keys"], capture_output=True, timeout=20, check=False)
    except (OSError, subprocess.SubprocessError):
        return {}
    out: "dict[str, set[str]]" = {}
    primary, pending = "", None
    for line in done.stdout.decode("utf-8", "replace").splitlines():
        f = line.split(":")
        if f[0] in ("pub", "sub"):
            pending = (f[0], f[4].upper() if len(f) > 4 else "", "e" in (f[11] if len(f) > 11 else ""))
        elif f[0] == "fpr" and pending:
            kind, keyid, encrypts = pending
            pending = None
            if kind == "pub":
                primary = f[9].upper()
                out[primary] = set()
            if encrypts and primary:
                out[primary].add(keyid)
    return out


@dataclass
class Entry:
    name: str
    keyids: "list[str] | None"         # None: not readable, or not an encrypted message


@dataclass
class Store:
    exists: bool = False
    readable: bool = False
    gpg_id: "list[str]" = field(default_factory=list)
    signed: bool = False
    entries: "list[Entry]" = field(default_factory=list)
    more: bool = False                 # past MAX_ENTRIES


def look() -> Store:
    """The store as this account reads it: the recipients file, whether a
    signature sits beside it, the entries and who each is encrypted for."""
    st = Store()
    try:
        st.exists = DIR.is_dir()
    except OSError:
        return st
    if not st.exists:
        return st
    try:
        names = os.listdir(DIR)
    except OSError:
        return st
    st.readable = True
    if GPG_ID in names:
        try:
            st.gpg_id = [w.upper() for w in (DIR / GPG_ID).read_text(encoding="utf-8").split()]
        except (OSError, UnicodeDecodeError):
            st.gpg_id = []
    st.signed = GPG_ID + ".sig" in names
    for root, dirs, files in os.walk(DIR):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for fname in sorted(files):
            if not fname.endswith(".gpg") or fname.startswith("."):
                continue
            if len(st.entries) >= MAX_ENTRIES:
                st.more = True
                return st
            path = Path(root) / fname
            name = str(path.relative_to(DIR))[:-4]
            try:
                with open(path, "rb", opener=lambda p, fl: os.open(p, fl | os.O_NOFOLLOW)) as fh:
                    head = fh.read(8192)
                ids = pkesk_keyids(head)
            except OSError:
                ids = None
            st.entries.append(Entry(name, ids))
    return st


def for_whom(entry: Entry, decl, keys: "dict[str, set[str]]") -> "tuple[list[str], list[str], bool]":
    """(the recipients it is encrypted for, those it misses, whether a key no
    recipient owns reads it too)."""
    if entry.keyids is None:
        return [], list(recipients(decl)), False
    have = set(entry.keyids)
    owners: "list[str]" = []
    missing: "list[str]" = []
    known: "set[str]" = set()
    for account, fpr in recipients(decl).items():
        ids = keys.get(fpr, set())
        known |= ids
        (owners if ids & have else missing).append(account)
    return owners, missing, bool(have - known)


# ---------------------------------------------------------------------------
# What root does, after a confirmation
# ---------------------------------------------------------------------------

def _ids(account: str) -> "int | None":
    import pwd
    try:
        return pwd.getpwnam(account).pw_uid
    except KeyError:
        return None


def acls(decl) -> "tuple[object, object]":
    """The ACL of every file (rw for each holder) and of every folder (rwx,
    and the same as default for what is made in it)."""
    from bob import notepads as N
    uids = [u for u in (_ids(a) for a in holders(decl)) if u is not None]
    f = N.Acl(user_obj=N.R | N.W, group_obj=0, other=0, users={u: N.R | N.W for u in uids})
    d = N.Acl(user_obj=7, group_obj=0, other=0, users={u: 7 for u in uids})
    f.mask, d.mask = f.needed_mask(), d.needed_mask()
    return f, d


_DEFAULT = "system.posix_acl_default"


def sync(decl, t, record) -> "str | None":
    """Make the store (absent) and open it, and everything in it, to the
    holders as they are now; root only. Nothing followed through a link;
    what is neither a file nor a folder is left. Returns what was done."""
    from bob import notepads as N
    if os.geteuid() != 0:
        raise SecretError("needs_root")
    made = False
    if not DIR.exists():
        DIR.mkdir(mode=0o770, parents=True)
        os.chown(DIR, _ROOT_UID, 0)
        made = True
    fd = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != _ROOT_UID or st.st_mode & 0o007:
            raise SecretError("dir_not_roots", path=str(DIR))
        file_acl, dir_acl = acls(decl)
        count = _apply(fd, file_acl, dir_acl, N)
    finally:
        os.close(fd)
    record("secret", action="sync", entry="", rc=0, accounts=holders(decl), objects=count)
    return t("secret.done.made" if made else "secret.done.synced", count=count, accounts=", ".join(holders(decl)),
             path=str(DIR))


def sync_served(*, t, say=None) -> str:
    """Served (a dialog) — :func:`sync` for a master, the declaration read by
    root itself; the refusal written to the team journal for anyone else."""
    from bob import team
    decl = team.load()
    if decl is None:
        raise SecretError("no_team")
    team._as_master(decl, "secret_sync", t, say=say)
    return sync(decl, t, lambda kind, **data: team._record(t, kind, say=say, **data)) or ""


def _apply(dfd: int, file_acl, dir_acl, N) -> int:
    """Set the folder *dfd*'s ACL and default ACL, then its contents', depth first."""
    os.setxattr(dfd, N._XATTR, dir_acl.encode())
    os.setxattr(dfd, _DEFAULT, dir_acl.encode())
    count = 1
    for name in sorted(os.listdir(dfd)):
        try:
            cfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dfd)
        except OSError:
            continue                                   # a link, a socket: left
        try:
            mode = os.fstat(cfd).st_mode
            if stat.S_ISDIR(mode):
                count += _apply(cfd, file_acl, dir_acl, N)
            elif stat.S_ISREG(mode):
                os.setxattr(cfd, N._XATTR, file_acl.encode())
                count += 1
        finally:
            os.close(cfd)
    return count


def ran(action: str, entry: str, code: int, *, t, say=None) -> bool:
    """Served (a dialog) — what a screen ran through pass, written to the team
    journal: the action, the entry's name, the code as the screen reports
    it; never a secret (BOB reads none). Root runs nothing here."""
    from bob import team
    if action not in ACTIONS or type(code) is not int or not (entry == "" or valid_entry(entry)):
        raise ValueError("not an action BOB runs")
    team._record(t, "secret", say=say, action=action, entry=entry, rc=code)
    return True
