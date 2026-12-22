"""v0.47.0 (B-069) — the account's SSH keys, as ``--manage-config`` shows them.

Asked by the user (4 December 2026): in the ssh entry of ``--manage-config``,
a panel of the account's keys — each one with enough said to remember what it
is for, when it was made and by whom. This module reads; the screens are in
bob/tui/ssh_keys.py.

What is measured, and only that:

* a key's type, size, SHA256 fingerprint and comment come from its public part
  — the ``.pub`` file, or the public key an OpenSSH private key carries in
  clear (so a key without its ``.pub`` still has a fingerprint, and a ``.pub``
  that does not match its private key is said);
* whether the private key has a passphrase (its header, as the audit reads it);
* each file's owner, mode and creation date (statx), said as the *file's*
  date: a copy or a restore changes it, and an OpenSSH key carries no date;
* where the key serves on this machine: an ``IdentityFile`` of the account's
  ``~/.ssh/config`` (its ``Include`` followed), one of ssh's default names,
  loaded in the agent (``ssh-add -l``), present in the account's
  ``authorized_keys``;
* what BOB wrote when it made the key (date, account, machine, purpose), in
  the account's register ``~/.config/bob/ssh_keys.json`` — a key made
  elsewhere is said made outside BOB.

Never measured, and said so: the servers where a key is installed, and when
it was last used.

Runs as the calling account (never root): every path is under that account's
home, read with that account's rights.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

#: The register of the keys BOB made (step 3 writes it; this module reads it).
REGISTRY_NAME = "ssh_keys.json"
#: ssh_config(5), IdentityFile: the files ssh tries when none is named.
DEFAULT_NAMES = ("id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_dsa")
#: A key file is small: an RSA 16384 private key is ~12 KiB.
_CAP = 64 * 1024
_PUB_LINE = re.compile(r"^((?:sk-)?(?:ssh|ecdsa)-[A-Za-z0-9@.-]+)\s+([A-Za-z0-9+/=]+)(?:\s+(.*))?$")
_KEY_ALGO = re.compile(r"^(?:sk-)?(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521))"
                       r"(?:@openssh\.com)?$")
_MAGIC = b"openssh-key-v1\x00"
_AGENT_TIMEOUT = 5


def _home() -> Path:
    """The calling account's home (a seam: tests point it elsewhere)."""
    from bob.sysinfo import get_user_home
    return get_user_home()


@dataclass
class FileFacts:
    path: Path
    owner: str = ""
    mode: int = 0
    born: "float | None" = None
    link: str = ""          # where a symbolic link points, or ""
    readable: bool = True


@dataclass
class Key:
    name: str                              # the private file's name, or the .pub's without .pub
    private: "FileFacts | None" = None
    public: "FileFacts | None" = None
    algo: str = ""                         # ssh-ed25519, ssh-rsa, …; "" when not read
    blob: bytes = b""                      # the public key, decoded
    comment: str = ""
    passphrase: "bool | None" = None       # None: not read (or no private file)
    mismatch: bool = False                 # the .pub is not the private key's
    pem: bool = False                      # an old PEM private key: no public part inside
    certificate: "FileFacts | None" = None # its -cert.pub, when there is one (not read)
    config: "list[tuple[str, int, str]]" = field(default_factory=list)   # (file, line, Host/Match)
    #: IdentityFile lines not compared with any key: (file, line) — a token
    #: BOB does not resolve; line 0, a file of the config it could not read.
    config_unread: "list[tuple[str, int]]" = field(default_factory=list)
    agent: "bool | None" = None
    authorized: bool = False
    record: "dict | None" = None           # what BOB wrote when it made the key

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.blob) if self.blob else ""

    @property
    def kind(self) -> str:
        return kind_of(self.algo)

    @property
    def bits(self) -> "int | None":
        return bits_of(self.algo, self.blob)

    @property
    def default_name(self) -> bool:
        return self.private is not None and self.name in DEFAULT_NAMES


# ── the public part ──────────────────────────────────────────────────────────

def fingerprint(blob: bytes) -> str:
    """``SHA256:…`` as ``ssh-keygen -l -E sha256`` prints it (measured on
    Ed25519, RSA 3072 and ECDSA 384 keys, 4 December 2026)."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def kind_of(algo: str) -> str:
    a = algo.lower()
    sk = "-sk" if a.startswith("sk-") else ""
    if "ed25519" in a:
        return "ed25519" + sk
    if "ecdsa" in a:
        return "ecdsa" + sk
    if "rsa" in a:
        return "rsa"
    if "dss" in a:
        return "dsa"
    return "unknown"


def _strings(data: bytes, pos: int, count: int) -> "tuple[list[bytes], int]":
    """*count* SSH wire strings from *data* at *pos* (RFC 4251)."""
    out = []
    for _ in range(count):
        if pos + 4 > len(data):
            raise ValueError("short")
        n = int.from_bytes(data[pos:pos + 4], "big")
        if pos + 4 + n > len(data):
            raise ValueError("short")
        out.append(data[pos + 4:pos + 4 + n])
        pos += 4 + n
    return out, pos


def bits_of(algo: str, blob: bytes) -> "int | None":
    k = kind_of(algo)
    if k.startswith("ed25519"):
        return 256
    if k == "ecdsa-sk":
        return 256
    if k == "ecdsa":
        m = re.search(r"nistp(256|384|521)", algo)
        return int(m.group(1)) if m else None
    try:
        if k == "rsa":
            parts, _ = _strings(blob, 0, 3)        # type, e, n
            n = parts[2].lstrip(b"\x00")
        elif k == "dsa":
            parts, _ = _strings(blob, 0, 2)        # type, p
            n = parts[1].lstrip(b"\x00")
        else:
            return None
    except ValueError:
        return None
    return n and (len(n) - 1) * 8 + n[0].bit_length() or None


def parse_pub(line: str) -> "tuple[str, bytes, str] | None":
    """(algorithm, decoded key, comment) of a public key line, or None."""
    m = _PUB_LINE.match(line.strip())
    if not m or not _KEY_ALGO.match(m.group(1)):
        return None
    # Reported by a static scanner (PkgRadar, on 0.49.0) as "base64 decode
    # combined with exec/subprocess". A false positive, read on 6 December
    # 2026: base64 is the very form of an SSH key; decoded here
    # to check its type and fingerprint it, never executed (this module's
    # only subprocesses are ssh-add -l and, v0.50.0, ssh-add -L).
    # Kept as it is (SECURITY.md, "What static package scanners report").
    try:
        blob = base64.b64decode(m.group(2), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        (algo_in_blob,), _ = _strings(blob, 0, 1)
    except ValueError:
        return None
    if algo_in_blob.decode("ascii", "replace") != m.group(1):
        return None
    return m.group(1), blob, (m.group(3) or "").strip()


def private_public(raw: bytes) -> "tuple[bytes | None, bool | None, bool]":
    """(public key the private file carries, passphrase or not, PEM or not).

    An OpenSSH private key (``openssh-key-v1``) holds its public key and its
    cipher in clear, before the encrypted part; an old PEM key holds neither
    in a form read without decrypting, so only its passphrase is told (from
    its ``Proc-Type`` header, or PKCS#8's ``ENCRYPTED PRIVATE KEY``)."""
    text = raw.decode("ascii", "ignore")
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        body = "".join(ln for ln in text.splitlines() if ln and not ln.startswith("-----"))
        try:
            data = base64.b64decode(body)
        except (binascii.Error, ValueError):
            return None, None, False
        if not data.startswith(_MAGIC):
            return None, None, False
        try:
            (cipher, _kdf, _opts), pos = _strings(data, len(_MAGIC), 3)
            if pos + 4 > len(data) or int.from_bytes(data[pos:pos + 4], "big") < 1:
                return None, cipher != b"none", False
            (pub,), _ = _strings(data, pos + 4, 1)
        except ValueError:
            return None, None, False
        return pub, cipher != b"none", False
    if re.search(r"BEGIN (?:RSA |DSA |EC |ENCRYPTED )?PRIVATE KEY", text):
        encrypted = "Proc-Type: 4,ENCRYPTED" in text or "BEGIN ENCRYPTED PRIVATE KEY" in text
        return None, encrypted, True
    return None, None, False


# ── the files ────────────────────────────────────────────────────────────────

def _birth(path: Path) -> "float | None":
    from bob.manage_logs import _dir_birth_time
    return _dir_birth_time(path)


def _facts(path: Path) -> FileFacts:
    facts = FileFacts(path)
    try:
        if path.is_symlink():
            facts.link = os.readlink(path)
        st = path.stat()
    except OSError:
        facts.readable = False
        return facts
    import pwd
    try:
        facts.owner = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        facts.owner = str(st.st_uid)
    facts.mode = stat.S_IMODE(st.st_mode)
    facts.born = _birth(path)
    return facts


def _read_small(path: Path) -> "bytes | None":
    """A key file's bytes, or None (not a regular file, too large, refused).
    O_NONBLOCK: a FIFO named like a key is not waited on."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _CAP:
            return None
        return os.read(fd, _CAP)
    except OSError:
        return None
    finally:
        os.close(fd)


def _looks_private(raw: "bytes | None") -> bool:
    return bool(raw) and b"PRIVATE KEY-----" in raw[:200]


@dataclass
class Panel:
    keys: "list[Key]"
    folder: str          # read · absent · unreadable — an unreadable ~/.ssh is never said empty
    agent: str           # see agent_fingerprints; not_asked when the agent was not asked
    registry: str        # see read_registry


def keys(home: "Path | None" = None, agent: bool = True) -> Panel:
    """The keys in ~/.ssh, where each one serves, and how each source was read."""
    home = home or _home()
    ssh = home / ".ssh"
    try:
        names = sorted(os.listdir(ssh))
    except FileNotFoundError:
        return Panel([], "absent", "not_asked", read_registry(home)[1])
    except OSError:
        return Panel([], "unreadable", "not_asked", read_registry(home)[1])
    out = _scan(ssh, names)
    agent_state, registry_state = _where_used(home, out, agent)
    return Panel(out, "read", agent_state, registry_state)


def _scan(folder: Path, names: "list[str]") -> "list[Key]":
    """The keys among *names* (sorted) in *folder*: a private key and its
    .pub are one key; a -cert.pub belongs to its key."""
    found: "dict[str, Key]" = {}
    for name in names:
        path = folder / name
        if os.path.isdir(path):
            continue
        if name.endswith("-cert.pub"):
            found.setdefault(name[:-9], Key(name[:-9])).certificate = _facts(path)
            continue
        if name.endswith(".pub"):
            base = name[:-4]
            key = found.setdefault(base, Key(base))
            key.public = _facts(path)
            raw = _read_small(path)
            parsed = parse_pub(raw.decode("utf-8", "replace").splitlines()[0]) if raw and raw.strip() else None
            if parsed:
                pub_algo, pub_blob, key.comment = parsed
                if key.blob and key.blob != pub_blob:
                    key.mismatch = True
                else:
                    key.algo, key.blob = pub_algo, pub_blob
            continue
        raw = _read_small(path)
        if not (name + ".pub" in names or name.startswith("id_") or _looks_private(raw)):
            continue
        key = found.setdefault(name, Key(name))
        key.private = _facts(path)
        if raw is None:
            continue
        inner, key.passphrase, key.pem = private_public(raw)
        if key.pem and not key.algo:
            # The PEM header names the type; the size needs the key decoded.
            m = re.search(rb"BEGIN (RSA|DSA|EC) PRIVATE KEY", raw)
            key.algo = {b"RSA": "ssh-rsa", b"DSA": "ssh-dss", b"EC": "ecdsa"}.get(m.group(1), "") if m else ""
        if inner:
            if key.blob and key.blob != inner:
                key.mismatch = True
            key.blob = inner
            try:
                (algo,), _ = _strings(inner, 0, 1)
                key.algo = algo.decode("ascii", "replace")
            except ValueError:
                pass
    return [k for k in found.values() if k.private or k.public]


#: The host's keys: sshd's HostKey files by their default names.
HOST_DIR = Path("/etc/ssh")


def host_keys(folder: "Path | None" = None) -> "tuple[list[Key], str]":
    """The host's keys in /etc/ssh (``ssh_host_*``), read as this account
    reads them: the public parts; a private part is root's, its passphrase
    and inner key not read without root."""
    folder = folder or HOST_DIR
    try:
        names = sorted(n for n in os.listdir(folder) if n.startswith("ssh_host_"))
    except FileNotFoundError:
        return [], "absent"
    except OSError:
        return [], "unreadable"
    return _scan(folder, names), "read"


# ── where a key serves ───────────────────────────────────────────────────────

_IDENTITY = re.compile(r"^\s*identityfile(?:\s*=\s*|\s+)(.+?)\s*$", re.I)
_BLOCK = re.compile(r"^\s*(host|match)(?:\s*=\s*|\s+)(.+?)\s*$", re.I)


def _expand(value: str, home: Path) -> "str | None":
    """An IdentityFile value as a path, or None when it holds a token BOB does
    not resolve (%h, %r, ${VAR}…): such a line is not matched to a key."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if value.startswith("~/"):
        value = str(home) + value[1:]
    value = value.replace("%d", str(home)).replace("%%", "\0")
    if "%" in value or "${" in value or value.startswith("~"):
        return None
    value = value.replace("\0", "%")
    if not value.startswith("/"):
        value = str(home / ".ssh" / value)
    return os.path.normpath(value)


def config_identities(home: Path) -> "list[tuple[str, int, str, str | None]]":
    """Every IdentityFile of the account's ~/.ssh/config and the files it
    includes: (file, line number, the Host or Match it sits under, the path
    it names — None when BOB does not resolve it). A file that exists but
    is not read (refused, too large, not a regular file) is given as line 0,
    None: its lines are not compared, and that is said."""
    from bob.config_files import _ssh_includes
    ssh = home / ".ssh"
    config = ssh / "config"
    files = [config] + [p for p, _via in _ssh_includes(config, base=ssh)]
    out = []
    for path in files:
        raw = _read_small(path)
        if raw is None:
            if os.path.lexists(path):
                out.append((str(path), 0, "", None))
            continue
        block = "*"
        for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            m = _BLOCK.match(line)
            if m:
                block = f"{m.group(1).capitalize()} {m.group(2)}"
                continue
            m = _IDENTITY.match(line)
            if m:
                out.append((str(path), n, block, _expand(m.group(1), home)))
    return out


def agent_fingerprints() -> "tuple[str, set[str]]":
    """(state, fingerprints) of the agent this process can reach:
    ``listed`` · ``empty`` (ssh-add -l exits 1) · ``no_socket`` (no
    SSH_AUTH_SOCK in BOB's environment) · ``unreachable`` (exits 2, or
    anything else) · ``no_tool``. Measured 4 December 2026 (OpenSSH 9.6)."""
    import shutil
    if not os.environ.get("SSH_AUTH_SOCK"):
        return "no_socket", set()
    tool = shutil.which("ssh-add")
    if not tool:
        return "no_tool", set()
    try:
        done = subprocess.run([tool, "-l", "-E", "sha256"], capture_output=True, text=True,
                              timeout=_AGENT_TIMEOUT, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return "unreachable", set()
    if done.returncode == 1:
        return "empty", set()
    if done.returncode != 0:
        return "unreachable", set()
    return "listed", {parts[1] for parts in (ln.split() for ln in done.stdout.splitlines())
                      if len(parts) >= 2 and parts[1].startswith("SHA256:")}


def authorized_blobs(home: Path) -> "set[bytes]":
    """The keys of the account's ~/.ssh/authorized_keys (and _keys2)."""
    out = set()
    for name in ("authorized_keys", "authorized_keys2"):
        raw = _read_small(home / ".ssh" / name)
        if raw is None:
            continue
        for line in raw.decode("utf-8", "replace").splitlines():
            tokens = line.split()
            for i, tok in enumerate(tokens[:-1]):
                if _KEY_ALGO.match(tok):
                    parsed = parse_pub(f"{tok} {tokens[i + 1]}")
                    if parsed:
                        out.add(parsed[1])
                    break
    return out


def _where_used(home: Path, found: "list[Key]", agent: bool) -> "tuple[str, str]":
    identities = config_identities(home)
    state, loaded = agent_fingerprints() if agent else ("not_asked", set())
    authorized = authorized_blobs(home)
    record, registry_state = read_registry(home)
    for key in found:
        paths = {os.path.normpath(str(f.path)) for f in (key.private, key.public) if f}
        key.config = [(path, n, block) for path, n, block, named in identities if named in paths]
        key.config_unread = [(path, n) for path, n, _block, named in identities if named is None]
        key.agent = (key.fingerprint in loaded) if state in ("listed", "empty") and key.blob else None
        key.authorized = bool(key.blob) and key.blob in authorized
        key.record = record.get(key.fingerprint) if key.blob else None
    return state, registry_state


# ── BOB's register ───────────────────────────────────────────────────────────

def registry_path(home: "Path | None" = None) -> Path:
    return (home or _home()) / ".config" / "bob" / REGISTRY_NAME


def read_registry(home: "Path | None" = None) -> "tuple[dict[str, dict], str]":
    """(fingerprint → what BOB wrote, state): ``read``, ``absent``,
    ``unreadable`` or ``malformed``. An entry missing a field, or with a field
    not a string, is left out: the screen never shows a guess as BOB's word."""
    path = registry_path(home)
    raw = _read_small(path)
    if raw is None:
        return {}, "absent" if not os.path.lexists(path) else "unreadable"
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return {}, "malformed"
    entries = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(entries, dict):
        return {}, "malformed"
    out = {}
    for fp, entry in entries.items():
        if (isinstance(entry, dict) and fp.startswith("SHA256:")
                and all(isinstance(entry.get(k), str) for k in ("created", "account", "host", "usage"))):
            out[fp] = entry
    return out, "read"


# ── making a key (step 3) ────────────────────────────────────────────────────

#: What BOB offers, in this order, and ssh-keygen's arguments for each. The
#: hardware ones (-sk) only when a FIDO device is seen (fido_present).
KINDS = {"ed25519": ["-t", "ed25519"], "rsa": ["-t", "rsa", "-b", "4096"], "ecdsa": ["-t", "ecdsa"],
         "ed25519-sk": ["-t", "ed25519-sk"], "ecdsa-sk": ["-t", "ecdsa-sk"]}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_HIDRAW = Path("/sys/class/hidraw")
#: The FIDO usage page (0xF1D0) as a HID report descriptor declares it: Usage
#: Page, two bytes, little-endian — what libfido2 looks for on Linux.
_FIDO_PAGE = b"\x06\xd0\xf1"


class SshKeyError(Exception):
    """A refusal, said with its locale key under ssh_keys_ui.err."""

    def __init__(self, key: str, **vars: str) -> None:
        super().__init__(key)
        self.key, self.vars = key, vars


def fido_present() -> bool:
    """A FIDO security key is plugged in: a hidraw device whose report
    descriptor declares the FIDO usage page. Read from /sys, no device opened."""
    try:
        devices = sorted(os.listdir(_HIDRAW))
    except OSError:
        return False
    for dev in devices:
        raw = _read_small(_HIDRAW / dev / "device" / "report_descriptor")
        if raw and _FIDO_PAGE in raw:
            return True
    return False


def offered_kinds() -> "list[str]":
    return [k for k in KINDS if not k.endswith("-sk") or fido_present()]


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")[:24]


def proposed_name(kind: str, usage: str, home: Path) -> str:
    """``id_<type>[_<purpose>]``, numbered past any name already taken."""
    base = "id_" + kind.replace("-", "_") + ("_" + _slug(usage) if _slug(usage) else "")
    name, n = base, 2
    while taken(name, home):
        name, n = f"{base}_{n}", n + 1
    return name


def taken(name: str, home: Path) -> bool:
    ssh = home / ".ssh"
    return os.path.lexists(ssh / name) or os.path.lexists(ssh / (name + ".pub"))


def account_and_host() -> "tuple[str, str]":
    import pwd
    import socket
    try:
        account = pwd.getpwuid(os.geteuid()).pw_name
    except KeyError:
        account = str(os.geteuid())
    return account, socket.gethostname()


def proposed_comment(usage: str, day: str) -> str:
    account, host = account_and_host()
    who = f"{account}@{host}"
    return f"{usage.strip()} — {who} — {day}" if usage.strip() else f"{who} — {day}"


def _check_comment(comment: str) -> None:
    """One line, no control character: the comment goes into the .pub and
    every authorized_keys it reaches, and is printed on terminals."""
    if any(ord(c) < 32 or ord(c) == 127 for c in comment):
        raise SshKeyError("bad_comment")


def check_new(name: str, comment: str, home: Path) -> None:
    """Refuse what ssh-keygen should not be given: a name that is not a plain
    file name, one already taken (never overwritten), a comment on more than
    one line; and making a key in a home this process does not own (as root
    in the caller's home, the files would be root's)."""
    if not _NAME.fullmatch(name) or name.endswith(".pub"):
        raise SshKeyError("bad_name", name=name)
    if taken(name, home):
        raise SshKeyError("name_taken", name=name)
    _check_comment(comment)
    try:
        owner = os.stat(home).st_uid
    except OSError:
        raise SshKeyError("home_unreadable", path=str(home)) from None
    if owner != os.geteuid():
        raise SshKeyError("not_your_home", path=str(home))


def keygen_command(kind: str, name: str, comment: str, home: Path) -> "list[str]":
    """ssh-keygen's arguments. Never -N: a passphrase given in the arguments
    is visible to every account (ps); ssh-keygen asks for it on the terminal."""
    import shutil
    tool = shutil.which("ssh-keygen")
    if not tool:
        raise SshKeyError("no_keygen")
    return [tool, *KINDS[kind], "-C", comment, "-f", str(home / ".ssh" / name)]


def ensure_ssh_dir(home: Path) -> bool:
    """~/.ssh made (0700) when absent; True when BOB made it."""
    ssh = home / ".ssh"
    if os.path.lexists(ssh):
        return False
    try:
        ssh.mkdir(mode=0o700)
    except OSError as exc:
        raise SshKeyError("ssh_dir", path=str(ssh), error=exc.strerror or str(exc)) from None
    return True


def record_key(home: Path, key: Key, usage: str, when: "str | None" = None) -> None:
    """Write what BOB knows of a key it just made, by fingerprint: when, by
    whom, on which machine, what for. A register BOB cannot read is never
    replaced (it may hold other keys' entries): refused, and said."""
    from datetime import datetime

    from bob._atomic import atomic_write
    entries, state = read_registry(home)
    if state in ("unreadable", "malformed"):
        raise SshKeyError("registry_" + state)
    path = registry_path(home)
    raw = _read_small(path)
    data = json.loads(raw.decode("utf-8")) if raw else {}
    account, host = account_and_host()
    data.setdefault("keys", {})[key.fingerprint] = {
        "created": when or datetime.now().astimezone().isoformat(timespec="seconds"),
        "account": account, "host": host, "usage": usage.strip(),
        "file": str(key.private.path if key.private else key.public.path if key.public else ""),
    }
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=0o600)
    except OSError as exc:
        raise SshKeyError("registry_write", error=exc.strerror or str(exc)) from None


# ── managing a key (step 4) ──────────────────────────────────────────────────

#: ssh-add -t: what BOB offers, in seconds; 0 is "until the agent stops".
LIFETIMES = (3600, 8 * 3600, 0)
RETIRED = "retired"


def _tool(name: str) -> str:
    import shutil
    tool = shutil.which(name)
    if not tool:
        raise SshKeyError("no_tool", tool=name)
    return tool


def _private_path(key: Key) -> Path:
    if key.private is None:
        raise SshKeyError("no_private", name=key.name)
    return key.private.path


def comment_command(key: Key, comment: str) -> "list[str]":
    """``ssh-keygen -c``: the comment of the private key, and its .pub
    rewritten. Measured (OpenSSH 9.6, 4 December 2026): an encrypted key asks
    for its passphrase; an old PEM key is rewritten in OpenSSH's format."""
    _check_comment(comment)
    return [_tool("ssh-keygen"), "-c", "-C", comment, "-f", str(_private_path(key))]


def passphrase_command(key: Key) -> "list[str]":
    """``ssh-keygen -p``: asks the current passphrase, if any, then the new
    one, on the terminal. Measured: with no terminal it saved the key with an
    empty one — BOB runs it on the terminal only, then reads the key again."""
    return [_tool("ssh-keygen"), "-p", "-f", str(_private_path(key))]


def agent_command(key: Key, lifetime: "int | None") -> "list[str]":
    """``ssh-add -t`` (load, for *lifetime* seconds; 0: until the agent
    stops) or ``ssh-add -d`` (unload, lifetime None)."""
    tool = _tool("ssh-add")
    if lifetime is None:
        return [tool, "-d", str(_private_path(key) if key.private else key.public.path)]
    return [tool, *(["-t", str(lifetime)] if lifetime else []), str(_private_path(key))]


def retire(home: Path, key: Key, day: str) -> Path:
    """Move the key's files (private, .pub, -cert.pub) into
    ~/.ssh/retired/<day>/, never deleted, never over a file already there.
    Returns the folder. The register's entry says when and where."""
    target = home / ".ssh" / RETIRED / day
    files = [f.path for f in (key.private, key.public, key.certificate) if f]
    if not files:
        raise SshKeyError("nothing_to_retire", name=key.name)
    clash = [p.name for p in files if os.path.lexists(target / p.name)]
    if clash:
        raise SshKeyError("retired_taken", path=str(target / clash[0]))
    try:
        target.parent.mkdir(mode=0o700, exist_ok=True)
        target.mkdir(mode=0o700, exist_ok=True)
        for path in files:
            os.rename(path, target / path.name)
    except OSError as exc:
        raise SshKeyError("retire_failed", error=exc.strerror or str(exc)) from None
    if key.record is not None:
        try:
            _mark_retired(home, key, str(target))
        except SshKeyError:
            pass        # the move is done; the register's state is said on the sheet
    return target


def delete(home: Path, key: Key, *, copy: bool = True) -> "list[Path]":
    """Delete the key's files (private, .pub, -cert.pub) from ~/.ssh — a
    restorable copy of each (private, .pub and -cert.pub) kept first in
    ~/.ssh/retired/<day>/ (the person's choice) unless *copy* is False. Each
    name is unlinked through a descriptor of its folder, never following a
    symlink for the leaf. Returns the copies kept. v0.58.0 (user, 21 December
    2026)."""
    files = [f.path for f in (key.private, key.public, key.certificate) if f]
    if not files:
        raise SshKeyError("nothing_to_delete", name=key.name)
    kept = safety_copy(home, key, "delete") if copy else []
    try:
        for path in files:
            dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                os.unlink(path.name, dir_fd=dfd)
            finally:
                os.close(dfd)
    except OSError as exc:
        raise SshKeyError("delete_failed", error=exc.strerror or str(exc)) from None
    if key.record is not None:
        try:
            _forget(home, key)
        except SshKeyError:
            pass        # the files are gone; a stale register entry names no file
    return kept


def _forget(home: Path, key: Key) -> None:
    """Drop the key's entry from the register once its files are deleted."""
    from bob._atomic import atomic_write
    entries, state = read_registry(home)
    if state != "read" or key.fingerprint not in entries:
        return
    path = registry_path(home)
    data = json.loads((_read_small(path) or b"{}").decode("utf-8"))
    data.get("keys", {}).pop(key.fingerprint, None)
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def safety_copy(home: Path, key: Key, op: str) -> "list[Path]":
    """The key's private file and .pub copied into ~/.ssh/retired/<day>/ as
    ``<name>.before-<op>-<HHMMSS>`` (0600, never over a file) before
    ssh-keygen rewrites them in place. v0.47.0 (external review). When deleting
    (``op == "delete"``) the -cert.pub is copied too, since delete unlinks it
    as well — ssh-keygen -c/-p never touch it, so the rewrite paths do not copy
    it. v0.58.0 (F-DEL-3)."""
    from datetime import datetime
    now = datetime.now()
    folder = home / ".ssh" / RETIRED / now.date().isoformat()
    done: "list[Path]" = []
    sources = (key.private, key.public, key.certificate) if op == "delete" else (key.private, key.public)
    try:
        folder.parent.mkdir(mode=0o700, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
        for f in sources:
            if f is None:
                continue
            raw = _read_small(f.path)
            if raw is None:
                raise OSError(0, f"{f.path.name} not read")
            target = folder / f"{f.path.name}.before-{op}-{now:%H%M%S}"
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            done.append(target)
            with os.fdopen(fd, "wb") as fh:
                fh.write(raw)
    except OSError as exc:
        for p in done:
            try:
                os.unlink(p)
            except OSError:
                pass
        raise SshKeyError("copy_failed", error=exc.strerror or str(exc)) from None
    return done


def drop_copies(key: Key, after: "Key | None", copies: "list[Path]") -> bool:
    """The copies removed when they are no longer needed: the private file
    read again holds the key it held (its public part, in clear in OpenSSH's
    format), or the files are unchanged. False: kept."""
    inner = None
    if after is not None and after.private is not None:
        raw = _read_small(after.private.path)
        inner = private_public(raw)[0] if raw else None
    same_key = key.fingerprint is not None and inner is not None and fingerprint(inner) == key.fingerprint
    if not same_key:
        originals = [f.path for f in (key.private, key.public) if f]
        if len(originals) != len(copies) or any(_read_small(o) != _read_small(c)
                                                 for o, c in zip(originals, copies, strict=True)):
            return False
    for p in copies:
        try:
            os.unlink(p)
        except OSError:
            return False
    return True


def _mark_retired(home: Path, key: Key, where: str) -> None:
    from datetime import datetime

    from bob._atomic import atomic_write
    entries, state = read_registry(home)
    if state != "read" or key.fingerprint not in entries:
        return
    path = registry_path(home)
    data = json.loads((_read_small(path) or b"{}").decode("utf-8"))
    data["keys"][key.fingerprint].update(retired=datetime.now().astimezone().isoformat(timespec="seconds"),
                                         retired_to=where)
    atomic_write(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n", mode=0o600)


# ── the keys allowed into this account (step 5) ──────────────────────────────

@dataclass
class Allowed:
    line: int                     # its line number in the file
    raw: str
    options: "list[str]"          # from="…", command="…", restrict, …
    algo: str = ""
    blob: bytes = b""
    comment: str = ""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.blob) if self.blob else ""


def _first_token(line: str) -> "tuple[str, str]":
    """The first word of *line* and the rest; a double-quoted part (an
    option's value) may hold spaces (sshd(8), AUTHORIZED_KEYS FILE FORMAT)."""
    quoted, i = False, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and quoted and i + 1 < len(line):
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        elif c in " \t" and not quoted:
            break
        i += 1
    return line[:i], line[i:].lstrip()


def _split_options(text: str) -> "list[str]":
    out, quoted, cur, i = [], False, "", 0
    while i < len(text):
        c = text[i]
        if c == "\\" and quoted and i + 1 < len(text):
            cur += text[i:i + 2]
            i += 2
            continue
        if c == '"':
            quoted = not quoted
        if c == "," and not quoted:
            out.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    return out + ([cur] if cur else [])


def parse_allowed(line: str, number: int = 0) -> "Allowed | None":
    """One line of authorized_keys, or None for a blank line or a comment.
    A line that is not a key ssh reads is kept, its blob empty: it is shown,
    never dropped from the file."""
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    first, rest = _first_token(text)
    options: "list[str]" = []
    if not _KEY_ALGO.match(first):
        options, text = _split_options(first), rest
    parsed = parse_pub(text)
    if parsed is None:
        return Allowed(number, line, options)
    return Allowed(number, line, options, *parsed)


def allowed(home: "Path | None" = None) -> "tuple[list[Allowed], str]":
    """The lines of ~/.ssh/authorized_keys and how the file was read:
    ``read``, ``absent``, ``unreadable``."""
    path = (home or _home()) / ".ssh" / "authorized_keys"
    raw = _read_small(path)
    if raw is None:
        return [], "absent" if not os.path.lexists(path) else "unreadable"
    out = []
    for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
        entry = parse_allowed(line, n)
        if entry:
            out.append(entry)
    return out, "read"


def added_text(current: bytes, line: str) -> bytes:
    """*current* with *line* added at the end: a key ssh reads, not already
    there (the same key twice is refused, whatever its options)."""
    entry = parse_allowed(line)
    if entry is None or not entry.blob:
        raise SshKeyError("not_a_key")
    for n, old in enumerate(current.decode("utf-8", "replace").splitlines(), 1):
        there = parse_allowed(old, n)
        if there and there.blob == entry.blob:
            raise SshKeyError("already_allowed", line=str(n))
    head = current if not current or current.endswith(b"\n") else current + b"\n"
    return head + line.strip().encode("utf-8") + b"\n"


def removed_text(current: bytes, number: int, blob: bytes) -> bytes:
    """*current* without its line *number* — refused unless that line still
    holds the key shown (the file may have moved under the screen)."""
    lines = current.decode("utf-8", "replace").splitlines(keepends=True)
    if not 1 <= number <= len(lines):
        raise SshKeyError("line_moved")
    there = parse_allowed(lines[number - 1], number)
    if there is None or there.blob != blob:
        raise SshKeyError("line_moved")
    return "".join(lines[:number - 1] + lines[number:]).encode("utf-8")


# --------------------------------------------------------------------------
# v0.50.0 — the keys BOB can offer to allow (asked by the user, 11 December 2026)
# --------------------------------------------------------------------------

@dataclass
class Offer:
    """A public key BOB can write into an authorized_keys: one of the
    account's ~/.ssh (*name*), one the agent holds, or both."""
    algo: str
    blob: bytes
    comment: str
    name: str = ""                 # its name in ~/.ssh; "" when only the agent holds it
    in_agent: bool = False
    allowed: bool = False          # already in the file the offer is for

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.blob)

    @property
    def line(self) -> str:
        """The line written: the key as ssh-keygen and ssh-add -L print it."""
        text = f"{self.algo} {base64.b64encode(self.blob).decode()}"
        return f"{text} {self.comment}" if self.comment else text


def agent_public_keys() -> "tuple[str, list[tuple[str, bytes, str]]]":
    """(state, keys) of the agent this process can reach, read with
    ``ssh-add -L``: the states of :func:`agent_fingerprints`. Measured on
    OpenSSH 9.6 (11 December 2026): an empty agent prints "The agent has no
    identities." and exits 1; a socket that answers nothing exits 2; each key
    is one line, ``type base64 comment``, the comment the file's or its path."""
    import shutil
    if not os.environ.get("SSH_AUTH_SOCK"):
        return "no_socket", []
    tool = shutil.which("ssh-add")
    if not tool:
        return "no_tool", []
    try:
        done = subprocess.run([tool, "-L"], capture_output=True, text=True,
                              timeout=_AGENT_TIMEOUT, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return "unreachable", []
    if done.returncode == 1:
        return "empty", []
    if done.returncode != 0:
        return "unreachable", []
    return "listed", [p for p in (parse_pub(ln) for ln in done.stdout.splitlines() if ln.strip()) if p]


def offers(home: "Path | None" = None, allowed_blobs: "set[bytes] | None" = None) -> "tuple[list[Offer], str]":
    """The keys this account can allow — its ~/.ssh keys with a public part
    read, then the agent's not among them — and the agent's state. A key
    whose .pub is not its private key's is left out (which one would be
    allowed is not known)."""
    home = home or _home()
    allowed_blobs = allowed_blobs or set()
    out: "list[Offer]" = []
    seen: "dict[bytes, Offer]" = {}
    for k in keys(home, agent=False).keys:
        if not k.blob or k.mismatch or k.blob in seen:
            continue
        seen[k.blob] = Offer(k.algo, k.blob, k.comment, name=k.name, allowed=k.blob in allowed_blobs)
        out.append(seen[k.blob])
    state, held = agent_public_keys()
    for algo, blob, comment in held:
        if blob in seen:
            seen[blob].in_agent = True
            continue
        seen[blob] = Offer(algo, blob, comment, in_agent=True, allowed=blob in allowed_blobs)
        out.append(seen[blob])
    return out, state


def added_lines(current: bytes, lines: "list[str]") -> bytes:
    """*current* with each of *lines* added (:func:`added_text`, one after
    the other: a key twice in the choice is refused as already allowed)."""
    for line in lines:
        current = added_text(current, line)
    return current


# --------------------------------------------------------------------------
# v0.48.0 (B-071) — before "keys only": every account's count of keys
# --------------------------------------------------------------------------

#: Shells that refuse a login (an account with one cannot log in by SSH).
_NO_LOGIN = ("nologin", "false", "sync", "shutdown", "halt")
#: sshd's default AuthorizedKeysFile (sshd_config(5)).
_AUTHORIZED_DEFAULT = (".ssh/authorized_keys", ".ssh/authorized_keys2")


def _login_accounts() -> "list[tuple[str, str, int]]":
    """(name, home, uid) of the accounts whose shell lets them log in (a seam:
    the tests never read the host's accounts)."""
    import pwd
    out = []
    for e in pwd.getpwall():
        shell = os.path.basename(e.pw_shell or "")
        if shell and shell not in _NO_LOGIN:
            out.append((e.pw_name, e.pw_dir, e.pw_uid))
    return out


def _authorized_files() -> "list[str]":
    """sshd's AuthorizedKeysFile as it applies (``sshd -T``), else its
    default."""
    from bob import config_files as C
    from bob import ssh_knowledge as K
    m = K.applied_host() if C.main_path("ssh") is not None else None
    got = m.values.get("authorizedkeysfile") if m is not None and m.ok else None
    return list(got) if got else list(_AUTHORIZED_DEFAULT)


def allowed_counts() -> "dict[str, int | None]":
    """Per account that may log in: how many key lines its authorized_keys
    files hold (None: one exists and could not be read). Counts only — no
    key, no option leaves this function. Root reads them all; as an account,
    the others' are None."""
    patterns = _authorized_files()
    out: "dict[str, int | None]" = {}
    for name, home, uid in _login_accounts():
        count: "int | None" = 0
        for pattern in patterns:
            if pattern.lower() == "none":
                continue
            p = pattern.replace("%%", "\0").replace("%h", home).replace("%u", name).replace("%U", str(uid))
            p = p.replace("\0", "%")
            path = Path(p) if p.startswith("/") else Path(home) / p
            if not os.path.lexists(path):
                continue
            raw = _read_small(path)
            if raw is None:
                count = None
                break
            for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                a = parse_allowed(line, n)
                if a is not None and a.blob:
                    count += 1
        out[name] = count
    return out
