"""v0.51.0 — what each CUPS directive does, beside what the files say, and
its assisted edit.

Asked by the user (12 December 2026): CUPS in ``bob --manage-config``, the
model of SSH, Samba, Bash and APT; the directives decided with the user the
same day: Listen, Port, Browsing, BrowseLocalProtocols, DefaultShared,
WebInterface, DefaultAuthType, DefaultEncryption, LogLevel, MaxLogSize
(cupsd.conf) and SystemGroup (cups-files.conf). The ``<Location>`` and
``<Policy>`` blocks are edited freely (e), checked by ``cupsd -t``.

Two halves, never mixed on the screen:

* **the documentation** — cupsd.conf(5), cups-files.conf(5): the texts in
  the locales (``cups_kb.<key>.what``, ``.why``, ``.danger``), the rest in
  bob/data/cups_settings.json;
* **what the files say**, read as cupsd reads them: the directives of the
  top level only (one inside a ``<Location>`` or ``<Policy>`` block is the
  block's), the last line read winning — ``Listen`` and ``Port`` excepted,
  each line of which cupsd listens on.

Measured with cups 2.4.10 (Debian 13, 12 December 2026): ``LogLevel debug``
then ``LogLevel warn`` wrote no debug line, the other order 22; two
``Listen`` lines were both bound. cupsd has no command that prints what it
applies (``cupsctl`` is not in cups-daemon, and reads the file anyway): a
directive absent from the file is said absent — cupsd then uses its own
default, which BOB does not claim to know.

The edit (pure: a text and an answer in, a text out): a value is changed on
the last top-level line setting it, or added at the end of the file (the top
level); taken out, every top-level line setting it goes. ``Listen`` and
``Port`` take their list of values: the first line setting them gets the
list, the others go. The write goes through ``config_files`` (root, the text
checked by ``cupsd -t`` on a copy first), then the restart is proposed.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "cups_settings.json"
GROUPS = ("network", "sharing", "access", "logs")
_TRUE = ("yes", "on", "true")
_FALSE = ("no", "off", "false")


@dataclass(frozen=True)
class Setting:
    key: str
    name: str
    #: cupsd (cupsd.conf) | files (cups-files.conf)
    file: str
    group: str
    #: bool | choice | listen | port | size | groups
    type: str
    values: "tuple[str, ...]" = ()
    multi: bool = False
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"cups_kb.{self.key}.{part}"


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def settings() -> "list[Setting]":
    """The base's directives, in the order the screens show them."""
    return [Setting(e["key"], e["name"], e["file"], e["group"], e["type"], tuple(e.get("values", ())),
                    e.get("multi", False), tuple(e.get("findings", ())))
            for e in _data()["settings"]]


def lookup(name: str) -> "Setting | None":
    """A directive of the base by its key or its name (cupsd's names ignore case)."""
    low = name.strip().lower()
    return next((s for s in settings() if low in (s.key, s.name.lower())), None)


def as_bool(value: "str | None") -> "bool | None":
    if value is None:
        return None
    v = value.strip().lower()
    return True if v in _TRUE else False if v in _FALSE else None


# --------------------------------------------------------------------------
# A file read as cupsd reads it
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Line:
    """A top-level directive: its line (from 1), its name, its value."""
    number: int
    name: str
    value: str


def read(text: str) -> "list[Line]":
    """The top-level directives of *text*, in order: a line inside a
    ``<…>`` block is the block's; ``#`` starts a comment."""
    out: "list[Line]" = []
    depth = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("</"):
            depth = max(0, depth - 1)
            continue
        if line.startswith("<"):
            depth += 1
            continue
        if depth:
            continue
        name, _sep, value = line.partition(" ")
        out.append(Line(n, name, value.strip()))
    return out


def lines_of(s: Setting, text: str) -> "list[Line]":
    return [ln for ln in read(text) if ln.name.lower() == s.name.lower()]


def values(s: Setting, text: str) -> "list[str]":
    """What the file gives *s*: every value for Listen and Port, else the last
    line's ([] when absent)."""
    found = [ln.value for ln in lines_of(s, text)]
    return found if s.multi else found[-1:]


# --------------------------------------------------------------------------
# Access of the <Location …> blocks — read, not resolved (v0.56.0, B-112)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Location:
    """A ``<Location path>`` block of cupsd.conf and how its OWN directives read.

    *grant* is ``"all"`` only when the block's own access directives
    unambiguously grant access to everyone, ``"restricted"`` when they name who
    may reach it, and ``"unknown"`` when BOB does not read them that way —
    including any block that uses a nested ``<Limit>``/``<LimitExcept>`` (whose
    per-operation scope BOB does not resolve). *authtype* is the block's last
    ``AuthType`` value, or ``""`` when it sets none.
    """
    path: str
    grant: str
    authtype: str


def _arg(line: str, name: str) -> "str | None":
    """The argument of directive *name* on *line*, or None when the line is a
    different — or an argument-less — directive. cupsd tokenizes on ANY
    whitespace (space or tab); matching a literal ``"name "`` (name + a space)
    missed a tab-separated directive — a world-open ``Allow<TAB>from all`` read
    as no grant, a ``Deny<TAB>from all`` read as one (B-116, measured on a real
    cupsd.conf, 19 December 2026)."""
    parts = line.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == name:
        return parts[1].strip()
    return None


def _allow_token(value: str) -> str:
    """The host of an Allow/Deny line: ``from all`` and ``all`` both → ``all``."""
    parts = value.split(None, 1)
    if len(parts) == 2 and parts[0].lower() == "from":
        value = parts[1]
    return value.strip().lower()


def _grant_of(direct: "list[str]", has_limit: bool, authtype: str) -> str:
    """How a Location's OWN directives read: "all" / "restricted" / "unknown",
    where "all" means open to everyone **with no authentication required**.

    Conservative on purpose (B-112): cupsd resolves access by the most specific
    Location and by Order/Allow/Deny (classic) or Require (modern); BOB does not
    reproduce that. A block scoped by <Limit> is "unknown"; a reading BOB is not
    sure of is "unknown"; only an own-directive grant to everyone is "all".

    v0.56.0 (C-01/C-02, from the 19 December 2026 review) — the authentication
    decision is taken here, not by a caller filtering on AuthType, so a block
    the address branch opens under `Satisfy any` is not then dropped for having
    an `AuthType`. `Satisfy any` lets the address rule OR the authentication
    grant access (cupsd.conf(5)); the default `Satisfy all` needs both, so an
    `AuthType` gates an otherwise-open address branch — BOB says "unknown"
    rather than claim it open (it does not model whether cupsd enforces the
    scheme without a Require) or claim it restricted.

    v0.56.0, refined on the same review's follow-up — "all" means **everyone**,
    unconditionally: a `Require all granted` carrying an `AuthType` under the
    default `Satisfy all` is "unknown", not "all" (cupsd may still demand the
    scheme; BOB does not model whether it does); and a **partial** `Deny` (a
    subnet, not `all`) carves someone out, so the block is no longer "everyone"
    — it is "unknown", whatever the `Order`, unless a blanket rule plainly
    re-opens or closes it to all."""
    if has_limit:
        return "unknown"
    allows = [_allow_token(a) for l in direct if (a := _arg(l, "allow")) is not None]
    denies = [_allow_token(a) for l in direct if (a := _arg(l, "deny")) is not None]
    allow_all = "all" in allows
    deny_all = "all" in denies
    # Unambiguously everyone by address: a blanket Allow and not one Deny carving
    # anyone out. A partial Deny (a subnet) means the block is NOT open to all.
    open_by_address = allow_all and not denies
    satisfy_any = any((a := _arg(l, "satisfy")) is not None and a.lower().split()[:1] == ["any"]
                      for l in direct)
    # An AuthType with the default Satisfy (all) requires authentication on top
    # of the address rule; Satisfy any lifts that, letting the address alone in.
    auth_gates = bool(authtype) and authtype.strip().lower() != "none" and not satisfy_any
    require_bodies = [a.strip().lower() for l in direct if (a := _arg(l, "require")) is not None]
    order_args = [a for l in direct if (a := _arg(l, "order")) is not None]
    if require_bodies:
        # modern. "all granted" alone grants everyone; any other Require names who may.
        bodies = set(require_bodies)
        if bodies == {"all granted"}:
            # Unconditional authorization — but an AuthType under the default
            # Satisfy (all) may still demand a password; BOB does not model
            # whether cupsd enforces the scheme, so it does not claim "no auth".
            return "unknown" if auth_gates else "all"   # all granted, no mandatory auth
        if satisfy_any:
            # auth is not mandatory: the address branch can open it on its own.
            # Open only when it plainly admits everyone; otherwise BOB cannot say.
            return "all" if open_by_address else "unknown"
        return "restricted"                  # a Require names who may authenticate
    if order_args:
        order = order_args[-1].strip().lower().replace(" ", "")
        if order == "allow,deny":            # default deny; a Deny wins over an Allow
            if not allow_all:
                return "restricted"          # only specific Allows: the default deny stands
            if deny_all:
                return "restricted"          # Allow all then Deny all → the Deny wins
            if denies:
                return "unknown"             # Allow all but a partial Deny carves someone out
            return "unknown" if auth_gates else "all"   # Allow all, no Deny carving anyone out
        if order == "deny,allow":            # default allow; an Allow wins over a Deny
            if deny_all and not allow_all:
                return "restricted"          # Deny all, not overridden by an Allow all
            if denies and not allow_all:
                return "unknown"             # a partial Deny carves someone out, nothing re-admits all
            # no Deny, or an Allow all overriding every Deny → everyone is in
            return "unknown" if auth_gates else "all"   # default allow / Allow all overrides
        return "unknown"
    return "unknown"                         # no own access directive: BOB does not assume the default


def locations(text: str) -> "list[Location]":
    """The ``<Location …>`` blocks of cupsd.conf, each read on its own
    directives (see :class:`Location`). Nested blocks are tracked so a
    ``<Limit>`` inside a Location marks it "unknown" rather than being read as
    the Location's own grant."""
    out: "list[Location]" = []
    path: "str | None" = None
    direct: "list[str]" = []
    authtype = ""
    inner_depth = 0
    has_limit = False
    for raw in text.splitlines():
        s = raw.split("#", 1)[0].strip()
        if not s:
            continue
        low = s.lower()
        if path is None:
            if low.startswith("<location"):
                path = s[len("<location"):].strip().rstrip(">").strip()
                direct, authtype, inner_depth, has_limit = [], "", 0, False
            continue
        if low.startswith("</location") and inner_depth == 0:
            out.append(Location(path, _grant_of(direct, has_limit, authtype), authtype))
            path = None
            continue
        if low.startswith("</"):
            inner_depth = max(0, inner_depth - 1)
            continue
        if low.startswith("<"):
            inner_depth += 1
            if low.startswith(("<limit", "<limitexcept")):
                has_limit = True
            continue
        if inner_depth == 0:
            auth = _arg(s, "authtype")
            if auth is not None:
                authtype = auth
            direct.append(s)
    return out


# --------------------------------------------------------------------------
# A value typed, checked, written
# --------------------------------------------------------------------------

_GROUP = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}")
_SIZE = re.compile(r"\d{1,9}[kKmMgG]?")
_HOST = re.compile(r"[A-Za-z0-9.:\[\]*_-]{1,253}")


def check_value(s: Setting, value: str) -> "str | None":
    """Why *value* cannot be written for *s* (a locale key's last part), or None."""
    v = value.strip()
    if not v:
        return "empty"
    if any(ord(c) < 32 for c in v) or "#" in v:
        return "characters"
    if s.type == "bool":
        return None if as_bool(v) is not None else "not_bool"
    if s.type == "choice":
        return None if v.lower() in {x.lower() for x in s.values} else "not_a_choice"
    if s.type == "port":
        return None if v.isdigit() and 0 < int(v) < 65536 else "not_port"
    if s.type == "size":
        return None if _SIZE.fullmatch(v) else "not_size"
    if s.type == "groups":
        return None if all(_GROUP.fullmatch(g) for g in v.split()) else "not_groups"
    if s.type == "listen":
        if v.startswith("/"):
            return None if " " not in v else "characters"
        host, sep, port = v.rpartition(":")
        if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536 or not _HOST.fullmatch(host):
            return "not_listen"
    return None


def written_value(s: Setting, value: str) -> str:
    """A boolean written Yes or No, a choice in the base's spelling."""
    v = value.strip()
    if s.type == "bool":
        return "Yes" if as_bool(v) else "No"
    if s.type == "choice":
        return next((x for x in s.values if x.lower() == v.lower()), v)
    return " ".join(v.split()) if s.type == "groups" else v


def generate(s: Setting, text: str, answer: "str | list[str] | None") -> str:
    """*text* with *s* set to *answer* (a list for Listen and Port; None: taken out)."""
    lines = text.splitlines()
    mine = lines_of(s, text)
    if answer is None:
        for ln in reversed(mine):
            del lines[ln.number - 1]
        return "\n".join(lines) + "\n" if lines else ""
    wanted = list(answer) if isinstance(answer, list) else [answer]
    for v in wanted:
        why = check_value(s, v)
        if why:
            raise ValueError(f"{s.name} {v!r}: {why}")
    new = [f"{s.name} {written_value(s, v)}" for v in wanted]
    if not s.multi and len(new) != 1:
        raise ValueError(f"{s.name}: one value")
    if not mine:
        while lines and not lines[-1].strip():
            lines.pop()
        return "\n".join(lines + new) + "\n"
    keep = mine[0] if s.multi else mine[-1]
    gone = [ln for ln in mine if ln is not keep] if s.multi else []
    lines[keep.number - 1:keep.number] = new
    for ln in sorted(gone, key=lambda x: -x.number):
        at = ln.number - 1 + (len(new) - 1 if ln.number > keep.number else 0)
        del lines[at]
    return "\n".join(lines) + "\n"
