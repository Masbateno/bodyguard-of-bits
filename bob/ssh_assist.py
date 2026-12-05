"""v0.48.0 (B-071) — the assisted edit of SSH files: the form's fields, the
text generated from the answers, the checks against locking oneself out.

Pure: the text of a file and the answers in, a text and what to say out. The
screens are in ``bob/tui/ssh_assist.py``; the write goes through
``config_files.edit`` (root re-reads the file, ``sshd -t``, a copy kept, the
admin journal), and sshd's reload through the timed rollback there.

Decided with the user (4 and 5 December 2026):

* the generation keeps every line the form does not know (comments,
  ``Include``, ``Match`` blocks, other directives): a changed value is changed
  on its own line, a new directive goes before the file's first ``Match``;
* ``Match`` blocks are read only (a field set in one is said, never edited);
* the cryptographic lists are not fields: a list written freezes OpenSSH's
  defaults, which change with its versions;
* the client: one form per ``Host`` block (patterns, ``HostName``, ``User``,
  ``Port``, ``IdentityFile``, ``IdentitiesOnly``); a new block goes before the
  first ``Host *`` (ssh takes the first value it obtains).
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from bob import ssh_knowledge as K

#: The server's fields, by group (the form's order).
SERVER_GROUPS: "tuple[tuple[str, tuple[str, ...]], ...]" = (
    ("who", ("PermitRootLogin", "AllowUsers", "AllowGroups", "DenyUsers", "DenyGroups")),
    ("how", ("PasswordAuthentication", "KbdInteractiveAuthentication", "PubkeyAuthentication",
             "PermitEmptyPasswords")),
    ("forwarding", ("X11Forwarding", "AllowTcpForwarding", "AllowAgentForwarding", "PermitTunnel",
                    "GatewayPorts")),
    ("limits", ("MaxAuthTries", "LoginGraceTime", "MaxSessions", "ClientAliveInterval",
                "ClientAliveCountMax")),
    ("listen", ("Port", "ListenAddress")),
    ("log", ("LogLevel",)),
)
#: Shown on the form, never edited by it (the module's docstring).
SERVER_READ_ONLY = ("Ciphers", "MACs", "KexAlgorithms", "HostKeyAlgorithms", "AuthenticationMethods")
#: One Host block's fields; its patterns are the block's header.
CLIENT_FIELDS = ("HostName", "User", "Port", "IdentityFile", "IdentitiesOnly")

#: Directives whose values go one per line (sshd refuses ``Port 22 2222``).
_ONE_PER_LINE = ("port", "listenaddress", "identityfile")
_TIME = re.compile(r"^(\d+[sSmMhHdDwW]?)+$")
_TOKEN = re.compile(r"^[^\s#\"']+$")


def client_fields() -> "list[K.Directive]":
    return [K.lookup("ssh", n) for n in CLIENT_FIELDS]


# --------------------------------------------------------------------------
# A value typed
# --------------------------------------------------------------------------

def check_value(d: K.Directive, values: "list[str]") -> "str | None":
    """Why *values* cannot be written for *d* (a locale key's last part), or
    None. Never a quote, a ``#`` or a line break: what the form writes is read
    back as typed."""
    if not values:
        return "empty"
    if len(values) > 1 and d.many != "append":
        return "one_value"
    for v in values:
        if not v or any(c in v for c in "#\"'\n\r") or (d.kind == "patterns" and not _TOKEN.match(v)):
            return "characters"
        if d.kind in ("yesno", "choice") and v.lower() not in {x.lower() for x in d.values}:
            return "not_a_choice"
        if d.kind == "number":
            if not v.isdigit():
                return "not_a_number"
            if d.key == "port" and not 1 <= int(v) <= 65535:
                return "not_a_port"
        if d.kind == "time" and not _TIME.match(v):
            return "not_a_time"
    return None


def _canonical(d: K.Directive, v: str) -> str:
    """A choice written as the manual spells it (LogLevel in capitals)."""
    if d.kind in ("yesno", "choice"):
        for x in d.values:
            if x.lower() == v.lower():
                return x
    return v


def _lines_for(d: K.Directive, keyword: str, values: "list[str]", indent: str) -> "list[str]":
    values = [_canonical(d, v) for v in values]
    if d.key in _ONE_PER_LINE:
        return [f"{indent}{keyword} {v}" for v in values]
    return [f"{indent}{keyword} {' '.join(values)}"]


# --------------------------------------------------------------------------
# The server: the global section of one file
# --------------------------------------------------------------------------

@dataclass
class Current:
    """What one file says of a field outside any block, and inside blocks."""
    values: "list[str]" = field(default_factory=list)
    numbers: "list[int]" = field(default_factory=list)
    in_blocks: "list[tuple[int, str]]" = field(default_factory=list)


def _scan(text: str, side: str) -> "list[tuple[int, str, str, str]]":
    """(index, keyword, value, block header) of each directive line of one
    file; the block is "" before the file's first block line."""
    opens = ("match", "host") if side == "ssh" else ("match",)
    out = []
    block = ""
    for i, raw in enumerate(text.splitlines()):
        parsed = K.parse_line(raw)
        if parsed is None:
            continue
        kw, value = parsed
        if kw.lower() in opens:
            block = f"{kw} {value}".strip()
        out.append((i, kw, value, block))
    return out


def current(text: str, d: K.Directive) -> Current:
    """The field *d* as this sshd file sets it."""
    names = {n.lower() for n in d.names()}
    out = Current()
    for i, kw, value, block in _scan(text, "sshd"):
        if kw.lower() not in names:
            continue
        if block:
            out.in_blocks.append((i + 1, block))
            continue
        out.numbers.append(i + 1)
        out.values.extend(value.split() if d.many == "append" else [value])
    return out


def generate_server(text: str, answers: "dict[str, list[str] | None]") -> str:
    """*text* with each answered field set in the global section: on the
    field's first line there (its other global lines dropped: the form showed
    them as one value), else before the file's first ``Match``. ``None``
    removes the field's global lines (sshd's default, or another file's line,
    then applies). Every other line kept as it is."""
    lines = text.splitlines()
    trailing = text.endswith("\n") or not text
    scan = _scan(text, "sshd")
    first_match = next((i for i, kw, _v, _b in scan if kw.lower() == "match"), None)
    replace: "dict[int, list[str]]" = {}
    drop: "set[int]" = set()
    insert: "list[str]" = []
    for key, values in answers.items():
        d = K.lookup("sshd", key)
        if d is None:
            raise ValueError(f"not a field: {key}")
        names = {n.lower() for n in d.names()}
        mine = [(i, kw, raw_indent(lines[i])) for i, kw, _v, b in scan if not b and kw.lower() in names]
        if values is None:
            drop.update(i for i, _kw, _ind in mine)
            continue
        if mine:
            i, kw, indent = mine[0]
            replace[i] = _lines_for(d, kw, values, indent)
            drop.update(j for j, _kw, _ind in mine[1:])
        else:
            insert.extend(_lines_for(d, d.name, values, ""))
    out: "list[str]" = []
    for i, raw in enumerate(lines):
        if i == first_match and insert:
            out.extend(insert)
            out.append("")
            insert = []
        if i in replace:
            out.extend(replace[i])
        elif i not in drop:
            out.append(raw)
    if insert:
        if out and out[-1].strip():
            out.append("")
        out.extend(insert)
    return "\n".join(out) + ("\n" if trailing or insert else "")


def raw_indent(raw: str) -> str:
    return raw[:len(raw) - len(raw.lstrip())]


# --------------------------------------------------------------------------
# The client: Host blocks
# --------------------------------------------------------------------------

@dataclass
class Block:
    #: The line of ``Host …`` (0-based), its patterns as written.
    at: int
    patterns: str
    #: The block's lines run to *end* (exclusive): the next Host/Match line.
    end: int
    fields: "dict[str, list[tuple[int, str]]]" = field(default_factory=dict)

    def values(self, d: K.Directive) -> "list[str]":
        got = [v for _i, v in self.fields.get(d.key, [])]
        return got if d.many == "append" else got[:1]


def blocks(text: str) -> "list[Block]":
    """The ``Host`` blocks of a client file (``Match`` blocks are not
    offered: they end a Host block)."""
    lines = text.splitlines()
    out: "list[Block]" = []
    cur: "Block | None" = None
    for i, kw, value, _b in _scan(text, "ssh"):
        low = kw.lower()
        if low in ("host", "match"):
            if cur is not None:
                cur.end = i
                out.append(cur)
            cur = Block(i, value, len(lines)) if low == "host" else None
            continue
        if cur is not None:
            d = K.lookup("ssh", kw)
            if d is not None:
                cur.fields.setdefault(d.key, []).append((i, value))
    if cur is not None:
        cur.end = len(lines)
        out.append(cur)
    return out


def _covers_all(patterns: str) -> bool:
    return any(p == "*" for p in patterns.split())


def generate_client(text: str, block: "Block | None", patterns: str,
                    answers: "dict[str, list[str] | None]") -> str:
    """*text* with one Host block set: *block* None makes a new one, before
    the first ``Host *`` or ``Match`` (else at the end). A field answered
    None leaves the block; its other lines kept."""
    if not patterns.strip() or "#" in patterns or "\n" in patterns:
        raise ValueError("patterns")
    lines = text.splitlines()
    trailing = text.endswith("\n") or not text
    if block is None:
        new = [f"Host {patterns.strip()}"]
        for key, values in answers.items():
            d = K.lookup("ssh", key)
            if values:
                new.extend(_lines_for(d, d.name, values, "    "))
        scan = _scan(text, "ssh")
        before = next((i for i, kw, v, _b in scan
                       if (kw.lower() == "host" and _covers_all(v)) or kw.lower() == "match"), None)
        if before is None:
            out = list(lines)
            if out and out[-1].strip():
                out.append("")
            out.extend(new)
        else:
            out = lines[:before] + new + [""] + lines[before:]
        return "\n".join(out) + "\n"
    replace: "dict[int, list[str]]" = {block.at: [raw_indent(lines[block.at]) + f"Host {patterns.strip()}"]}
    drop: "set[int]" = set()
    insert: "list[str]" = []
    indent = next((raw_indent(lines[i]) for k in block.fields for i, _v in block.fields[k]), "    ")
    for key, values in answers.items():
        d = K.lookup("ssh", key)
        if d is None:
            raise ValueError(f"not a field: {key}")
        mine = block.fields.get(d.key, [])
        if values is None:
            drop.update(i for i, _v in mine)
            continue
        if mine:
            i = mine[0][0]
            kw = K.parse_line(lines[i])[0]
            replace[i] = _lines_for(d, kw, values, raw_indent(lines[i]))
            drop.update(j for j, _v in mine[1:])
        else:
            insert.extend(_lines_for(d, d.name, values, indent))
    # New lines go after the block's last directive line (its trailing blank
    # lines and comments stay where they are).
    last = max([block.at] + [i for k in block.fields for i, _v in block.fields[k]])
    out: "list[str]" = []
    for i, raw in enumerate(lines):
        if i in replace:
            out.extend(replace[i])
        elif i not in drop:
            out.append(raw)
        if i == last and insert:
            out.extend(insert)
    return "\n".join(out) + ("\n" if trailing else "")


# --------------------------------------------------------------------------
# What will win: the lines read, this file's text replaced
# --------------------------------------------------------------------------

def effective(side: str, files, text_of, path: str, new_text: str, keys: "list[str]",
              defaults: "dict[str, list[str]]") -> "dict[str, tuple[list[str] | None, str]]":
    """For each key of *keys*: (the values the global section will give,
    where from: "line:<path>:<n>" | "default" | "unknown" — a file not
    read), from the lines read again with *path*'s text replaced by
    *new_text* (``config_files.files`` and its text_of, as
    :func:`ssh_knowledge.reading`). Computed, not measured: the screen says
    so, and ``sshd -t`` still checks the text."""
    import dataclasses
    patched = [dataclasses.replace(f, state="readable") if str(f.path) == path else f for f in files]

    def text(f) -> "str | None":
        return new_text if str(f.path) == path else text_of(f)
    again = K.reading(side, patched, text)
    out: "dict[str, tuple[list[str] | None, str]]" = {}
    for key in keys:
        d = K.lookup(side, key)
        if again.unread:
            out[d.key] = (None, "unknown")
            continue
        said = K.verdicts(side, d.names(), d.many, again)
        wins = [s for s in said if s.state in ("wins", "adds") and not s.line.block]
        if wins:
            values: "list[str]" = []
            for s in wins:
                values.extend(s.line.value.split() if d.many == "append" else [s.line.value])
            out[d.key] = (values, f"line:{wins[0].line.path}:{wins[0].line.number}")
        else:
            out[d.key] = (defaults.get(d.key), "default")
    return out


# --------------------------------------------------------------------------
# Locking oneself out
# --------------------------------------------------------------------------

@dataclass
class Risk:
    #: refuse: never written; confirm: written only once confirmed apart;
    #: note: said.
    level: str
    key: str
    vars: "dict[str, object]" = field(default_factory=dict)


def matches(name: str, patterns: "list[str]", host_part: bool = True) -> bool:
    """sshd's pattern list (ssh_config(5) PATTERNS) for an account name:
    ``*`` and ``?``, ``!`` negates and wins; ``user@host`` judged on the user
    (the address is not known here: such a pattern counts as matching)."""
    hit = False
    for p in patterns:
        neg = p.startswith("!")
        p = p[1:] if neg else p
        user = p.split("@", 1)[0] if host_part else p
        if fnmatch.fnmatchcase(name, user):
            if neg:
                return False
            hit = True
    return hit


def _yes(v: "list[str] | None") -> "bool | None":
    if not v:
        return None
    return v[0].lower() == "yes"


def risks(before: "dict[str, list[str] | None]", after: "dict[str, list[str] | None]", changed: "set[str]",
          caller: str, groups: "set[str]", own_keys: "int | None",
          others: "dict[str, int | None] | None") -> "list[Risk]":
    """What the change may cut. *before*/*after*: the global values (lower
    keys; None = not known). *own_keys*: valid keys in the caller's
    authorized_keys (None: not read). *others*: the same for every other
    account that may log in (None: not read, root needed)."""
    out: "list[Risk]" = []
    how = {"passwordauthentication", "kbdinteractiveauthentication", "pubkeyauthentication"}
    if changed & how:
        pw_after = bool(_yes(after.get("passwordauthentication"))) or bool(_yes(after.get("kbdinteractiveauthentication")))
        pk_after = _yes(after.get("pubkeyauthentication"))
        # Before not known (sshd -T not measured): a password may have
        # worked — the check runs, never skipped for want of a measure.
        pw_before = not (_yes(before.get("passwordauthentication")) is False
                         and _yes(before.get("kbdinteractiveauthentication")) is False)
        if not pw_after and pk_after is False:
            out.append(Risk("refuse", "no_method"))
        elif pw_before and not pw_after:
            if own_keys is None:
                out.append(Risk("confirm", "own_keys_unread", {"account": caller}))
            elif own_keys == 0:
                out.append(Risk("refuse", "own_no_key", {"account": caller}))
            if others is None:
                out.append(Risk("confirm", "others_unread"))
            else:
                none = sorted(a for a, n in others.items() if a != caller and n == 0)
                unread = sorted(a for a, n in others.items() if a != caller and n is None)
                if none:
                    out.append(Risk("confirm", "others_no_key", {"accounts": ", ".join(none)}))
                if unread:
                    out.append(Risk("confirm", "others_some_unread", {"accounts": ", ".join(unread)}))
    for key, kind in (("allowusers", "user"), ("allowgroups", "group")):
        if key in changed and after.get(key):
            pats = after[key] or []
            ok = matches(caller, pats) if kind == "user" else any(matches(g, pats, False) for g in groups)
            if not ok:
                out.append(Risk("refuse", f"not_allowed_{kind}", {"account": caller, "patterns": " ".join(pats)}))
    for key, kind in (("denyusers", "user"), ("denygroups", "group")):
        if key in changed and after.get(key):
            pats = after[key] or []
            hit = matches(caller, pats) if kind == "user" else any(matches(g, pats, False) for g in groups)
            if hit:
                out.append(Risk("refuse", f"denied_{kind}", {"account": caller, "patterns": " ".join(pats)}))
    if "permitrootlogin" in changed and caller == "root" and (after.get("permitrootlogin") or ["?"])[0].lower() == "no":
        out.append(Risk("confirm", "root_session"))
    if "port" in changed and after.get("port") != before.get("port"):
        out.append(Risk("confirm", "port", {"ports": " ".join(after.get("port") or [])}))
    if "listenaddress" in changed and after.get("listenaddress") != before.get("listenaddress"):
        out.append(Risk("confirm", "listen", {"addresses": " ".join(after.get("listenaddress") or [])}))
    return out
