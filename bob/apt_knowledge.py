"""v0.50.0 (B-078) — what each APT setting, source and pin does, beside what
apt applies on this host.

Asked by the user (6 December 2026): "tu enchaîneras sur apt et samba",
after the SSH and Bash panels; decided with the user the same day:
everything editable (apt.conf's settings, the sources, the pinning). Two
halves, never mixed on the screen, as for SSH and Bash:

* **the documentation** — apt.conf(5), sources.list(5), apt_preferences(5)
  and unattended-upgrades' own defaults: what a setting does, why use it,
  its dangers. The texts are in the locales (``apt_kb.<key>.what``, ``.why``,
  ``.danger``); the rest in bob/data/apt_settings.json.
* **what apt applies here, at the moment**, asked of apt itself as the
  calling account: ``apt-config dump`` (each value, after every file),
  ``apt-get indextargets --no-release-info`` (each source entry apt reads,
  named ``file:N``), ``apt-cache policy`` (each index's priority, the pinned
  packages). BOB reads the files too, to say which line gives a value; when
  its reading and apt's answer differ, apt's answer is shown and the
  difference said.

Measured with apt 2.8.4 (6 December 2026):

* apt reads the folder ``apt.conf.d`` in the order of the names, then
  ``apt.conf``: the last value read wins, so ``apt.conf`` wins over every
  file of the folder;
* in that folder apt reads only a name without extension or ending in
  ``.conf`` (``.list``, ``.pref``, ``.txt`` are ignored with a notice;
  ``.dpkg-old``, ``.bak``, ``~``, ``.save``, ``.orig``, ``.disabled``
  silently);
* names are compared without case, the first spelling kept; a value may be
  left unquoted; ``#clear`` empties a list;
* a file apt cannot read is skipped with a warning (``W: Unable to read``)
  and ``apt-config`` still exits 0: its values are missing. A file only
  root may read is therefore said unread, never taken for absent;
* a syntax error stops apt (exit 100, ``E: Syntax error file:line``);
* ``indextargets`` names a one-line entry by its line, a deb822 entry by the
  number of its stanza; an entry switched off (``# deb …``, ``Enabled: no``)
  is not listed.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "apt_settings.json"
TIMEOUT = 20
GROUPS = ("authenticity", "updates", "unattended", "surface", "hooks")
#: BOB's own files (decided with the user, 6 December 2026: "99bob" for
#: apt.conf, read after the folder's files before it — apt keeps the last
#: value). For the pins (read from /etc/apt/preferences, then preferences.d
#: in order) a pin naming packages wins over every ``Package: *`` pin wherever
#: it is read, and among those apt keeps the **first** that matches; among
#: ``Package: *`` pins apt keeps, for each index, the **first** that matches,
#: and a version takes the highest priority of its indexes (measured, apt
#: 2.8.4 and 3.0.4, 11 and 12 December 2026): BOB's pins go first in the
#: folder, "00bob".
BOB_CONF_NAME = "99bob"
BOB_PREFS_NAME = "00bob"
_TRUE = ("true", "yes", "1", "on", "enable", "with")
_FALSE = ("false", "no", "0", "off", "disable", "without")


@dataclass(frozen=True)
class Setting:
    key: str
    name: str
    group: str
    #: bool | number | interval | text | choice | list
    type: str
    values: "tuple[str, ...]" = ()
    #: the default of the program that reads it; None: none.
    default: "str | None" = None
    #: "" (apt's) | unattended (unattended-upgrades') | periodic (apt.systemd.daily's)
    default_note: str = ""
    editable: bool = True
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"apt_kb.{self.key}.{part}"

    @property
    def low(self) -> str:
        return self.name.lower()


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def settings() -> "list[Setting]":
    """The base's settings, in the order the screens show them."""
    return [Setting(e["key"], e["name"], e["group"], e["type"], tuple(e.get("values", ())), e.get("default"),
                    e.get("default_note", ""), e.get("editable", True), tuple(e.get("findings", ())))
            for e in _data()["settings"]]


def lookup(name: str) -> "Setting | None":
    low = name.strip().lower()
    return next((s for s in settings() if low in (s.key, s.low)), None)


def as_bool(value: "str | None") -> "bool | None":
    """apt's reading of a boolean; None: not one apt knows."""
    if value is None:
        return None
    v = value.strip().lower()
    return True if v in _TRUE else False if v in _FALSE else None


def same(s: Setting, a: "str | None", b: "str | None") -> bool:
    if a is None or b is None:
        return a is None and b is None
    if s.type == "bool":
        return as_bool(a) is not None and as_bool(a) == as_bool(b)
    return a.strip() == b.strip()


# --------------------------------------------------------------------------
# apt.conf, read as apt reads it
# --------------------------------------------------------------------------

def apt_reads(name: str) -> bool:
    """Whether apt reads a file of that name in apt.conf.d (measured)."""
    return bool(re.fullmatch(r"[A-Za-z0-9_.-]+", name)) and ("." not in name or name.endswith(".conf"))


def conf_files() -> "list[Path]":
    """apt's configuration files, in the order apt reads them."""
    from bob import config_files as C
    try:
        names = sorted(os.listdir(C._APT_CONF_D))
    except OSError:
        names = []
    out = [C._APT_CONF_D / n for n in names if apt_reads(n)]
    if os.path.lexists(C._APT_CONF):
        out.append(C._APT_CONF)
    return out


def bob_prefs() -> Path:
    from bob import config_files as C
    return C._APT_PREFS_D / BOB_PREFS_NAME


@dataclass(frozen=True)
class Line:
    """One statement apt reads in a file."""
    path: str
    number: int
    #: the option's full name, as written (scopes joined with ``::``)
    name: str
    value: "str | None"
    #: set | append | clear | include
    op: str
    #: inside a block ``{ … }``
    depth: int = 0
    #: the only statement on its line, at the top of the file
    alone: bool = False

    @property
    def low(self) -> str:
        return self.name.lower()


_WORD_END = set(' \t\r\n{};"')


def _tokens(text: str) -> "list[tuple[str, str, int]]":
    """(kind, text, line): word, str, dir (clear | include), {, }, ;."""
    out: "list[tuple[str, str, int]]" = []
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += text.count("\n", i, j)
            i = j
        elif c == "#":
            m = re.match(r"#(clear|include)\b", text[i:])
            if m:
                out.append(("dir", m.group(1), line))
                i += len(m.group(0))
            else:
                j = text.find("\n", i)
                i = n if j < 0 else j
        elif c == '"':
            j = text.find('"', i + 1)
            j = n if j < 0 else j
            out.append(("str", text[i + 1:j], line))
            line += text.count("\n", i, j)
            i = j + 1
        elif c in "{};":
            out.append((c, c, line))
            i += 1
        else:
            j = i
            while j < n and text[j] not in _WORD_END and not text.startswith("//", j):
                j += 1
            out.append(("word", text[i:j], line))
            i = j
    return out


def _join(scopes: "list[str]", tag: str) -> str:
    return "::".join(p.strip(":") if k < len(scopes) else p for k, p in enumerate(scopes + [tag]) if p)


def parse_conf(path: str, text: str) -> "list[Line]":
    """The statements of one apt.conf file, in order."""
    toks = _tokens(text)
    per_line: "dict[int, int]" = {}
    for _k, _v, ln in toks:
        if _k == ";":
            per_line[ln] = per_line.get(ln, 0) + 1
    out: "list[Line]" = []
    scopes: "list[str]" = []
    opened_on: "set[int]" = set()
    i = 0
    while i < len(toks):
        kind, val, ln = toks[i]
        if kind == "dir":
            j, args = i + 1, []
            while j < len(toks) and toks[j][0] in ("word", "str"):
                args.append(toks[j][1])
                j += 1
            for a in (args if val == "clear" else args[:1]):
                name = _join(scopes, a.rstrip(":")) if val == "clear" else a
                out.append(Line(path, ln, name, None if val == "clear" else a, val, len(scopes)))
            i = j + 1 if j < len(toks) and toks[j][0] == ";" else j
            continue
        if kind == "}":
            if scopes:
                scopes.pop()
            i += 1
            if i < len(toks) and toks[i][0] == ";":
                i += 1
            continue
        if kind in (";", "{"):
            i += 1
            continue
        j, parts = i, []
        while j < len(toks) and toks[j][0] in ("word", "str"):
            parts.append(toks[j])
            j += 1
        end = toks[j][0] if j < len(toks) else None
        if end == "{":
            scopes.append(parts[0][1] if parts else "")
            opened_on.add(ln)
            i = j + 1
            continue
        if len(parts) >= 2:
            tag, value, vline = parts[0][1], parts[1][1], parts[1][2]
        elif parts[0][0] == "str":
            tag, value, vline = "", parts[0][1], parts[0][2]
        else:
            tag, value, vline = parts[0][1], "", parts[0][2]
        if tag == "" or tag.endswith("::"):
            name, op = _join(scopes, tag.rstrip(":")), "append"
        else:
            name, op = _join(scopes, tag), "set"
        alone = not scopes and per_line.get(ln, 0) == 1 and ln == vline and ln not in opened_on
        out.append(Line(path, vline, name, value, op, len(scopes), alone))
        i = j + 1 if end == ";" else j
    return out


def file_lines(text_of) -> "tuple[list[Line], list[str]]":
    """Every statement of apt's files in apt's order, and the files BOB could
    not read. *text_of(path)*: the text, or None."""
    out: "list[Line]" = []
    unread: "list[str]" = []

    def read(path: str, depth: int) -> None:
        text = text_of(path)
        if text is None:
            unread.append(path)
            return
        for ln in parse_conf(path, text):
            out.append(ln)
            if ln.op == "include" and depth < 4 and ln.value:
                read(ln.value, depth + 1)
    for p in conf_files():
        read(str(p), 0)
    return out, unread


def _read_text(path: str) -> "str | None":
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read(1 << 20)
    except OSError:
        return None


# --------------------------------------------------------------------------
# apt's own answer
# --------------------------------------------------------------------------

def _run(argv: "list[str]") -> "tuple[int | None, str, str]":
    """(exit code — None: no answer in time —, stdout, stderr), C locale."""
    env = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="")
    try:
        done = subprocess.run(argv, capture_output=True, text=True, timeout=TIMEOUT, env=env,
                              stdin=subprocess.DEVNULL, errors="replace")
    except subprocess.TimeoutExpired:
        return None, "", ""
    except OSError as exc:
        return 127, "", str(exc)
    return done.returncode, done.stdout, done.stderr


@dataclass
class Measure:
    ok: bool
    #: "" | failed | timeout | absent
    reason: str = ""
    said: "list[str]" = field(default_factory=list)
    values: "dict[str, str]" = field(default_factory=dict)
    lists: "dict[str, list[str]]" = field(default_factory=dict)
    #: files apt said it could not read (as this account)
    unread: "list[str]" = field(default_factory=list)


_DUMP = re.compile(r'^(\S+?)(::)? "(.*)";$')
_UNREAD = re.compile(r"^W: Unable to read (.+?) - ")


def parse_dump(out: str) -> "tuple[dict[str, str], dict[str, list[str]]]":
    values: "dict[str, str]" = {}
    lists: "dict[str, list[str]]" = {}
    for line in out.splitlines():
        m = _DUMP.match(line)
        if not m:
            continue
        low = m.group(1).lower()
        if m.group(2):
            lists.setdefault(low, []).append(m.group(3))
        else:
            values[low] = m.group(3)
    return values, lists


def measure() -> Measure:
    """``apt-config dump`` as the calling account."""
    import shutil
    if not shutil.which("apt-config"):
        return Measure(False, "absent")
    code, out, err = _run(["apt-config", "dump"])
    said = [ln for ln in err.splitlines() if ln.strip()]
    if code is None:
        return Measure(False, "timeout")
    if code != 0:
        return Measure(False, "failed", said[-6:])
    values, lists = parse_dump(out)
    unread = [m.group(1) for m in map(_UNREAD.match, said) if m]
    return Measure(True, "", [s for s in said if not _UNREAD.match(s)], values, lists, unread)


def applied(s: Setting, m: Measure) -> "str | list[str] | None":
    """apt's value of *s*; None: unset."""
    if s.type == "list":
        return m.lists.get(s.low)
    v = m.values.get(s.low)
    return v if v not in (None, "") else None


@dataclass
class Facts:
    setting: Setting
    measure: Measure
    #: the lines that set it, in apt's order (the last scalar one wins)
    lines: "list[Line]"
    #: the value by BOB's reading of the files
    read: "str | list[str] | None"
    applied: "str | list[str] | None"
    agree: bool
    unread: "list[str]"


def events(s: Setting, lines: "list[Line]") -> "list[Line]":
    """The lines that act on *s*: set, append, or a #clear of it or a scope
    holding it."""
    out = []
    for ln in lines:
        if ln.op == "clear" and (s.low == ln.low or s.low.startswith(ln.low + "::")):
            out.append(ln)
        elif ln.op in ("set", "append") and ln.low == s.low:
            out.append(ln)
    return out


def read_value(s: Setting, evs: "list[Line]") -> "str | list[str] | None":
    value: "str | None" = None
    items: "list[str]" = []
    for e in evs:
        if e.op == "clear":
            value, items = None, []
        elif e.op == "append":
            items.append(e.value or "")
        else:
            value = e.value
    if s.type == "list":
        return items or None
    return value if value not in (None, "") else None


def facts(s: Setting, m: Measure, text_of=None) -> Facts:
    lines, unread = file_lines(text_of or _read_text)
    evs = events(s, lines)
    mine = read_value(s, evs)
    got = applied(s, m) if m.ok else None
    # No file gives it: apt's answer is its own built-in value (the dump
    # holds those too: Install-Recommends "1", Sandbox::User "_apt"…).
    if not evs:
        agree = True
    elif s.type == "list":
        agree = (mine or []) == (got or [])
    else:
        agree = same(s, mine, got)
    return Facts(s, m, evs, mine, got, agree or not m.ok, sorted(set(unread) | set(m.unread)))


def later_than(path: str, s: Setting, lines: "list[Line]") -> "list[Line]":
    """The lines read after *path* that set *s* again (theirs would win).
    *path* is placed by its name, made or not yet (BOB's file before its
    first write)."""
    from bob import config_files as C
    where = Path(path)
    if where.parent == C._APT_CONF_D:
        after = {str(p) for p in conf_files() if (p.parent == C._APT_CONF_D and p.name > where.name)
                 or p == C._APT_CONF}
    else:
        after = set()
    return [ln for ln in events(s, lines) if ln.path in after and ln.op in ("set", "clear")]


# --------------------------------------------------------------------------
# The sources
# --------------------------------------------------------------------------

#: The options BOB names, one-line spelling first, deb822's second.
OPTIONS = (("trusted", "Trusted"), ("signed-by", "Signed-By"), ("allow-insecure", "Allow-Insecure"),
           ("allow-weak", "Allow-Weak"), ("allow-downgrade-to-insecure", "Allow-Downgrade-To-Insecure"),
           ("arch", "Architectures"), ("lang", "Languages"), ("target", "Targets"), ("pdiffs", "PDiffs"),
           ("by-hash", "By-Hash"), ("check-valid-until", "Check-Valid-Until"))
#: The options that switch the signature check off.
UNSAFE = ("trusted", "allow-insecure", "allow-weak", "allow-downgrade-to-insecure")
_DEB822_TO_ONE = {b.lower(): a for a, b in OPTIONS}


@dataclass(frozen=True)
class Entry:
    path: str
    #: the line of the entry (one-line), its stanza's first line (deb822)
    number: int
    #: apt's own number: the line (one-line), the stanza (deb822)
    index: int
    form: str
    enabled: bool
    types: "tuple[str, ...]"
    uris: "tuple[str, ...]"
    suites: "tuple[str, ...]"
    components: "tuple[str, ...]"
    options: "tuple[tuple[str, str], ...]"
    #: the stanza's last line (deb822)
    end: int = 0

    @property
    def id(self) -> str:
        return f"{self.path}:{self.index}"

    def option(self, name: str) -> "str | None":
        return next((v for k, v in self.options if k == name), None)

    def unsafe(self) -> "list[str]":
        return [k for k in UNSAFE if as_bool(self.option(k)) is True]


_ONE_LINE = re.compile(r"^(deb|deb-src)\s+(?:\[([^\]]*)\]\s*)?(\S+)\s+(\S+)((?:\s+[^\s#]+)*)\s*(?:#.*)?$")


def _options(inside: str) -> "tuple[tuple[str, str], ...]":
    out = []
    for word in inside.split():
        if "=" in word:
            k, v = word.split("=", 1)
            out.append((k.rstrip("+-").lower(), v))
    return tuple(out)


def parse_list(path: str, text: str) -> "list[Entry]":
    """The entries of a one-line file, switched off ones (``# deb …``) too."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        enabled = not line.startswith("#")
        body = line.lstrip("#").strip() if not enabled else line
        m = _ONE_LINE.match(body)
        if not m:
            continue
        out.append(Entry(path, n, n, "list", enabled, (m.group(1),), (m.group(3),), (m.group(4),),
                         tuple(m.group(5).split()), _options(m.group(2) or "")))
    return out


def stanzas(text: str) -> "list[tuple[int, int, dict[str, tuple[int, str]]]]":
    """deb822 stanzas: (first line, last line, {field lower: (line, value)})."""
    out = []
    fields: "dict[str, tuple[int, str]]" = {}
    first = last = 0
    current = ""
    for n, raw in enumerate(text.splitlines() + [""], 1):
        if not raw.strip():
            if fields:
                out.append((first, last, fields))
            fields, first, current = {}, 0, ""
            continue
        if raw.startswith("#"):
            continue
        if raw[0] in " \t" and current:
            ln, value = fields[current]
            fields[current] = (ln, value + "\n" + raw.strip())
            last = n
            continue
        if ":" in raw:
            name, value = raw.split(":", 1)
            current = name.strip().lower()
            fields[current] = (n, value.strip())
            first = first or n
            last = n
    return out


def parse_deb822(path: str, text: str) -> "list[Entry]":
    out = []
    for index, (first, last, f) in enumerate(stanzas(text), 1):
        def get(name: str, f=f) -> "tuple[str, ...]":
            return tuple(f.get(name, (0, ""))[1].split())
        enabled = as_bool(f.get("enabled", (0, "yes"))[1]) is not False
        options = tuple((_DEB822_TO_ONE[k], v) for k, (_n, v) in f.items() if k in _DEB822_TO_ONE)
        out.append(Entry(path, first, index, "deb822", enabled, get("types"), get("uris"), get("suites"),
                         get("components"), options, last))
    return out


def entries(text_of=None) -> "tuple[list[Entry], list[str]]":
    """Every entry of the sources, and the files BOB could not read."""
    from bob import config_files as C
    text_of = text_of or _read_text
    out: "list[Entry]" = []
    unread: "list[str]" = []
    for f in C.files("sources"):
        if f.kind != "apt_sources":
            continue
        text = text_of(str(f.path)) if f.state == "readable" else None
        if text is None:
            if f.state != "absent":
                unread.append(str(f.path))
            continue
        out += parse_deb822(str(f.path), text) if str(f.path).endswith(".sources") else parse_list(str(f.path), text)
    return out, unread


@dataclass
class Index:
    """One index as ``apt-cache policy`` gives it."""
    priority: int
    uri: str
    dist: str
    arch: str
    release: "dict[str, str]" = field(default_factory=dict)
    origin: str = ""

    @property
    def suite(self) -> str:
        return self.dist.split("/", 1)[0]

    @property
    def component(self) -> str:
        return self.dist.split("/", 1)[1] if "/" in self.dist else ""


@dataclass
class Policy:
    ok: bool
    reason: str = ""
    said: "list[str]" = field(default_factory=list)
    indexes: "list[Index]" = field(default_factory=list)
    #: (package, version, priority)
    pinned: "list[tuple[str, str, int]]" = field(default_factory=list)


_INDEX = re.compile(r"^\s*(-?\d+) (\S+) (\S+)(?: (\S+))? Packages$")
_PINNED = re.compile(r"^\s+(\S+) -> (\S+) with priority (-?\d+)$")


def parse_policy(out: str) -> "tuple[list[Index], list[tuple[str, str, int]]]":
    indexes: "list[Index]" = []
    pinned: "list[tuple[str, str, int]]" = []
    section = ""
    for line in out.splitlines():
        if line.startswith("Package files:"):
            section = "files"
            continue
        if line.startswith("Pinned packages:"):
            section = "pinned"
            continue
        if section == "files":
            m = _INDEX.match(line)
            if m:
                indexes.append(Index(int(m.group(1)), m.group(2).rstrip("/"), m.group(3), m.group(4) or ""))
            elif indexes and line.strip().startswith("release "):
                indexes[-1].release = dict(kv.split("=", 1) for kv in line.strip()[8:].split(",") if "=" in kv)
            elif indexes and line.strip().startswith("origin "):
                indexes[-1].origin = line.strip()[7:]
        elif section == "pinned":
            m = _PINNED.match(line)
            if m:
                pinned.append((m.group(1), m.group(2), int(m.group(3))))
    return indexes, pinned


def policy() -> Policy:
    import shutil
    if not shutil.which("apt-cache"):
        return Policy(False, "absent")
    code, out, err = _run(["apt-cache", "policy"])
    said = [ln for ln in err.splitlines() if ln.strip()]
    if code is None:
        return Policy(False, "timeout")
    if code != 0:
        return Policy(False, "failed", said[-6:])
    indexes, pinned = parse_policy(out)
    return Policy(True, "", said, indexes, pinned)


def read_entries() -> "tuple[set[str] | None, list[str]]":
    """The entries apt reads (``file:N``), from ``indextargets``; None: not
    measured, with apt's words."""
    import shutil
    if not shutil.which("apt-get"):
        return None, []
    code, out, err = _run(["apt-get", "-o", "Debug::NoLocking=1", "indextargets", "--no-release-info",
                           "--format", "$(SOURCESENTRY)"])
    said = [ln for ln in err.splitlines() if ln.strip()]
    if code != 0:
        return None, said[-6:]
    return {ln.strip() for ln in out.splitlines() if ln.strip()}, said


def priorities(e: Entry, indexes: "list[Index]") -> "list[Index]":
    """The indexes apt downloaded for *e*, with their priority."""
    uris = {u.rstrip("/") for u in e.uris}
    return [x for x in indexes if x.uri in uris and x.suite in e.suites
            and (not e.components or x.component in e.components)]


# --------------------------------------------------------------------------
# The pinning
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Pin:
    path: str
    number: int
    end: int
    package: str
    pin: str
    priority: str
    explanation: str = ""

    @property
    def specific(self) -> bool:
        """Names only (no * nor /regex/): apt lists them as pinned."""
        return all(not any(c in w for c in "*?[/") for w in self.package.split()) and bool(self.package)


def parse_prefs(path: str, text: str) -> "list[Pin]":
    out = []
    for first, last, f in stanzas(text):
        out.append(Pin(path, first, last, f.get("package", (0, ""))[1], f.get("pin", (0, ""))[1],
                       f.get("pin-priority", (0, ""))[1], f.get("explanation", (0, ""))[1]))
    return out


def pins(text_of=None) -> "tuple[list[Pin], list[str]]":
    """Every stanza of apt's preferences, in apt's order."""
    from bob import config_files as C
    text_of = text_of or _read_text
    out: "list[Pin]" = []
    unread: "list[str]" = []
    for f in C.files("sources"):
        if f.kind != "apt_prefs" or f.state == "absent":
            continue
        text = text_of(str(f.path)) if f.state == "readable" else None
        if text is None:
            unread.append(str(f.path))
            continue
        out += parse_prefs(str(f.path), text)
    return out, unread


_PIN_FIELD = {"a": "a", "archive": "a", "n": "n", "codename": "n", "v": "v", "version": "v", "o": "o",
              "origin": "o", "l": "l", "label": "l", "c": "c", "component": "c", "b": "b"}


def _glob(pattern: str, value: str) -> bool:
    return fnmatch.fnmatchcase(value, pattern.strip('"'))


def pin_matches(p: Pin, x: Index) -> "bool | None":
    """Whether the pin selects index *x*; None: a pin BOB does not evaluate
    (a version, a /regex/)."""
    words = p.pin.split(None, 1)
    if not words:
        return None
    kind, rest = words[0], words[1] if len(words) > 1 else ""
    if "/" in rest and rest.strip().startswith("/"):
        return None
    if kind == "origin":
        return _glob(rest.strip() or '""', x.origin)
    if kind != "release":
        return None
    for part in rest.split(","):
        if "=" not in part:
            if part.strip():
                return x.release.get("a") == part.strip() or x.release.get("v") == part.strip()
            continue
        k, v = part.split("=", 1)
        k = _PIN_FIELD.get(k.strip())
        if k is None:
            return None
        if not _glob(v.strip(), x.release.get(k, "")):
            return False
    return True


def pin_effect(p: Pin, pol: Policy) -> "tuple[list[Index], list[tuple[str, str, int]], bool]":
    """What apt applies for *p*: (the indexes the pin selects, the pinned
    versions of its packages, whether BOB could evaluate it)."""
    named = set(p.package.split())
    versions = [row for row in pol.pinned if row[0] in named] if p.specific else []
    if p.package.strip() != "*":
        return [], versions, p.specific
    selected, evaluated = [], True
    for x in pol.indexes:
        got = pin_matches(p, x)
        if got is None:
            evaluated = False
            break
        if got:
            selected.append(x)
    return selected, versions, evaluated


# --------------------------------------------------------------------------
# After a write: apt still reads its files
# --------------------------------------------------------------------------

CHECKS = ("conf", "sources", "prefs")


@dataclass
class Start:
    #: ok | failed | timeout | absent
    state: str
    code: "int | None" = None
    said: "list[str]" = field(default_factory=list)


def check(kind: str) -> Start:
    """apt reading its files again: its configuration (``apt-config dump``),
    its sources (``apt-get indextargets``), its preferences (``apt-cache
    policy``)."""
    import shutil
    argv = {"conf": ["apt-config", "dump"],
            "sources": ["apt-get", "-o", "Debug::NoLocking=1", "indextargets", "--no-release-info",
                        "--format", "$(SOURCESENTRY)"],
            "prefs": ["apt-cache", "policy"]}[kind]
    if not shutil.which(argv[0]):
        return Start("absent")
    code, _out, err = _run(argv)
    said = [ln for ln in err.splitlines() if ln.strip()]
    if code is None:
        return Start("timeout", None, said)
    return Start("ok" if code == 0 else "failed", code, said)


def check_all() -> "dict[str, Start]":
    return {k: check(k) for k in CHECKS}


def broken(before: "dict[str, Start]", after: "dict[str, Start]") -> "list[str]":
    """What apt read before the write and no longer does."""
    return [k for k in CHECKS if before.get(k, Start("ok")).state == "ok" and after[k].state in ("failed", "timeout")]


def new_words(before: "dict[str, Start]", after: "dict[str, Start]") -> "dict[str, list[str]]":
    out = {}
    for k in CHECKS:
        old = set(before.get(k, Start("ok")).said)
        fresh = [w for w in after[k].said if w not in old]
        if fresh:
            out[k] = fresh
    return out
