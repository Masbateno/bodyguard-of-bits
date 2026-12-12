"""v0.50.0 (B-079) — what each Samba parameter does, beside what Samba
applies on this host.

Asked by the user (6 December 2026): "tu enchaîneras sur apt et samba",
after the SSH, Bash and APT panels; decided with the user the same day: the
parameters of [global] and of the shares are edited, and a share may be
created or removed; the edit is made in place in smb.conf (Samba reads no
folder of fragments on its own: an include names each file); after a write ``testparm`` reads the files again, the
former text back at once if it no longer loads them, then the reload of
smbd proposed. Two halves, never mixed on the screen:

* **the documentation** — smb.conf(5): what a parameter does, why use it,
  its dangers. The texts are in the locales (``samba_kb.<key>.what``,
  ``.why``, ``.danger``); the rest in bob/data/samba_settings.json.
* **what Samba applies here, at the moment**, asked of ``testparm -s -v``
  as the calling account: every parameter of [global] with its value,
  defaults included, then each share with what differs from [global]. BOB
  reads the files too, as Samba does (bob/checks/samba.py's rules: a
  backslash joins the next line, ``#`` and ``;`` start a comment, the last
  assignment wins whatever its spelling, an include is read in place), to
  say which line gives a value.

Measured with testparm 4.19.5 (6 December 2026):

* a share is printed with only what differs from [global] — what it
  applies is its own value, else [global]'s;
* a share parameter set in [global] reaches the shares declared **after**
  that line only: ``guest ok = yes`` in a second [global] at the end of the
  file changed no share (each was printed with the former value);
* a global parameter set in a share is ignored and testparm still exits 0
  ("Global parameter … found in service section!");
* an invalid value (``server signing = maybe``, ``create mask = 99x``)
  stops testparm (exit 1, "Error loading services"); an unknown parameter
  is ignored with exit 0 ("Ignoring unknown parameter");
* an include that is missing is skipped; one the account cannot read stops
  testparm (exit 1) — the file is named, never taken for absent;
* testparm rewrites some values: ``mandatory`` is shown ``required``,
  ``auto`` and ``yes`` ``if_required``, ``off`` and ``disabled`` ``No``,
  ``ntlm auth = yes`` ``ntlmv1-permitted``, ``SMB3_11`` ``SMB3`` and
  ``SMB2_10`` ``SMB2`` (the same dialects); a list is shown with single
  spaces (commas dropped); a mask with four digits;
* ``log level`` is always shown 1 by testparm, whatever the file says: it is
  left out of the base (nothing measured could be shown beside it).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "samba_settings.json"
TIMEOUT = 20
GROUPS = ("protocol", "auth", "guest", "network", "share")
_TRUE = ("yes", "true", "1", "on")
_FALSE = ("no", "false", "0", "off")
#: What testparm prints around its answer, on stderr (not a fault).
_NOISE = ("Load smb config files from", "Loaded services file OK", "Weak crypto is allowed",
          "Server role:", "Press enter")


def norm(name: str) -> str:
    """A parameter's or a section's name as Samba matches it: case and
    whitespace do not count (smb.conf(5); bob/checks/samba.py)."""
    return re.sub(r"\s+", "", name).lower()


def section_name(raw: str) -> str:
    """A section's name as Samba stores it: internal whitespace folded."""
    return " ".join(raw.split()).lower()


@dataclass(frozen=True)
class Setting:
    key: str
    name: str
    group: str
    #: global (only in [global]) | share (a share; [global] for the shares after it)
    scope: str
    #: bool | choice | account | list | path | text | mask
    type: str
    values: "tuple[str, ...]" = ()
    #: the spellings Samba stores as another value (lower case)
    same: "tuple[tuple[str, str], ...]" = ()
    aliases: "tuple[str, ...]" = ()
    inverted: "tuple[str, ...]" = ()
    editable: bool = True
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"samba_kb.{self.key}.{part}"

    @property
    def names(self) -> "tuple[str, ...]":
        return (norm(self.name),) + tuple(norm(a) for a in self.aliases)

    @property
    def low(self) -> str:
        return norm(self.name)


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def settings() -> "list[Setting]":
    """The base's parameters, in the order the screens show them."""
    return [Setting(e["key"], e["name"], e["group"], e["scope"], e["type"], tuple(e.get("values", ())),
                    tuple(sorted(e.get("same", {}).items())), tuple(e.get("aliases", ())),
                    tuple(e.get("inverted", ())), e.get("editable", True), tuple(e.get("findings", ())))
            for e in _data()["settings"]]


def lookup(name: str) -> "Setting | None":
    """A parameter of the base by its key, its name or one of its aliases."""
    low = norm(name)
    return next((s for s in settings() if name.strip() == s.key or low in s.names), None)


def for_section(section: str) -> "list[Setting]":
    """The parameters that may be set in *section*: all of them in [global],
    the share ones elsewhere."""
    return [s for s in settings() if section == "global" or s.scope == "share"]


def as_bool(value: "str | None") -> "bool | None":
    if value is None:
        return None
    v = value.strip().lower()
    return True if v in _TRUE else False if v in _FALSE else None


def canon(s: Setting, value: str) -> str:
    """*value* as testparm prints it, made comparable."""
    v = value.strip()
    if s.type == "bool":
        b = as_bool(v)
        return v.lower() if b is None else ("yes" if b else "no")
    if s.type == "choice":
        low = v.lower()
        return dict(s.same).get(low, low)
    if s.type == "mask":
        try:
            return format(int(v, 8), "04o")
        except ValueError:
            return v
    if s.type == "list":
        return " ".join(w for w in re.split(r"[\s,]+", v) if w)
    return v


def same(s: Setting, a: "str | None", b: "str | None") -> bool:
    if a is None or b is None:
        return a is None and b is None
    return canon(s, a) == canon(s, b)


# --------------------------------------------------------------------------
# smb.conf, read as Samba reads it
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Line:
    """One assignment Samba reads: ``name = value``, its section, its file."""
    path: str
    number: int
    #: the section's name, folded (``global``, a share's)
    section: str
    name: str
    value: str
    #: the last line it spans (a backslash joins the next line)
    end: int

    @property
    def low(self) -> str:
        return norm(self.name)

    @property
    def simple(self) -> bool:
        return self.end == self.number


@dataclass
class Reading:
    """The files as Samba reads them: the assignments in order, where each
    section is first declared (an index into *lines*), the files the
    account could not read, the includes not followed (one per client)."""
    lines: "list[Line]" = field(default_factory=list)
    declared: "dict[str, int]" = field(default_factory=dict)
    #: the sections, in the order of their first declaration, as written
    shown: "dict[str, str]" = field(default_factory=dict)
    #: where each section is first declared (``file:line`` of its header)
    where: "dict[str, str]" = field(default_factory=dict)
    unread: "list[str]" = field(default_factory=list)
    per_client: "list[str]" = field(default_factory=list)


def _read_text(path: str) -> "str | None":
    from bob._atomic import read_text_capped
    try:
        return read_text_capped(Path(path), encoding="utf-8")
    except FileNotFoundError:
        return None


def read(main: str, text_of=None) -> Reading:
    """The files from *main* on, as Samba reads them (includes in place;
    ``%h`` is the host's name, any other substitution names a file per
    client: said, not followed)."""
    text_of = text_of or _read_text
    r = Reading()
    state = {"section": None}

    def feed(path: str, seen: frozenset) -> None:
        try:
            text = text_of(path)
        except OSError:
            r.unread.append(path)
            return
        if text is None:
            return
        raw = text.splitlines()
        n = 0
        while n < len(raw):
            start = n + 1
            line = raw[n]
            while line.endswith("\\") and n + 1 < len(raw):
                n += 1
                line = line[:-1] + raw[n]
            end = n + 1
            n += 1
            line = line.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                name = section_name(line[1:].split("]", 1)[0])
                state["section"] = name
                if name not in r.declared:
                    r.declared[name] = len(r.lines)
                    r.shown[name] = " ".join(line[1:].split("]", 1)[0].split())
                    r.where[name] = f"{path}:{start}"
                continue
            if "=" not in line:
                continue
            key, _eq, value = line.partition("=")
            if not key.strip():
                continue
            value = value.strip()
            if norm(key) == "include":
                if "%" in value:
                    import socket
                    expanded = value.replace("%h", socket.gethostname())
                    if "%" in expanded:
                        r.per_client.append(f"{path}:{start}")
                        continue
                    value = expanded
                if value and value not in seen and len(seen) <= 16:
                    feed(value, seen | {value})
                continue
            if state["section"] is None:
                continue
            r.lines.append(Line(path, start, state["section"], key.strip(), value, end))

    feed(main, frozenset({main}))
    return r


def events(s: Setting, reading: Reading, section: str) -> "list[Line]":
    """The lines of *section* that set *s*, in Samba's order."""
    return [ln for ln in reading.lines if ln.section == section and ln.low in s.names]


def inherited(s: Setting, reading: Reading, share: str) -> "list[Line]":
    """The lines of [global] read before *share* is declared that set *s*: a
    share parameter there is the share's own default (measured)."""
    if s.scope != "share" or share == "global" or share not in reading.declared:
        return []
    upto = reading.declared[share]
    return [ln for ln in reading.lines[:upto] if ln.section == "global" and ln.low in s.names]


def read_value(s: Setting, evs: "list[Line]") -> "str | None":
    """The value the last of *evs* gives *s* (an inverted alias turned)."""
    if not evs:
        return None
    last = evs[-1]
    if last.low in {norm(a) for a in s.inverted}:
        b = as_bool(last.value)
        return last.value if b is None else ("No" if b else "Yes")
    return last.value


# --------------------------------------------------------------------------
# testparm's answer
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


def _said(err: str) -> "list[str]":
    return list(dict.fromkeys(ln.strip() for ln in err.splitlines()
                              if ln.strip() and not ln.strip().startswith(_NOISE)))


@dataclass
class Measure:
    ok: bool
    #: "" | failed | timeout | absent
    reason: str = ""
    said: "list[str]" = field(default_factory=list)
    #: section (folded) → {parameter (normed) → value as testparm prints it}
    sections: "dict[str, dict[str, str]]" = field(default_factory=dict)
    #: the sections in testparm's order, as it names them
    order: "list[str]" = field(default_factory=list)


def parse_dump(out: str) -> "tuple[dict[str, dict[str, str]], list[str]]":
    sections: "dict[str, dict[str, str]]" = {}
    order: "list[str]" = []
    current = None
    for line in out.splitlines():
        if line.startswith("["):
            raw = line[1:].split("]", 1)[0]
            current = sections.setdefault(section_name(raw), {})
            order.append(raw)
            continue
        if current is None or "=" not in line:
            continue
        key, _eq, value = line.partition("=")
        current[norm(key)] = value.strip()
    return sections, order


def measure(main: str) -> Measure:
    """``testparm -s -v`` on *main*, as the calling account."""
    import shutil
    if not shutil.which("testparm"):
        return Measure(False, "absent")
    code, out, err = _run(["testparm", "-s", "-v", main])
    if code is None:
        return Measure(False, "timeout")
    if code != 0:
        return Measure(False, "failed", _said(err) or [f"exit {code}"])
    sections, order = parse_dump(out)
    return Measure(True, "", _said(err), sections, order)


def applied(s: Setting, m: Measure, section: str) -> "str | None":
    """What Samba applies for *s* in *section*: the share's own value, else
    [global]'s (a global parameter is [global]'s everywhere)."""
    glob = m.sections.get("global", {})
    if section == "global" or s.scope == "global":
        return glob.get(s.low)
    return m.sections.get(section, {}).get(s.low, glob.get(s.low))


def shares(m: Measure) -> "list[str]":
    """The shares testparm loads, as it names them."""
    return [name for name in m.order if section_name(name) != "global"]


@dataclass
class Facts:
    setting: Setting
    section: str
    measure: Measure
    lines: "list[Line]"
    inherited: "list[Line]"
    applied: "str | None"
    read: "str | None"
    agree: bool


def facts(s: Setting, section: str, m: Measure, reading: Reading) -> Facts:
    evs = events(s, reading, section)
    inh = inherited(s, reading, section)
    got = applied(s, m, section) if m.ok else None
    read_v = read_value(s, evs) if evs else read_value(s, inh)
    if not m.ok or (not evs and not inh):
        # No line sets it: what testparm prints is Samba's own default.
        agree = True
    else:
        agree = same(s, read_v, got)
    return Facts(s, section, m, evs, inh, got, read_v, agree)


def changes(before: Measure, after: Measure) -> "list[tuple[str, str, str | None, str | None]]":
    """What Samba would apply differently: (section, parameter, before,
    after) for the parameters of the base, a share added or removed with
    None on its side."""
    out = []
    names = list(dict.fromkeys(list(before.sections) + list(after.sections)))
    for sec in names:
        if sec not in after.sections:
            out.append((sec, "", "", None))
            continue
        if sec not in before.sections:
            out.append((sec, "", None, ""))
            continue
        for s in for_section(sec):
            a, b = applied(s, before, sec), applied(s, after, sec)
            if not same(s, a, b):
                out.append((sec, s.name, a, b))
    return out


def predict(main: str, new_text: str) -> Measure:
    """What testparm makes of *new_text* in place of *main* — read from a
    copy, as the calling account; the includes are the host's."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="bob-smb-") as work:
        copy = os.path.join(work, os.path.basename(main) or "smb.conf")
        with open(copy, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        return measure(copy)


# --------------------------------------------------------------------------
# After a write: testparm reads the files again
# --------------------------------------------------------------------------

@dataclass
class Start:
    #: ok | failed | timeout | absent
    state: str
    code: "int | None" = None
    said: "list[str]" = field(default_factory=list)


def check(main: str) -> Start:
    """``testparm -s`` reading the files again, as the calling account."""
    import shutil
    if not shutil.which("testparm"):
        return Start("absent")
    code, _out, err = _run(["testparm", "-s", main])
    if code is None:
        return Start("timeout")
    return Start("ok" if code == 0 else "failed", code, _said(err))


def broken(before: Start, after: Start) -> bool:
    """testparm loaded the files before the write and no longer does."""
    return before.state == "ok" and after.state in ("failed", "timeout")


def new_words(before: Start, after: Start) -> "list[str]":
    old = set(before.said)
    return [w for w in after.said if w not in old]
