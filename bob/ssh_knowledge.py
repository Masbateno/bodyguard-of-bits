"""v0.48.0 (B-070) — what each sshd and ssh directive does, beside what this
host applies.

Asked by the user (4 December 2026): a knowledge base for the edit of the
configuration files, saying what each line is for, why use it, and its
dangers. Two halves, never mixed on the screen:

* **the documentation** — OpenSSH's manual pages (sshd_config(5) and
  ssh_config(5), read in OpenSSH 10.3 and 9.6): what the directive does, why
  use it, its dangers. The texts are in the locales (``ssh_kb.<side>.<name>``,
  ``.what``, ``.why``, ``.danger``); the rest (kind, accepted values, whether
  its lines add up, BOB's findings about it) in bob/data/ssh_directives.json.
  Phase 1 holds 62 directives, 71 since v0.53.0 (B-081); any other is said
  not yet in BOB's base, and its measured half is still shown.
* **what is measured here, at the moment**, as the calling account (never
  root): the installed version (``sshd -V``, ``ssh -V``); the compiled-in
  default (``sshd -T`` on an empty configuration, ``ssh -G -F /dev/null``);
  the value sshd applies (``sshd -T``), when this account may read every
  file; the lines that set the directive, in the order sshd (or ssh) reads
  them, each one said winning, without effect (and which line comes first),
  adding up, or inside its block; what ``sshd -t`` (``ssh -G``) says of one
  line alone.

Measured on 5 December 2026 (Linux Mint 22.3, OpenSSH 9.6p1, and in
containers of each distribution's own package: Debian 12 and 13, Ubuntu 24.04
and 26.04, Fedora 43 and 44, openSUSE Leap 16.0, Alpine 3.22 and 3.24, Kali
Rolling):

* ``sshd -T`` refuses an account other than root ("no hostkeys available")
  unless it is given a host key: BOB makes a throwaway one (``-h``), in a
  private directory removed afterwards; ``-h /dev/null`` is refused too.
* OpenSSH 9.6 (Ubuntu 24.04) refuses ``sshd -T`` while /run/sshd does not
  exist ("Missing privilege separation directory"), as before the service
  first ran. The default recorded for the same version is then shown, and
  said recorded, when every record of that version agrees.
* OpenSSH 10.6 prints the keywords in mixed case (``AddressFamily any``);
  10.0 prints ``without-password`` where 10.2 prints ``prohibit-password``.
* Several ``AllowUsers`` (``Port``…) lines add up (``sshd -T`` lists each);
  a ``Match`` or ``Host`` block opened in an included file ends with that
  file; a ``Match all`` value beats the global one, before it or after it.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "ssh_directives.json"
SIDES = ("sshd", "ssh")
TIMEOUT = 10
#: The destination ``ssh -G`` is asked about: a name that never resolves
#: (RFC 6761), with no configuration file that could match it.
_PROBE_HOST = "kb.invalid"
#: Lines never checked alone: a block (``Match exec`` would run a command),
#: an Include (it reads other files).
_STRUCTURE = ("match", "host", "include")
_UNKNOWN = "Bad configuration option"
_DEPRECATED = "Deprecated option"


@dataclass(frozen=True)
class Directive:
    side: str
    name: str
    kind: str
    values: "tuple[str, ...]" = ()
    many: str = "first"
    findings: "tuple[str, ...]" = ()
    aliases: "tuple[str, ...]" = ()
    value_synonyms: "tuple[tuple[str, str], ...]" = ()

    @property
    def key(self) -> str:
        return self.name.lower()

    def names(self) -> "tuple[str, ...]":
        return (self.key,) + tuple(a.lower() for a in self.aliases)

    def text_key(self, part: str) -> str:
        return f"ssh_kb.{self.side}.{self.key}.{part}"


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


def directives(side: str) -> "list[Directive]":
    """The base's directives of *side*, in the order the index shows them."""
    return [Directive(side, e["name"], e["kind"], tuple(e.get("values", ())), e.get("many", "first"),
                      tuple(e.get("findings", ())), tuple(e.get("aliases", ())),
                      tuple(sorted(e.get("value_synonyms", {}).items())))
            for e in _data()[side]]


def lookup(side: str, name: str) -> "Directive | None":
    low = name.lower()
    return next((d for d in directives(side) if low in d.names()), None)


# --------------------------------------------------------------------------
# Lines, in the order the tool reads them
# --------------------------------------------------------------------------

_KEYWORD = re.compile(r"^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+|$)(.*)$")


def parse_line(raw: str) -> "tuple[str, str] | None":
    """(keyword as written, value) of one configuration line; None for a
    blank line or a comment. ``Key value`` and ``Key=value`` (both manual
    pages); an unquoted ``#`` ends the value (measured with ``sshd -T``)."""
    from bob.checks.ssh._parsers import _strip_inline_comment
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    m = _KEYWORD.match(s)
    if not m:
        return None
    return m.group(1), _strip_inline_comment(m.group(2)).strip()


@dataclass
class Line:
    path: str
    number: int
    text: str
    keyword: str
    value: str
    #: "" for the global section, else the block's header ("Match User ann",
    #: "Host web"; an inner block of an Include inside a block: "A + B").
    block: str = ""
    block_at: "tuple[str, int] | None" = None


@dataclass
class Reading:
    lines: "list[Line]" = field(default_factory=list)
    #: The files read first (sshd: its main file; ssh: ~/.ssh/config, then
    #: /etc/ssh/ssh_config).
    roots: "list[str]" = field(default_factory=list)
    #: Files the tool reads that BOB could not read (the lines they hold are
    #: unknown: said, never guessed).
    unread: "list[str]" = field(default_factory=list)


def read_order(side: str, roots: "list[str]", text_of, includes_of) -> Reading:
    """Every line of *roots* and of the files their ``Include`` lines name,
    in the order the tool reads them: an included file's lines at the place
    of its Include. *text_of(path)* is the text or None (unread);
    *includes_of(path, pattern)* the files a pattern names, in order."""
    out = Reading(roots=list(roots))
    opens = ("match", "host") if side == "ssh" else ("match",)

    def walk(path: str, outer: str, outer_at, depth: int) -> None:
        if depth > 8:
            return
        text = text_of(path)
        if text is None:
            out.unread.append(path)
            return
        block, at = outer, outer_at
        for n, raw in enumerate(text.splitlines(), 1):
            parsed = parse_line(raw)
            if parsed is None:
                continue
            keyword, value = parsed
            low = keyword.lower()
            if low in opens:
                header = f"{keyword} {value}".strip()
                block = header if not outer else f"{outer} + {header}"
                at = (path, n)
            out.lines.append(Line(path, n, raw.rstrip("\n"), keyword, value, block, at))
            if low == "include":
                for pattern in value.split():
                    for inc in includes_of(path, pattern):
                        walk(inc, block, at, depth + 1)

    for root in roots:
        walk(root, "", None, 0)
    return out


@dataclass
class Said:
    line: Line
    #: wins | overridden | adds | in_block | match_all | structure | listed
    state: str
    by: "Line | None" = None


def _covers_all(side: str, block: str) -> bool:
    low = block.strip().lower()
    return low == "" or low == "match all" or (side == "ssh" and low == "host *")


def verdicts(side: str, names: "tuple[str, ...]", many: str, reading: Reading) -> "list[Said]":
    """What each line setting the directive does, by the reading rules of
    the manual pages: the first value obtained wins (a later one has no
    effect); lines of a directive that adds up each add; a value in a block
    applies to what the block takes; ``Match all`` beats the global value
    (measured, see the module)."""
    mine = [ln for ln in reading.lines if ln.keyword.lower() in names]
    if many == "block":
        return [Said(ln, "structure") for ln in mine]
    if many == "unknown":
        # Not in the base: whether its lines add up (SendEnv) or the first
        # wins is not known to BOB — listed in reading order, no verdict.
        return [Said(ln, "listed") for ln in mine]
    out: "list[Said]" = []
    if side == "sshd":
        match_all = next((ln for ln in mine if ln.block.strip().lower() == "match all"), None)
        first_global = None
        first_in: "dict[tuple, Line]" = {}
        seen_match_all = False
        for ln in mine:
            if ln is match_all:
                seen_match_all = True
            if many == "append" and not ln.block:
                out.append(Said(ln, "adds"))
                continue
            if not ln.block:
                if match_all is not None and many != "append":
                    out.append(Said(ln, "overridden", match_all))
                elif first_global is None:
                    first_global = ln
                    out.append(Said(ln, "wins"))
                else:
                    out.append(Said(ln, "overridden", first_global))
                continue
            earlier = first_in.get(ln.block_at)
            if earlier is not None and many != "append":
                out.append(Said(ln, "overridden", earlier))
                continue
            first_in.setdefault(ln.block_at, ln)
            if ln is match_all:
                out.append(Said(ln, "match_all"))
            elif seen_match_all and match_all is not None and many != "append":
                out.append(Said(ln, "overridden", match_all))
            else:
                out.append(Said(ln, "in_block"))
        return out
    first_cover = None
    first_in = {}
    for ln in mine:
        if many == "append":
            out.append(Said(ln, "adds"))
            continue
        if first_cover is not None:
            out.append(Said(ln, "overridden", first_cover))
            continue
        if _covers_all(side, ln.block):
            first_cover = ln
            out.append(Said(ln, "wins"))
            continue
        earlier = first_in.get(ln.block_at)
        if earlier is not None:
            out.append(Said(ln, "overridden", earlier))
            continue
        first_in[ln.block_at] = ln
        out.append(Said(ln, "in_block"))
    return out


def winner(said: "list[Said]") -> "list[str] | None":
    """The value the lines give every session (sshd) — the Match all one,
    else the global winner, else every line that adds; None when no line
    sets it for everyone (the default applies)."""
    for state in ("match_all", "wins"):
        hit = next((s for s in said if s.state == state), None)
        if hit is not None:
            return [hit.line.value]
    adds = [s.line.value for s in said if s.state == "adds"]
    return adds or None


# --------------------------------------------------------------------------
# Measured, at the moment, as the calling account
# --------------------------------------------------------------------------

def _run(argv: "list[str]") -> "tuple[int | None, str, str]":
    """(exit code, stdout, stderr) — no terminal given (stdin from /dev/null),
    the C locale, its own session; (None, "", reason) when it could not run."""
    from bob.checks._run import _C_LOCALE_ENV
    try:
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=TIMEOUT, env=_C_LOCALE_ENV, start_new_session=True)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "", str(exc)
    return proc.returncode, proc.stdout, proc.stderr


def _sshd() -> "str | None":
    return shutil.which("sshd") or ("/usr/sbin/sshd" if os.path.exists("/usr/sbin/sshd") else None)


def _binary(side: str) -> "str | None":
    return _sshd() if side == "sshd" else shutil.which("ssh")


@contextmanager
def _workdir():
    """A private directory (0700), removed afterwards."""
    path = tempfile.mkdtemp(prefix="bob-kb-")
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def _host_key(work: str) -> "str | None":
    """A throwaway host key in *work* (``sshd -T`` needs one, see the module)."""
    key = os.path.join(work, "host_key")
    code, _out, _err = _run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "bob-throwaway", "-f", key])
    return key if code == 0 else None


def version(side: str) -> str:
    """The installed version, as the binary prints it ("" when it said
    nothing)."""
    binary = _binary(side)
    if not binary:
        return ""
    _code, out, err = _run([binary, "-V"])
    first = (err or out).strip().splitlines()
    return first[0].split(",")[0].strip() if first else ""


@dataclass
class Measure:
    ok: bool
    values: "dict[str, list[str]]" = field(default_factory=dict)
    #: no_binary | no_keygen | privsep | failed
    reason: str = ""
    #: The tool's own last line when it refused.
    said: str = ""


def _dump(text: str) -> "dict[str, list[str]]":
    values: "dict[str, list[str]]" = {}
    for line in text.splitlines():
        key, _sep, value = line.partition(" ")
        if key:
            values.setdefault(key.lower(), []).append(value.strip())
    return values


def _refused(code, err: str) -> Measure:
    last = next((ln.strip() for ln in reversed(err.splitlines()) if ln.strip()), "")
    reason = "privsep" if "privilege separation directory" in err else "failed"
    return Measure(False, reason=reason, said=last or (f"exit {code}" if code is not None else ""))


def _dump_of(side: str, config: str) -> Measure:
    binary = _binary(side)
    if not binary:
        return Measure(False, reason="no_binary")
    if side == "ssh":
        code, out, err = _run([binary, "-G", "-F", config, _PROBE_HOST])
        return Measure(True, _dump(out)) if code == 0 and out.strip() else _refused(code, err)
    with _workdir() as work:
        key = _host_key(work)
        if key is None:
            return Measure(False, reason="no_keygen")
        code, out, err = _run([binary, "-T", "-f", config, "-h", key])
    return Measure(True, _dump(out)) if code == 0 and out.strip() else _refused(code, err)


def defaults(side: str) -> Measure:
    """The compiled-in defaults of the installed version: an empty
    configuration."""
    return _dump_of(side, os.devnull)


def applied(main: str) -> Measure:
    """What sshd applies with *main* (its global section), as this account
    reads the files."""
    return _dump_of("sshd", main)


def applied_host() -> Measure:
    """v0.48.0 — what sshd applies with this host's main file, the one of
    BOB's own list (``config_files.main_path``): never a path sent by the
    child. Under ``sudo bob`` a collection of root's, which reads every
    included file — measured on Ubuntu 26.04 (5 December 2026): as the
    calling account, ``50-cloud-init.conf`` (0600 root) made ``sshd -T``
    fail, and the form showed no applied value."""
    from bob import config_files as C
    main = C.main_path("ssh")
    if main is None:
        return Measure(False, reason="no_config")
    return applied(str(main))


@dataclass
class Check:
    #: accepted | unknown | deprecated | refused | not_run
    state: str
    messages: "list[str]" = field(default_factory=list)


def check_line(side: str, text: str) -> Check:
    """What ``sshd -t`` (``ssh -G``) says of *text* alone, in a file of its
    own: only the lines naming that file (the tool's verdict on the line)."""
    parsed = parse_line(text)
    if parsed is None or parsed[0].lower() in _STRUCTURE:
        return Check("not_run")
    binary = _binary(side)
    if not binary:
        return Check("not_run", [])
    with _workdir() as work:
        conf = os.path.join(work, "line.conf")
        with open(conf, "w", encoding="utf-8") as fh:
            fh.write(text.strip() + "\n")
        if side == "sshd":
            key = _host_key(work)
            if key is None:
                return Check("not_run")
            code, _out, err = _run([binary, "-t", "-f", conf, "-h", key])
        else:
            code, _out, err = _run([binary, "-G", "-F", conf, _PROBE_HOST])
    mine = [re.sub(re.escape(conf) + r":?\s*", "", ln).strip() for ln in err.splitlines() if conf in ln]
    mine = [m for m in mine if not m.startswith("terminating")]
    if any(_UNKNOWN in m for m in mine):
        return Check("unknown", mine)
    if any(_DEPRECATED in m for m in mine):
        return Check("deprecated", mine)
    if code != 0:
        others = [ln.strip() for ln in err.splitlines() if ln.strip()]
        return Check("refused", mine or others[-1:])
    return Check("accepted", mine)


# --------------------------------------------------------------------------
# The defaults recorded on 5 December 2026
# --------------------------------------------------------------------------

def recorded(side: str, key: str) -> "list[tuple[str, str, str | None]]":
    """(where, ssh -V version, value) of every record; value None when that
    version does not print the directive."""
    return [(r["where"], r["ssh_version"], r[side].get(key)) for r in _data().get("recorded", [])
            if key in r[side]]


def recorded_for(side: str, key: str, ssh_version: str) -> "tuple[str | None, list[str]]":
    """The value recorded for this exact version when every record of it
    agrees, and where it was recorded; (None, []) otherwise."""
    rows = [(where, value) for where, ver, value in recorded(side, key) if ver == ssh_version]
    values = {value for _where, value in rows}
    if len(values) != 1 or None in values:
        return None, []
    return values.pop(), [where for where, _value in rows]


def varies(d: Directive) -> "list[tuple[str, list[str]]]":
    """(value, where) for each value the records hold, when they differ as
    values — two spellings of one value (``without-password``, printed by
    10.0, and ``prohibit-password``) are not a difference."""
    syn = dict(d.value_synonyms)
    groups: "dict[str, list[str]]" = {}
    shown: "dict[str, str]" = {}
    for where, _ver, value in recorded(d.side, d.key):
        norm = syn.get((value or "").lower(), (value or "").lower())
        groups.setdefault(norm, []).append(where)
        shown.setdefault(norm, value if value is not None else "")
    return sorted((shown[k], v) for k, v in groups.items()) if len(groups) > 1 else []


# --------------------------------------------------------------------------
# A value as sshd reads it
# --------------------------------------------------------------------------

_TIME = re.compile(r"(\d+)([smhdwSMHDW]?)")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def seconds(value: str) -> "int | None":
    """sshd_config(5), TIME FORMATS: ``90``, ``1m30s``…; None if not one."""
    v = value.strip()
    if not v or _TIME.sub("", v):
        return None
    return sum(int(n) * _UNITS[u.lower()] for n, u in _TIME.findall(v))


def same(d: "Directive | None", a: str, b: str) -> "bool | None":
    """Whether two spellings are one value for sshd; None when BOB does not
    compare that kind (lists with +/-/^, paths, patterns: both are shown)."""
    if d is None or d.kind not in ("yesno", "choice", "number", "time"):
        return None
    syn = dict(d.value_synonyms)

    def norm(v: str) -> "str | int | None":
        v = v.strip().strip('"').lower()
        if d.kind == "time":
            return seconds(v)
        return syn.get(v, v)

    return norm(a) == norm(b)


# --------------------------------------------------------------------------
# The files, as --manage-config lists them
# --------------------------------------------------------------------------

def reading(side: str, files, text_of) -> Reading:
    """The lines of *side*'s files (``config_files.files("ssh")``): sshd's
    main file; for ssh the account's ~/.ssh/config, then /etc/ssh/ssh_config
    (ssh_config(5): the user's file first). *text_of(File)* is its text or
    None."""
    from bob import config_files as C
    by_path = {str(f.path): f for f in files}
    if side == "sshd":
        roots = [str(f.path) for f in files if f.role == "main"]
        kinds = ("sshd",)
    else:
        roots = [str(f.path) for f in files if f.role == "own" and f.kind == "ssh"]
        roots += [str(f.path) for f in files if f.role == "client"]
        kinds = ("ssh",)

    def text(path: str) -> "str | None":
        f = by_path.get(path)
        if f is not None and f.kind in kinds and f.state == "absent":
            return ""           # measured absent: no line, and not "unread" (a refusal is not an absence)
        if f is None or f.kind not in kinds or f.state != "readable":
            return None
        return text_of(f)

    own_base = next((Path(f.path).parent for f in files if f.role == "own" and f.kind == "ssh"), None)

    def includes(parent: str, pattern: str) -> "list[str]":
        p = by_path.get(parent)
        # Relative patterns: under ~/.ssh for the account's files, /etc/ssh
        # for the system's (the manual pages; config_files._ssh_includes).
        base = own_base if p is not None and p.own and own_base is not None else C._SSH_DIR
        full = os.path.expanduser(pattern if pattern.startswith(("/", "~")) else str(base / pattern))
        return [str(f.path) for f in files if f.via == parent and fnmatch.fnmatchcase(str(f.path), full)]

    return read_order(side, roots, text, includes)


# --------------------------------------------------------------------------
# One panel's facts
# --------------------------------------------------------------------------

@dataclass
class Facts:
    side: str
    #: The directive as asked (its canonical spelling when in the base).
    name: str
    directive: "Directive | None"
    version: str
    default: Measure
    #: When the default could not be measured: the value recorded for the
    #: same version, and where (see :func:`recorded_for`).
    default_recorded: "tuple[str | None, list[str]]"
    #: sshd only: what it applies (ssh's depends on the destination).
    applied: "Measure | None"
    said: "list[Said]"
    unread: "list[str]"
    #: The line the panel was opened on, its verdict, what sshd -t says of it.
    line: "Line | None" = None
    line_said: "Said | None" = None
    check: "Check | None" = None


def facts(side: str, name: str, read: Reading, line: "Line | None" = None) -> Facts:
    """Everything the panel of *name* shows, measured now. The host key
    ``sshd -T`` prints is BOB's throwaway one: never shown as a value."""
    d = lookup(side, name)
    key = d.key if d else name.lower()
    names = d.names() if d else (key,)
    ver = version(side)
    if key == "hostkey":
        default, rec, app = Measure(False, reason="throwaway"), (None, []), None
        if side == "sshd":
            app = Measure(False, reason="throwaway")
    else:
        default = defaults(side)
        rec = (None, [])
        if not default.ok:
            from_ssh = version("ssh")
            rec = recorded_for(side, key, from_ssh) if from_ssh else (None, [])
        app = None
        if side == "sshd" and read.roots:
            from bob import config_files as C
            main = C.main_path("ssh")
            # The host's main file: root's measure under sudo bob (applied_host).
            app = applied_host() if main is not None and read.roots[0] == str(main) else applied(read.roots[0])
    said = verdicts(side, names, d.many if d else "unknown", read)
    line_said = None
    if line is not None:
        line_said = next((s for s in said if s.line.path == line.path and s.line.number == line.number), None)
    return Facts(side, d.name if d else name, d, ver, default, rec, app, said, list(read.unread),
                 line, line_said, check_line(side, line.text) if line is not None else None)
