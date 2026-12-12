"""v0.50.0 (B-077) — what each bash setting does, beside what bash applies
for this account.

Asked by the user (6 December 2026): "the equivalent of what was done for
ssh, but for bash". Two halves, never mixed on the screen, as for SSH
(bob/ssh_knowledge.py):

* **the documentation** — bash(1), read for bash 5.2 and 5.3: what the
  setting does, why use it, its dangers. The texts are in the locales
  (``bash_kb.<key>.what``, ``.why``, ``.danger``); the rest (kind, type,
  bash's own default, BOB's findings about it, the values recorded on each
  distribution) in bob/data/bash_settings.json.
* **what is measured here, at the moment**, as the calling account (never
  root reading another account's files): bash run twice, the way a login
  starts it (``bash --login -i``: a console, an SSH session) and the way a
  terminal window does (``bash -i``), its standard input closed, the
  environment emptied but for HOME, USER, LOGNAME, SHELL, TERM=dumb and the
  PATH a login gives, ten seconds at most. Its own words then say each
  value; its trace (``-x``, with ``PS4`` naming the file and the line) says
  which files it read, in which order, and which lines it ran.

Measured on 6 December 2026 (the workstation, bash 5.2.21; containers of
Debian 12 and 13, Ubuntu 22.04 and 24.04, Fedora 43 and 44, Kali Rolling,
Arch Linux, Linux Mint 22.3):

* with ``-c``, bash does not give HISTSIZE and HISTFILESIZE its defaults
  (500, then HISTSIZE's value): it does so after the startup files, in a
  shell that reads commands from a terminal — measured under a terminal, an
  empty HISTSIZE came back 500. A value no file sets is therefore said
  unset, with bash's default from its manual, said as such;
* ``-c`` never writes the history file (``~/.bash_history`` unchanged),
  where a terminal's ``exit`` writes it;
* bash run as root ignores ``PS4`` from its environment (Debian 13): the
  values are measured, the lines that set them are not known, and said so;
* the trace shows ``PATH=… type x`` (an assignment before a command, which
  lasts that command only) as two commands: such a line is read in its file
  and never taken for a setting;
* the trace holds every command of the startup files: it stays in memory,
  only the lines of the settings in the base are kept, and it is never
  written or shown whole (a startup file may export a secret).

A setting no file sets keeps what the session gave it (umask from PAM,
``ulimit -c`` from the limits of the service that opened the session): said
"inherited".
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import shutil
import signal
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DATA_FILE = Path(__file__).parent / "data" / "bash_settings.json"
CONTEXTS = ("login", "terminal")
TIMEOUT = 10
#: The most of the trace BOB keeps (bash-completion alone writes ~250 kB).
_OUT_MAX = 8 << 20
#: bash's own words when it has no terminal: not the account's files'.
_NOISE = ("cannot set terminal process group", "no job control in this shell")
_SEP = "\x1f"
_PS4 = "+" + _SEP + "${BASH_SOURCE}" + _SEP + "${LINENO}" + _SEP + " "
_TRACE = re.compile(r"^(\++)" + _SEP + "([^" + _SEP + "]*)" + _SEP + r"(\d+)" + _SEP + " (.*)$")
_LOGIN_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"


@dataclass(frozen=True)
class Setting:
    key: str
    name: str
    #: var | shopt | set | umask | core
    kind: str
    group: str
    #: number | list | text | onoff | octal | core
    type: str
    values: "tuple[str, ...]" = ()
    #: bash's own default (its manual); None: none (unset), or not bash's.
    default: "str | None" = None
    #: "" | after_files (set after the startup files) | inherited
    default_note: str = ""
    export: bool = False
    editable: bool = True
    findings: "tuple[str, ...]" = ()

    def text_key(self, part: str) -> str:
        return f"bash_kb.{self.key}.{part}"


_CACHE: "dict | None" = None


def _data() -> dict:
    global _CACHE
    if _CACHE is None:
        _CACHE = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    return _CACHE


GROUPS = ("history", "session", "safety", "comfort")


def settings() -> "list[Setting]":
    """The base's settings, in the order the screens show them."""
    return [Setting(e["key"], e["name"], e["kind"], e["group"], e["type"], tuple(e.get("values", ())),
                    e.get("default"), e.get("default_note", ""), bool(e.get("export")), e.get("editable", True),
                    tuple(e.get("findings", ())))
            for e in _data()["settings"]]


def lookup(name: str) -> "Setting | None":
    low = name.strip().lower()
    return next((s for s in settings() if low in (s.key, s.name.lower())), None)


def recorded(key: str, context: str = "login") -> "list[tuple[str, str, str | None]]":
    """(where, bash version, value) of every record holding *key*."""
    out = []
    for r in _data().get("recorded", []):
        values = r.get(context, r["login"]) if context == "terminal" else r["login"]
        if key in values:
            out.append((r["where"], r["bash"], values[key]))
    return out


# --------------------------------------------------------------------------
# What a command does to a setting
# --------------------------------------------------------------------------

_DECLARE = ("export", "declare", "typeset", "readonly")


def _words(text: str) -> "list[str] | None":
    try:
        return shlex.split(text, comments=False, posix=True)
    except ValueError:
        return None


def sets(s: Setting, text: str) -> "tuple[bool, str | None]":
    """Whether one simple command (as the trace prints it) sets *s*, and the
    value it gives (None: unset, or a value BOB does not read)."""
    words = _words(text)
    if not words:
        return False, None
    first = words[0]
    if s.kind == "var":
        for prefix in ("", "+"):
            mark = s.name + prefix + "="
            if first.startswith(mark):
                return True, first[len(mark):] if not prefix else None
        if first in _DECLARE:
            for w in words[1:]:
                if w.startswith(s.name + "="):
                    return True, w[len(s.name) + 1:]
            return False, None
        if first == "unset" and s.name in words[1:] and "-f" not in words[1:]:
            return True, None
        return False, None
    if s.kind == "shopt":
        if first == "shopt" and s.name in words[1:] and not any(w in ("-q", "-p") for w in words[1:]):
            if "-s" in words:
                return True, "on"
            if "-u" in words:
                return True, "off"
        return False, None
    if s.kind == "set":
        if first != "set":
            return False, None
        for i, w in enumerate(words[1:], 1):
            if w in ("-o", "+o") and i + 1 < len(words) and words[i + 1] == s.name:
                return True, "on" if w == "-o" else "off"
            if s.name == "noclobber" and re.fullmatch(r"[-+][a-zA-Z]+", w) and "C" in w[1:]:
                return True, "on" if w[0] == "-" else "off"
        return False, None
    if s.kind == "umask":
        rest = [w for w in words[1:] if not w.startswith("-")]
        return (True, rest[-1]) if first == "umask" and rest else (False, None)
    if s.kind == "core":
        if first != "ulimit":
            return False, None
        flags = "".join(w[1:] for w in words[1:] if w.startswith("-"))
        rest = [w for w in words[1:] if not w.startswith("-")]
        if "c" in flags and rest and "H" not in flags:
            return True, rest[-1]
        return False, None
    return False, None


_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_OPERATORS = {";", "&&", "||", "|", "&", ";;", "(", ")", "\n"}


def prefix_only(line: str, name: str) -> bool:
    """Whether *name*'s assignments on this line of a file all come before a
    command (``PATH=… type x``: they last that command only)."""
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.commenters = "#"
        lex.whitespace_split = True
        tokens = list(lex)
    except ValueError:
        return False
    found_prefix = found_alone = False
    command: "list[str]" = []
    for tok in tokens + [";"]:
        if tok in _OPERATORS or all(c in "();&|" for c in tok):
            lead = []
            for w in command:
                if _ASSIGNMENT.match(w):
                    lead.append(w)
                else:
                    break
            mine = any(w.split("=", 1)[0].rstrip("+") == name for w in lead)
            if mine:
                if len(lead) < len(command) and command[len(lead)] not in _DECLARE:
                    found_prefix = True
                else:
                    found_alone = True
            command = []
        else:
            command.append(tok)
    return found_prefix and not found_alone


# --------------------------------------------------------------------------
# Measured, as the calling account
# --------------------------------------------------------------------------

def _account() -> "tuple[str, str, str]":
    """(login, home, shell) of the account BOB runs as (a seam)."""
    import pwd
    pw = pwd.getpwuid(os.getuid())
    return pw.pw_name, pw.pw_dir, pw.pw_shell


def _bash() -> "str | None":
    return shutil.which("bash")


def login_path() -> "tuple[str, str]":
    """The PATH a login gives (pam_env's /etc/environment, else login.defs'
    ENV_PATH), and where it was read ("" when BOB's own)."""
    for path, pattern in (("/etc/environment", r'^\s*PATH\s*=\s*"?([^"\n]+)"?\s*$'),
                          ("/etc/login.defs", r"^\s*ENV_PATH\s+PATH=(\S+)\s*$")):
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = re.search(pattern, text, re.M)
        if m:
            return m.group(1), path
    return _LOGIN_PATH, ""


def _env(trace: bool) -> "dict[str, str]":
    name, home, shell = _account()
    env = {"HOME": home, "USER": name, "LOGNAME": name, "SHELL": shell or (_bash() or "/bin/bash"),
           "TERM": "dumb", "PATH": login_path()[0]}
    if trace:
        env["PS4"] = _PS4
    return env


def _argv(context: str, script: str, trace: bool) -> "list[str]":
    bash = _bash() or "bash"
    flags = ["--login", "-i"] if context == "login" else ["-i"]
    return [bash] + flags + (["-x"] if trace else []) + ["-c", script]


def _run(argv: "list[str]", env: "dict[str, str]") -> "tuple[int | None, str, str, bool]":
    """(exit code, stdout, stderr, timed out): no terminal (stdin from
    /dev/null), its own session — the whole group killed past TIMEOUT."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, cwd=env.get("HOME") or "/", start_new_session=True)
    except OSError as exc:
        return None, "", str(exc), False
    try:
        out, err = proc.communicate(timeout=TIMEOUT)
        timed_out = False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        out, err = proc.communicate()
        timed_out = True
    return (proc.returncode, out[:_OUT_MAX].decode("utf-8", "replace"), err[:_OUT_MAX].decode("utf-8", "replace"),
            timed_out)


def _query(token: str) -> str:
    """The command run once the startup files are read: each setting's value
    in bash's own words, after a mark the files cannot print by chance."""
    parts = [f"printf '\\036{token}'"]
    for s in settings():
        head = f"printf '\\036%s\\035' {s.key}"
        if s.kind == "var":
            n = s.name
            parts.append(f"{head}; if __bob=$(declare -p {n} 2>/dev/null); then __bob=${{__bob#declare }}; "
                         f"case $__bob in *=*) printf 'set\\035%s\\035' \"${{__bob%% *}}\"; "
                         f"printf '%s\\037' \"${{{n}[@]}}\";; "
                         f"*) printf 'unset\\035%s\\035' \"${{__bob%% *}}\";; esac; else printf 'unset\\035\\035'; fi")
        elif s.kind == "shopt":
            # shopt -p answers 1 for an option off: its words say which.
            parts.append(f"{head}; shopt -p {s.name} 2>/dev/null; true")
        elif s.kind == "set":
            parts.append(f"{head}; if [[ -o {s.name} ]]; then printf on; else printf off; fi")
        elif s.kind == "umask":
            parts.append(f"{head}; umask")
        elif s.kind == "core":
            parts.append(f"{head}; ulimit -S -c; printf '\\035'; ulimit -H -c")
    parts.append("printf '\\036END'; unset HISTFILE")
    return "; ".join(parts)


@dataclass
class Value:
    #: set | unset | unknown
    state: str
    value: str = ""
    #: declare's attributes (-x exported, -r read only, -a an array…).
    attrs: str = ""
    #: ulimit -c's hard limit.
    hard: str = ""


@dataclass
class Ran:
    path: str
    number: int
    depth: int
    text: str


@dataclass
class Measure:
    context: str
    ok: bool
    values: "dict[str, Value]" = field(default_factory=dict)
    #: The lines bash ran, in order (empty when not traced).
    ran: "list[Ran]" = field(default_factory=list)
    #: The files bash read, in the order it first entered them.
    files: "list[str]" = field(default_factory=list)
    #: no_bash | timeout | failed | no_values
    reason: str = ""
    #: bash's last words when it failed.
    said: str = ""
    #: The trace could be read (False as root: PS4 ignored).
    traced: bool = False


def _parse_values(out: str, token: str) -> "dict[str, Value] | None":
    start = out.find("\x1e" + token)
    if start < 0 or "\x1eEND" not in out[start:]:
        return None
    body = out[start + len(token) + 1:out.index("\x1eEND", start)]
    values: "dict[str, Value]" = {}
    by_key = {s.key: s for s in settings()}
    for chunk in body.split("\x1e"):
        if not chunk:
            continue
        key, _sep, rest = chunk.partition("\x1d")
        s = by_key.get(key)
        if s is None:
            continue
        if s.kind == "var":
            state, attrs, val = (rest.split("\x1d", 2) + ["", ""])[:3]
            items = val.split("\x1f")[:-1] if val else []
            values[key] = Value(state if state in ("set", "unset") else "unknown", " ".join(items),
                                attrs.replace("declare", "").strip())
        elif s.kind == "shopt":
            w = rest.split()
            values[key] = (Value("set", "on" if w[1] == "-s" else "off")
                           if len(w) == 3 and w[0] == "shopt" and w[2] == s.name else Value("unknown"))
        elif s.kind == "core":
            soft, _s, hard = rest.partition("\x1d")
            values[key] = Value("set", soft.strip(), hard=hard.strip())
        else:
            values[key] = Value("set", rest.strip()) if rest.strip() else Value("unknown")
    return values


def _parse_trace(err: str) -> "tuple[list[Ran], list[str], list[str]]":
    """(lines ran, files entered in order, the other lines of stderr)."""
    ran: "list[Ran]" = []
    files: "list[str]" = []
    other: "list[str]" = []
    for line in err.splitlines():
        m = _TRACE.match(line)
        if m:
            path = m.group(2)
            if not path or path == "environment" or not path.startswith("/"):
                continue           # BOB's own command (-c), a function's body defined there
            if path not in files:
                files.append(path)
            ran.append(Ran(path, int(m.group(3)), len(m.group(1)), m.group(4)))
        elif line.startswith("+"):
            continue               # a trace line without its file (run as root: PS4 ignored)
        elif line.strip() and not any(n in line for n in _NOISE):
            other.append(line)
    return ran, files, other


def measure(context: str) -> Measure:
    """What bash applies in *context* (login | terminal), as this account."""
    if not _bash():
        return Measure(context, False, reason="no_bash")
    token = "BOB" + secrets.token_hex(8)
    code, out, err, timed_out = _run(_argv(context, _query(token), True), _env(True))
    if timed_out:
        return Measure(context, False, reason="timeout")
    values = _parse_values(out, token)
    ran, files, other = _parse_trace(err)
    if values is None:
        return Measure(context, False, reason="failed" if code else "no_values",
                       said=(other[-1] if other else (f"exit {code}" if code is not None else "")))
    return Measure(context, True, values, ran, files, traced=bool(ran))


# --------------------------------------------------------------------------
# A setting's lines, read and ran
# --------------------------------------------------------------------------

@dataclass
class Event:
    """One command bash ran that sets the setting."""
    path: str
    number: int
    text: str
    value: "str | None"


def events(s: Setting, m: Measure, text_of=None) -> "list[Event]":
    """The commands that set *s*, in the order bash ran them (the last one
    gives the value). *text_of(path)* the file's text or None, to tell an
    assignment before a command from a setting."""
    out: "list[Event]" = []
    cache: "dict[str, list[str] | None]" = {}
    for r in m.ran:
        hit, value = sets(s, r.text)
        if not hit:
            continue
        if s.kind == "var" and r.text.startswith(s.name) and text_of is not None:
            if r.path not in cache:
                got = text_of(r.path)
                cache[r.path] = got.splitlines() if got is not None else None
            lines = cache[r.path]
            if lines is not None and 0 < r.number <= len(lines) and prefix_only(lines[r.number - 1], s.name):
                continue
        if out and (out[-1].path, out[-1].number, out[-1].value) == (r.path, r.number, value) \
                and not r.text.startswith(_DECLARE):
            continue            # ``export X=v`` traced, then ``X=v``: one command
        out.append(Event(r.path, r.number, r.text, value))
    return out


#: A line of a file that may set the setting (the screens' "not run" list):
#: read loosely, then checked with :func:`sets` on the line's own text.
def written(s: Setting, text: str) -> "list[tuple[int, str]]":
    """(number, line) of each line of *text* that sets *s* — as written,
    whether bash runs it or not (in a condition, a function, a branch)."""
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#") or s.name.split()[0] not in line:
            continue
        for part in re.split(r"\s*(?:;|&&|\|\||\bthen\b|\belse\b|\bdo\b)\s*", line):
            hit, _v = sets(s, part.strip())
            if hit and not (s.kind == "var" and prefix_only(part, s.name)):
                out.append((n, raw.rstrip("\n")))
                break
    return out


@dataclass
class Facts:
    setting: Setting
    #: context → its measure (the same Measure objects for every setting).
    measures: "dict[str, Measure]"
    #: context → the commands that set it, in order.
    events: "dict[str, list[Event]]"
    #: (path, number, line) of lines that set it and bash ran in no context.
    not_run: "list[tuple[str, int, str]]"
    #: Files of the account's or the system's bash list BOB could not read.
    unread: "list[str]" = field(default_factory=list)


def facts(s: Setting, measures: "dict[str, Measure]", files, text_of) -> Facts:
    """Everything the panel of *s* shows. *files*: ``config_files.files
    ("bashrc")``; *text_of(File)* its text or None."""
    by_path = {str(f.path): f for f in files}

    def text_path(path: str) -> "str | None":
        f = by_path.get(path)
        if f is not None and f.state == "readable":
            return text_of(f)
        if f is None:
            try:
                return Path(path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                return None
        return None

    evs = {c: events(s, m, text_path) for c, m in measures.items() if m.ok}
    seen = {(e.path, e.number) for es in evs.values() for e in es}
    ran = {(r.path, r.number) for m in measures.values() for r in m.ran}
    not_run: "list[tuple[str, int, str]]" = []
    unread: "list[str]" = []
    for f in files:
        if f.state in ("unreadable", "not_regular"):
            unread.append(str(f.path))
            continue
        if f.state != "readable":
            continue
        text = text_of(f)
        if text is None:
            unread.append(str(f.path))
            continue
        for n, line in written(s, text):
            key = (str(f.path), n)
            if key not in seen and key not in ran:
                not_run.append((str(f.path), n, line))
    return Facts(s, measures, evs, not_run, unread)


def measures() -> "dict[str, Measure]":
    return {c: measure(c) for c in CONTEXTS}


# --------------------------------------------------------------------------
# A new shell, after a write: does it still start?
# --------------------------------------------------------------------------

@dataclass
class Start:
    #: ok | failed | timeout | not_run
    state: str
    code: "int | None" = None
    #: What bash wrote on stderr (its no-terminal words left out).
    said: "list[str]" = field(default_factory=list)


def starts(context: str) -> Start:
    """Whether a new bash of *context* reads its files and runs a command:
    exit 0 and BOB's mark printed, within TIMEOUT."""
    if not _bash():
        return Start("not_run")
    token = "BOB-OK-" + secrets.token_hex(8)
    code, out, err, timed_out = _run(_argv(context, f"printf '%s' {token}", False), _env(False))
    said = [ln for ln in err.splitlines() if ln.strip() and not any(n in ln for n in _NOISE)]
    if timed_out:
        return Start("timeout", None, said[-20:])
    if code == 0 and token in out:
        return Start("ok", 0, said[-20:])
    return Start("failed", code, said[-20:])


def start_all() -> "dict[str, Start]":
    return {c: starts(c) for c in CONTEXTS}


def broken(before: "dict[str, Start]", after: "dict[str, Start]") -> "list[str]":
    """The contexts that started before the write and no longer do."""
    return [c for c in CONTEXTS if before.get(c, Start("ok")).state == "ok" and after[c].state in ("failed", "timeout")]


def new_words(before: "dict[str, Start]", after: "dict[str, Start]") -> "dict[str, list[str]]":
    """What bash says now on stderr that it did not say before, by context."""
    out = {}
    for c in CONTEXTS:
        old = set(before.get(c, Start("ok")).said)
        fresh = [ln for ln in after[c].said if ln not in old]
        if fresh:
            out[c] = fresh
    return out


def path_risks(value: str) -> "list[str]":
    """What makes a PATH dangerous: an empty entry or ``.`` (the current
    folder searched), a relative entry."""
    out = []
    for entry in value.split(":"):
        if entry in ("", "."):
            out.append("current")
        elif not entry.startswith("/"):
            out.append("relative")
    return sorted(set(out))


def same(s: Setting, a: "str | None", b: "str | None") -> bool:
    """Whether two values are one for bash (umask 022 and 0022)."""
    if a is None or b is None:
        return a is b
    if s.kind == "umask":
        try:
            return int(a, 8) == int(b, 8)
        except ValueError:
            return a == b
    return a == b
