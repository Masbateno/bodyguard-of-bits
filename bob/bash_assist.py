"""v0.50.0 (B-077) — the assisted edit of bash's settings: a value typed,
checked, written as a line of bash; the text generated from the answers.

Pure: the text of a file and the answers in, a text out. The screens are in
``bob/tui/bash_assist.py``; the write goes through ``config_files`` (the
account's ``~/.bashrc`` under that account; BOB's own file for every account,
/etc/profile.d/bob.sh, by root), and a new shell is started right after: one
that no longer starts gives the former text back at once.

Decided with the user (6 December 2026):

* BOB writes two files only: the account's ``~/.bashrc``, and for every
  account a file of its own, /etc/profile.d/bob.sh — never one of the
  distribution's (an update may replace it);
* every line the form does not know is kept. bash keeps the **last** value
  it is given (where sshd keeps the first): a value is changed in place on
  the last line of the file setting it, when that line stands alone, outside
  any block or condition, and no line after it sets it again; otherwise the
  line is added at the end, under BOB's mark;
* bob.sh is read by sh as well as bash (a login whose shell is dash): a line
  only bash knows (``shopt``) goes there inside ``if [ -n "${BASH_VERSION-}"
  ]; then … fi``;
* PATH and PROMPT_COMMAND are read only: a value written here would freeze
  what other programs add to them.
"""

from __future__ import annotations

import re
import shlex

from bob import bash_knowledge as K

MARK = "# Set with bob --manage-config"
BOB_HEAD = ("# BOB's file (bob --manage-config): settings for the login shells of every account.\n"
            "# Read through /etc/profile, by sh as well as by bash.\n")
BASH_ONLY_OPEN = 'if [ -n "${BASH_VERSION-}" ]; then'
BASH_ONLY_CLOSE = "fi"
_PLAIN = re.compile(r"^[A-Za-z0-9_./:%+,@=-]+$")


# --------------------------------------------------------------------------
# A value typed
# --------------------------------------------------------------------------

def check_value(s: K.Setting, value: str) -> "str | None":
    """Why *value* cannot be written for *s* (a locale key's last part), or
    None."""
    v = value.strip()
    if not s.editable:
        return "read_only"
    if not v:
        return "empty"
    if any(c in v for c in "\n\r\0"):
        return "characters"
    if s.type == "number":
        if not re.fullmatch(r"-?\d{1,9}", v):
            return "not_a_number"
        if s.key == "tmout" and int(v) < 0:
            return "not_a_number"
    elif s.type == "onoff":
        if v.lower() not in ("on", "off"):
            return "not_onoff"
    elif s.type == "octal":
        if not re.fullmatch(r"0?[0-7]{3}", v):
            return "not_octal"
    elif s.type == "core":
        if not (v == "unlimited" or re.fullmatch(r"\d{1,12}", v)):
            return "not_core"
    elif s.type == "list":
        items = v.split(":")
        if any(i not in s.values for i in items):
            return "not_a_choice"
    return None


def _quote(v: str) -> str:
    return v if _PLAIN.match(v) else shlex.quote(v)


def line_for(s: K.Setting, value: str) -> str:
    """The line of bash that gives *s* the value *value* — a text as typed
    (HISTTIMEFORMAT's trailing space parts the time from the command)."""
    v = value if s.type == "text" else value.strip()
    if s.kind == "shopt":
        return f"shopt -{'s' if v.lower() == 'on' else 'u'} {s.name}"
    if s.kind == "set":
        return f"set {'-o' if v.lower() == 'on' else '+o'} {s.name}"
    if s.kind == "umask":
        return f"umask {v}"
    if s.kind == "core":
        return f"ulimit -S -c {v}"
    if s.key == "histfile" and v.startswith("~/"):
        # A tilde in quotes is not expanded: "$HOME" is.
        return f'{s.name}="$HOME"/{_quote(v[2:])}'
    return f"{'export ' if s.export else ''}{s.name}={_quote(v)}"


def written_value(s: K.Setting, value: str) -> str:
    """The value as bash will hold it (on/off, an umask as written; a text
    as typed)."""
    v = value if s.type == "text" else value.strip()
    return v.lower() if s.type == "onoff" else v


# --------------------------------------------------------------------------
# Where a file sets a setting
# --------------------------------------------------------------------------

#: Words that open and close a block, in a command's first place (a
#: parenthesis is not followed: ``$(…)`` and a case's ``a)`` hold them).
_OPEN = {"if", "case", "for", "while", "until", "select", "{"}
_CLOSE = {"fi", "esac", "done", "}"}
_STARTS = {";", ";;", "&&", "||", "|", "&", "then", "do", "else", "elif", "{", "()", "!"}


def _tokens(line: str) -> "list[str] | None":
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=True)
        lex.commenters = "#"
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


def scan(text: str) -> "list[tuple[int, bool]]":
    """(index, alone) for each line: *alone* when the line is one command at
    the file's top, outside any block, condition, loop or function — BOB's
    own ``if [ -n "${BASH_VERSION-}" ]; then`` counted as the top. Read
    conservatively: a line BOB cannot read, and every line after it, is
    not alone."""
    out: "list[tuple[int, bool]]" = []
    depth = 0
    lost = False
    in_bob_block = False
    previous_continues = False
    for i, raw in enumerate(text.splitlines()):
        line = raw.strip()
        if line == BASH_ONLY_OPEN and depth == 0 and not lost:
            in_bob_block = True
            out.append((i, False))
            continue
        if line == BASH_ONLY_CLOSE and in_bob_block and depth == 0:
            in_bob_block = False
            out.append((i, False))
            continue
        tokens = _tokens(line) if not lost else None
        if tokens is None:
            lost = True
            out.append((i, False))
            continue
        starts = depth
        command_start = True
        for tok in tokens:
            if command_start and tok in _OPEN:
                depth += 1
            elif command_start and tok in _CLOSE:
                depth = max(0, depth - 1)
            command_start = tok in _STARTS
        if "<<" in line:
            lost = True            # a here-document: its lines are not commands
        operators = any(tok in (";", "&&", "||", "|", "&") for tok in tokens)
        alone = (starts == 0 and depth == 0 and not operators and not previous_continues
                 and not raw.rstrip().endswith("\\") and bool(tokens))
        previous_continues = raw.rstrip().endswith("\\")
        out.append((i, alone))
    return out


def lines_setting(s: K.Setting, text: str) -> "list[tuple[int, bool, str | None]]":
    """(index, alone, value) of each line of *text* that sets *s*."""
    lines = text.splitlines()
    alone = dict(scan(text))
    out = []
    for n, _raw in K.written(s, text):
        i = n - 1
        line = lines[i].strip()
        hit, value = K.sets(s, line) if alone.get(i) else (True, None)
        if not hit:
            continue
        out.append((i, bool(alone.get(i)) and hit, value if alone.get(i) else None))
    return out


def current(s: K.Setting, text: str) -> "str | None":
    """The value this file gives *s* on its last standalone line, if any."""
    found = [v for _i, a, v in lines_setting(s, text) if a]
    return found[-1] if found else None


# --------------------------------------------------------------------------
# The text generated
# --------------------------------------------------------------------------

def _bash_only(s: K.Setting) -> bool:
    return s.kind == "shopt"


def generate(text: str, answers: "dict[str, str | None]", bob_file: bool = False) -> str:
    """*text* with each answered setting (its key → value; None takes its
    standalone lines out). Every other line kept as it is."""
    lines = text.splitlines()
    replace: "dict[int, str]" = {}
    drop: "set[int]" = set()
    add_posix: "list[str]" = []
    add_bash: "list[str]" = []
    for key, value in answers.items():
        s = K.lookup(key)
        if s is None or not s.editable:
            raise ValueError(f"not a setting BOB writes: {key}")
        found = lines_setting(s, text)
        standalone = [i for i, a, _v in found if a]
        if value is None:
            drop.update(standalone)
            continue
        new = line_for(s, value)
        if standalone and standalone[-1] == found[-1][0]:
            i = standalone[-1]
            indent = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
            replace[i] = indent + new
        elif bob_file and _bash_only(s):
            add_bash.append(new)
        else:
            add_posix.append(new)
    out: "list[str]" = []
    for i, raw in enumerate(lines):
        if i in drop:
            continue
        out.append(replace.get(i, raw))
    if bob_file:
        return _bob_text(out, add_posix, add_bash)
    if add_posix:
        at = _block_end(out)
        if at is None:
            if out and out[-1].strip():
                out.append("")
            out.append(MARK)
            out.extend(add_posix)
        else:
            out[at:at] = add_posix
    return "\n".join(out) + "\n" if out else ""


def _block_end(lines: "list[str]") -> "int | None":
    """Where the lines under BOB's mark end (the first blank line after it,
    or the file's end); None without the mark."""
    try:
        at = len(lines) - 1 - lines[::-1].index(MARK)
    except ValueError:
        return None
    end = at + 1
    while end < len(lines) and lines[end].strip():
        end += 1
    return end


def _bob_text(lines: "list[str]", add_posix: "list[str]", add_bash: "list[str]") -> str:
    """BOB's own file: its head, the lines it holds, then the new ones — those
    only bash knows inside the bash-only block."""
    out = list(lines)
    if not "".join(out).strip():
        out = BOB_HEAD.rstrip("\n").split("\n")
    if add_posix:
        # Before the bash-only block when there is one, else at the end.
        try:
            at = out.index(BASH_ONLY_OPEN)
        except ValueError:
            at = len(out)
        out[at:at] = add_posix
    if add_bash:
        try:
            start = out.index(BASH_ONLY_OPEN)
            close = next(j for j in range(start + 1, len(out)) if out[j].strip() == BASH_ONLY_CLOSE)
            out[close:close] = ["    " + ln for ln in add_bash]
        except (ValueError, StopIteration):
            out += [BASH_ONLY_OPEN] + ["    " + ln for ln in add_bash] + [BASH_ONLY_CLOSE]
    return "\n".join(out) + "\n"
