"""v0.50.0 (B-078) — the assisted edit of APT: a setting of apt.conf, a source
entry, a pin; each typed, checked, and turned into the new text of one file.

Pure: a file's text and the answers in, a text out. The screens are in
``bob/tui/apt_assist.py``; the write goes through ``config_files`` (root,
the text checked by apt on a copy first), and apt is asked right after to
read its files again: what it no longer reads gives the former text back at
once.

Decided with the user (6 December 2026):

* everything editable: apt.conf's settings, the sources, the pinning;
* apt.conf's settings and the pins BOB adds go in files of BOB's own,
  ``/etc/apt/apt.conf.d/99bob`` and ``/etc/apt/preferences.d/00bob`` —
  never into the distribution's (an update may replace them). For a
  setting apt keeps the **last** value it reads: 99bob is read after the
  files whose names sort before it, and ``/etc/apt/apt.conf`` after the
  whole folder — a value set again there is said before the write. For a
  pin naming packages wins over every ``Package: *`` pin, and among those
  apt keeps the **first** that matches a version; among ``Package: *`` pins
  it keeps, for each index, the **first** that matches, and a version takes
  the highest priority of the indexes that carry it (measured, apt 2.8.4 and
  3.0.4; apt-pkg/policy.cc): 00bob is read before the folder's other files,
  after ``/etc/apt/preferences``;
* a source entry is changed where it is, in its file: switched off or on,
  its options that switch the signature check off taken out, the key it is
  checked with (``signed-by``) named. Every other line is kept.
"""

from __future__ import annotations

import os
import re

from bob import apt_knowledge as K

MARK = "// Set with bob --manage-config"
BOB_HEAD = ("// BOB's file (bob --manage-config): apt's settings for this host.\n"
            "// apt reads it after the files of apt.conf.d whose names sort before it,\n"
            "// and before /etc/apt/apt.conf.\n")
PREFS_HEAD = "# BOB's file (bob --manage-config): apt's pins for this host.\n"
_ACCOUNT = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
_TIME = re.compile(r"now|([01]?\d|2[0-3]):[0-5]\d")
_SIMPLE = re.compile(r'^\s*([A-Za-z0-9_:.+-]+)\s+("[^"]*"|[^\s;"]+)\s*;\s*(//.*)?$')


# --------------------------------------------------------------------------
# apt.conf: a value typed
# --------------------------------------------------------------------------

def check_value(s: K.Setting, value: str) -> "str | None":
    """Why *value* cannot be written for *s* (a locale key's last part), or
    None."""
    v = value.strip()
    if not s.editable:
        return "read_only"
    if not v:
        return "empty"
    if any(c in v for c in '"\n\r\0\t') or any(ord(c) < 32 for c in v):
        return "characters"
    if s.type == "bool":
        if K.as_bool(v) is None:
            return "not_bool"
    elif s.type == "interval":
        if not re.fullmatch(r"\d{1,5}|always", v):
            return "not_interval"
    elif s.type == "choice":
        if v not in s.values:
            return "not_a_choice"
    elif s.key == "sandbox_user":
        if not _ACCOUNT.fullmatch(v):
            return "not_account"
    elif s.key == "reboot_time":
        if not _TIME.fullmatch(v):
            return "not_time"
    elif " " in v:
        return "characters"
    return None


def written_value(s: K.Setting, value: str) -> str:
    """The value as BOB writes it (a boolean always "true" or "false")."""
    v = value.strip()
    if s.type == "bool":
        return "true" if K.as_bool(v) else "false"
    return v


def line_for(s: K.Setting, value: str) -> str:
    return f'{s.name} "{written_value(s, value)}";'


def _simple(s: K.Setting, line: str) -> bool:
    """A line holding one statement setting *s*, and nothing else."""
    m = _SIMPLE.match(line)
    return bool(m) and m.group(1).lower() == s.low


def current(s: K.Setting, text: str) -> "str | None":
    """The value this file gives *s* (apt keeps the last); None: none."""
    return K.read_value(s, K.events(s, K.parse_conf("", text)))


def generate(text: str, answers: "dict[str, str | None]") -> str:
    """BOB's apt.conf file with *answers* ({key: value, None: taken out}).

    A value is changed in place on the last line setting it when that line
    is a statement of its own (``Name "value";``) and nothing after it sets
    it again; otherwise added at the end, under BOB's mark. Taken out: the
    lines of its own that set it."""
    lines = text.splitlines()
    adds: "list[str]" = []
    for key, value in answers.items():
        s = K.lookup(key)
        if s is None or not s.editable:
            raise ValueError(f"{key}: BOB never writes it")
        evs = K.events(s, K.parse_conf("", "\n".join(lines)))
        mine = [n for n, ln in enumerate(lines, 1) if _simple(s, ln)]
        if value is None:
            for n in reversed(mine):
                del lines[n - 1]
            continue
        if mine and evs and evs[-1].number == mine[-1] and evs[-1].op == "set":
            lines[mine[-1] - 1] = line_for(s, value)
        else:
            adds.append(line_for(s, value))
    if adds:
        if MARK not in lines:
            if lines and lines[-1].strip():
                lines.append("")
            lines.append(MARK)
        at = lines.index(MARK) + 1
        while at < len(lines) and lines[at].strip() and not lines[at].startswith("//"):
            at += 1
        lines[at:at] = adds
    out = "\n".join(lines) + "\n" if lines else ""
    if not text.strip() and out.strip() and not out.startswith(BOB_HEAD):
        out = BOB_HEAD + out
    return out


# --------------------------------------------------------------------------
# A source entry
# --------------------------------------------------------------------------

_KEEP = object()


def check_signed_by(value: str) -> "str | None":
    v = value.strip()
    if not v:
        return "empty"
    if not v.startswith("/") or any(c in v for c in " \t\n\r\0[]\"'"):
        return "not_a_path"
    return None



#: v0.50.0 — where signed-by's keyrings are kept, as sources.list(5) recommends
#: them (read on 11 December 2026): /etc/apt/keyrings for the system
#: operator's, /usr/share/keyrings for those packages manage.
KEYRING_DIRS = ("/etc/apt/keyrings", "/usr/share/keyrings")
_KEYRING_SUFFIXES = (".gpg", ".asc", ".pgp")


def keyrings(dirs: "tuple[str, ...] | None" = None) -> "tuple[list[str], list[str]]":
    """(the keyring files of *dirs* — regular files, sorted, by folder —,
    the folders that could not be read). An absent folder is no refusal."""
    found: "list[str]" = []
    unread: "list[str]" = []
    for folder in dirs or KEYRING_DIRS:
        try:
            names = sorted(os.listdir(folder))
        except FileNotFoundError:
            continue
        except OSError:
            unread.append(folder)
            continue
        found += [os.path.join(folder, n) for n in names
                  if n.endswith(_KEYRING_SUFFIXES) and os.path.isfile(os.path.join(folder, n))]
    return found, unread

def entry_in(text: str, e: K.Entry) -> "K.Entry | None":
    """*e* as *text* holds it now (its lines are this text's); None: the
    entry is no longer there as it was listed."""
    ents = K.parse_deb822(e.path, text) if e.form == "deb822" else K.parse_list(e.path, text)
    now = next((x for x in ents if x.index == e.index), None)
    if now is None or (now.types, now.uris, now.suites, now.components) != (e.types, e.uris, e.suites, e.components):
        return None
    return now


def change_entry(text: str, e: K.Entry, *, enabled: "bool | None" = None, drop: "tuple[str, ...]" = (),
                 signed_by=_KEEP) -> str:
    """*text* (the file of *e*) with the entry switched on or off, the
    options *drop* taken out, its key named; every other line kept."""
    lines = text.splitlines()
    if e.form == "list":
        lines[e.number - 1] = _one_line(lines[e.number - 1], enabled, drop, signed_by)
    else:
        lines = _stanza(lines, e, enabled, drop, signed_by)
    return "\n".join(lines) + ("\n" if text.endswith("\n") or not text else "")


def _one_line(raw: str, enabled, drop, signed_by) -> str:
    line = raw.strip()
    was_on = not line.startswith("#")
    body = line if was_on else line.lstrip("#").strip()
    m = K._ONE_LINE.match(body)
    if m is None:
        raise ValueError("not an entry")
    words = (m.group(2) or "").split()
    words = [w for w in words if w.split("=", 1)[0].rstrip("+-").lower() not in drop]
    if signed_by is not _KEEP:
        words = [w for w in words if w.split("=", 1)[0].rstrip("+-").lower() != "signed-by"]
        if signed_by:
            words.append(f"signed-by={signed_by}")
    tail = body[m.end(5):].strip()
    new = f"{m.group(1)} " + (f"[ {' '.join(words)} ] " if words else "") + f"{m.group(3)} {m.group(4)}{m.group(5)}"
    if tail:
        new += " " + tail
    on = was_on if enabled is None else enabled
    return new if on else "# " + new


def _field_span(lines: "list[str]", start: int, end: int, name: str) -> "tuple[int, int] | None":
    """(first, last) lines (1-based) of field *name* in a stanza."""
    for n in range(start, end + 1):
        raw = lines[n - 1]
        if raw[:1] in (" ", "\t", "#") or ":" not in raw:
            continue
        if raw.split(":", 1)[0].strip().lower() == name.lower():
            last = n
            while last < end and lines[last][:1] in (" ", "\t"):
                last += 1
            return n, last
    return None


def _stanza(lines: "list[str]", e: K.Entry, enabled, drop, signed_by) -> "list[str]":
    spans: "list[tuple[int, int, list[str]]]" = []
    deb822 = {a: b for a, b in K.OPTIONS}
    for opt in drop:
        span = _field_span(lines, e.number, e.end, deb822.get(opt, opt))
        if span:
            spans.append((span[0], span[1], []))
    if signed_by is not _KEEP:
        span = _field_span(lines, e.number, e.end, "Signed-By")
        if span and span[1] > span[0]:
            raise ValueError("signed_by_embedded")
        new = [f"Signed-By: {signed_by}"] if signed_by else []
        spans.append((span[0], span[1], new) if span else (e.end + 1, e.end, new))
    if enabled is not None:
        span = _field_span(lines, e.number, e.end, "Enabled")
        new = [] if enabled else ["Enabled: no"]
        spans.append((span[0], span[1], new) if span else (e.end + 1, e.end, new))
    for first, last, new in sorted(spans, key=lambda x: (-x[0], -x[1])):
        lines[first - 1:last] = new
    return lines


# --------------------------------------------------------------------------
# A pin, in BOB's preferences file
# --------------------------------------------------------------------------

def check_pin(package: str, pin: str, priority: str) -> "str | None":
    if not package.strip() or not pin.strip():
        return "empty"
    if any(c in package + pin + priority for c in "\n\r\0"):
        return "characters"
    if not re.fullmatch(r"(release|origin|version)(\s+\S.*)?", pin.strip()):
        return "not_a_pin"
    if not re.fullmatch(r"-?\d{1,5}", priority.strip()):
        return "not_a_priority"
    return None


def add_pin(text: str, package: str, pin: str, priority: str) -> str:
    stanza = f"Package: {package.strip()}\nPin: {pin.strip()}\nPin-Priority: {priority.strip()}\n"
    if not text.strip():
        return PREFS_HEAD + "\n" + stanza
    return text.rstrip("\n") + "\n\n" + stanza


def set_priority(text: str, p: K.Pin, priority: str) -> str:
    lines = text.splitlines()
    span = _field_span(lines, p.number, p.end, "Pin-Priority")
    if span is None:
        lines[p.end:p.end] = [f"Pin-Priority: {priority.strip()}"]
    else:
        lines[span[0] - 1:span[1]] = [f"Pin-Priority: {priority.strip()}"]
    return "\n".join(lines) + "\n"


def remove_pin(text: str, p: K.Pin) -> str:
    lines = text.splitlines()
    last = p.end
    if last < len(lines) and not lines[last].strip():
        last += 1
    del lines[p.number - 1:last]
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + "\n" if lines else ""
