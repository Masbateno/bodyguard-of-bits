"""v0.50.0 (B-079) — the assisted edit of Samba: a parameter of [global] or of
a share, a share created, a share removed; each typed, checked, and turned
into the new text of smb.conf.

Pure: the file's text and the answers in, a text out. The screens are in
``bob/tui/samba_assist.py``; the write goes through ``config_files`` (root,
the text checked by testparm on a copy first), testparm reads the files
again right after it (the former text back at once if it no longer loads
them), then the reload of smbd is proposed.

Decided with the user (6 December 2026):

* the edit is made **in place in smb.conf** — Samba reads no folder of
  fragments on its own (an include names each file), and an include
  serves only the section it is in;
* a value is changed on the last line setting it when that line is in
  smb.conf, a line of its own, and nothing read after it sets it again;
  otherwise a line is added at the end of the section: for [global] its
  **first** block (a share parameter there reaches only the shares declared
  after it — measured), for a share its last block;
* a share is created at the end of the file, and removed with every block
  of it in smb.conf; one with lines in an included file is not removed here.

Never written: a global parameter in a share (testparm ignores it and
exits 0 — measured), a value that ends with a backslash (it would join the
next line), a line break.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from bob import samba_knowledge as K

INDENT = "   "
_ACCOUNT = re.compile(r"[A-Za-z0-9_%+][A-Za-z0-9_.@%+\\-]{0,63}")
_MASK = re.compile(r"[0-7]{3,4}")


# --------------------------------------------------------------------------
# A value typed
# --------------------------------------------------------------------------

def check_value(s: K.Setting, value: str, section: str) -> "str | None":
    """Why *value* cannot be written for *s* in *section* (a locale key's
    last part), or None."""
    v = value.strip()
    if not s.editable:
        return "read_only"
    if section != "global" and s.scope == "global":
        return "global_only"
    if not v:
        return "empty"
    if any(c in v for c in "\n\r\0") or any(ord(c) < 32 and c != "\t" for c in v) or v.endswith("\\"):
        return "characters"
    if s.type in ("bool", "choice", "mask") and ("#" in v or ";" in v):
        # Measured (bob/checks/samba.py, _CHOICE_PARAMS): such a tail stops
        # testparm and smbd.
        return "characters"
    if s.type == "bool":
        if K.as_bool(v) is None:
            return "not_bool"
    elif s.type == "choice":
        if v.lower() not in {x.lower() for x in s.values}:
            return "not_a_choice"
    elif s.type == "mask":
        if not _MASK.fullmatch(v):
            return "not_mask"
    elif s.type == "path":
        if not v.startswith(("/", "%")):
            return "not_a_path"
    elif s.type == "account":
        if not _ACCOUNT.fullmatch(v):
            return "not_account"
    return None


def written_value(s: K.Setting, value: str) -> str:
    """The value as BOB writes it: a boolean "yes" or "no", a choice in the
    spelling of the base."""
    v = value.strip()
    if s.type == "bool":
        return "yes" if K.as_bool(v) else "no"
    if s.type == "choice":
        return next((x for x in s.values if x.lower() == v.lower()), v)
    return v


def line_for(s: K.Setting, value: str, indent: str = INDENT) -> str:
    return f"{indent}{s.name} = {written_value(s, value)}"


# --------------------------------------------------------------------------
# The blocks of smb.conf
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Block:
    """A section's header and the lines up to the next header (1-based)."""
    section: str
    shown: str
    start: int
    #: the last line that is neither blank nor a comment (the header's when none)
    content_end: int
    end: int


def blocks(text: str) -> "list[Block]":
    raw = text.splitlines()
    heads: "list[tuple[int, str]]" = []
    n = 0
    while n < len(raw):
        line = raw[n].strip()
        start = n
        while raw[n].endswith("\\") and n + 1 < len(raw):
            n += 1
        n += 1
        if line.startswith("["):
            heads.append((start + 1, line[1:].split("]", 1)[0]))
    out = []
    for i, (start, name) in enumerate(heads):
        end = heads[i + 1][0] - 1 if i + 1 < len(heads) else len(raw)
        content_end = start
        for k in range(start + 1, end + 1):
            s = raw[k - 1].strip()
            if s and s[0] not in "#;":
                content_end = k
        out.append(Block(K.section_name(name), " ".join(name.split()), start, content_end, end))
    return out


def _reading(main: str, text: str) -> K.Reading:
    return K.read(main, text_of=lambda p: text if p == main else K._read_text(p))


def _indent_of(line: str) -> str:
    return line[:len(line) - len(line.lstrip())] or INDENT


# --------------------------------------------------------------------------
# The parameters of a section
# --------------------------------------------------------------------------

def current(s: K.Setting, main: str, text: str, section: str) -> "str | None":
    """The value the files give *s* in *section* (the last line wins)."""
    return K.read_value(s, K.events(s, _reading(main, text), section))


def generate(main: str, text: str, section: str, answers: "dict[str, str | None]") -> str:
    """smb.conf with *answers* ({key: value, None: taken out}) in *section*.

    Changed in place on the last line setting it when that line is in
    smb.conf, a line of its own, the last read; otherwise added at the end of
    the section's block (for [global] its first, for a share its last); a
    section absent from smb.conf is added (a [global] before the first
    share). Taken out: the lines of smb.conf, each a line of its own, that
    set it in the section."""
    lines = text.splitlines()
    for key, value in answers.items():
        s = K.lookup(key)
        if s is None or not s.editable:
            raise ValueError(f"{key}: BOB never writes it")
        if section != "global" and s.scope == "global":
            raise ValueError(f"{key}: a global parameter, never in a share")
        now = "\n".join(lines) + "\n"
        evs = K.events(s, _reading(main, now), section)
        mine = [ln for ln in evs if ln.path == main and ln.simple]
        if value is None:
            for ln in reversed(mine):
                del lines[ln.number - 1]
            continue
        last = evs[-1] if evs else None
        if last is not None and last.path == main and last.simple:
            lines[last.number - 1] = line_for(s, value, _indent_of(lines[last.number - 1]))
            continue
        mine_blocks = [b for b in blocks(now) if b.section == section]
        if mine_blocks:
            b = mine_blocks[0] if section == "global" else mine_blocks[-1]
            at = b.content_end
            indent = _indent_of(lines[at - 1]) if at > b.start else INDENT
            lines[at:at] = [line_for(s, value, indent)]
        elif section == "global":
            first = blocks(now)
            at = first[0].start - 1 if first else len(lines)
            lines[at:at] = ["[global]", line_for(s, value), ""]
        else:
            raise ValueError(f"{section}: no such share in {main}")
    return "\n".join(lines) + "\n" if lines else ""


# --------------------------------------------------------------------------
# A share created, a share removed
# --------------------------------------------------------------------------

def check_share_name(name: str, existing: "list[str]") -> "str | None":
    v = " ".join(name.split())
    if not v:
        return "empty"
    if any(c in v for c in "[]\n\r\0\\") or len(v) > 80:
        return "characters"
    if K.section_name(v) in {K.section_name(x) for x in existing} or K.section_name(v) == "global":
        return "share_exists"
    return None


def add_share(text: str, name: str, answers: "dict[str, str]") -> str:
    """smb.conf with a share *name* added at its end, *answers* its
    parameters ({key: value}, share ones only)."""
    out = [f"[{' '.join(name.split())}]"]
    for key, value in answers.items():
        s = K.lookup(key)
        if s is None or s.scope != "share" or not s.editable:
            raise ValueError(f"{key}: not a share parameter BOB writes")
        out.append(line_for(s, value))
    body = text.rstrip("\n")
    return (body + "\n\n" if body else "") + "\n".join(out) + "\n"


def share_elsewhere(main: str, text: str, section: str) -> "list[str]":
    """The files other than smb.conf where *section* has lines (file:line)."""
    r = _reading(main, text)
    return [f"{ln.path}:{ln.number}" for ln in r.lines if ln.section == section and ln.path != main]


def remove_share(text: str, section: str) -> str:
    """smb.conf without the blocks of *section*: from the comment lines just
    above each header (no blank line between: they speak of it) to its last
    line that is neither blank nor a comment (the comments after it stay
    with the next section), and one blank line after it."""
    if section == "global":
        raise ValueError("global: never removed")
    lines = text.splitlines()
    every = blocks(text)
    mine = [b for b in every if b.section == section]
    if not mine:
        raise ValueError(f"{section}: no such share")
    for b in reversed(mine):
        before = [x for x in every if x.start < b.start]
        floor = before[-1].content_end if before else 0
        first = b.start
        while first - 1 > floor and lines[first - 2].strip()[:1] in ("#", ";"):
            first -= 1
        last = b.content_end
        if last < len(lines) and not lines[last].strip():
            last += 1
        del lines[first - 1:last]
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines) + "\n" if lines else ""
