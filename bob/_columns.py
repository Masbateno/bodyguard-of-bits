"""v0.50.0 — rows of fields laid out in columns, each value in the colour of
the audit's verdict on it.

Asked by the user (10 December 2026, on the assisted edit of sshd_config):
"this file: … · applied: … · default: …" followed the length of the value
before it, so no two rows had their fields under one another. A row here is a
head (its number and name), cells (a label and a value) and a tail (what the
row will become, "→ …"); every column starts where the longest of the list
shown ends, the head included, measured on the visible text — never on the
colour marks — and the padding stays outside the colour (CONVENTIONS.md,
"Columns line up").

A value longer than ``CAP`` does not widen its column for the whole list
(an AllowUsers of ten accounts would push every row past the screen): it is
written whole, and what follows it starts on the next line, in its column
(v0.44.0, "A value longer than its column never pushes the columns after
it"). The line break is a "\\n" the shared wrapper (fixlog._wrap) honours.

A cell's tone is ``good``, ``bad`` or ``neutral`` (bob/_names.py), from
``config_files.verdict``: what the audit raises now on this setting, never a
guess (DOCTRINE.md).
"""

from __future__ import annotations

from dataclasses import dataclass

from bob import _names

#: The widest a value may make its column; a longer one takes a line of its own.
CAP = 24
#: Between two cells.
SEP = " · "


@dataclass(frozen=True)
class Cell:
    """A label ("applied:", or "" for a bare value) and its value; *tone*
    colours the value only."""
    label: str
    value: str
    tone: "str | None" = None


@dataclass(frozen=True)
class Row:
    """*head* ("  10  X11Forwarding"), *cells* (None keeps a cell's place
    blank, so the cells after it stay in their columns), *tail* (after the
    last column)."""
    head: str
    cells: "tuple[Cell | None, ...]" = ()
    tail: str = ""


def _widths(rows: "list[Row]", cap: int) -> "tuple[int, list[int], list[int]]":
    head = max((len(r.head) for r in rows), default=0)
    count = max((len(r.cells) for r in rows), default=0)
    labels = [0] * count
    values = [0] * count
    for r in rows:
        for i, c in enumerate(r.cells):
            if c is None:
                continue
            labels[i] = max(labels[i], len(c.label))
            if len(c.value) <= cap:
                values[i] = max(values[i], len(c.value))
    return head, labels, values


def _cell_width(label: int, value: int) -> int:
    return label + (1 if label else 0) + value


def lay_out(rows: "list[Row]", cap: int = CAP) -> "list[str]":
    """Each row's text, its columns lined up with the others' (a row whose
    value is longer than *cap* holds a "\\n" after that value)."""
    # A column no row fills is left out, never drawn as a gap.
    count = max((len(r.cells) for r in rows), default=0)
    keep = [i for i in range(count) if any(i < len(r.cells) and r.cells[i] is not None for r in rows)]
    rows = [Row(r.head, tuple(r.cells[i] if i < len(r.cells) else None for i in keep), r.tail) for r in rows]
    head_w, label_w, value_w = _widths(rows, cap)
    starts = []
    col = head_w + 2
    for i in range(len(label_w)):
        starts.append(col)
        col += _cell_width(label_w[i], value_w[i]) + len(SEP)
    tail_col = col - len(SEP) + 2 if label_w else head_w + 2
    out = []
    for r in rows:
        line = r.head + " " * (head_w - len(r.head) + 2) if r.cells or r.tail else r.head
        before = None           # the cell just written, if any
        for i, c in enumerate(r.cells):
            sep = SEP if before is not None and c is not None else ""
            width = _visible(line)
            if width + len(sep) > starts[i]:
                # The value before was longer than its column: this cell
                # starts on a line of its own, in its column.
                line += "\n" + " " * starts[i]
            else:
                line += " " * (starts[i] - len(sep) - width) + sep
            before = c
            if c is None:
                continue
            label = c.label.ljust(label_w[i]) + " " if label_w[i] else ""
            value = _names.tone(c.value, c.tone) if c.tone else c.value
            line += label + value + " " * max(0, value_w[i] - len(c.value))
        if r.tail:
            width = _visible(line)
            line += ("\n" + " " * tail_col) if width > tail_col else " " * (tail_col - width)
            line += r.tail
        out.append("\n".join(piece.rstrip() for piece in line.split("\n")))
    return out


def _visible(line: str) -> int:
    """The width of *line*'s last piece on the screen, the marks out."""
    return len(_names.plain(line.rsplit("\n", 1)[-1]))


def laid(rows: list) -> "list[tuple[str, str]]":
    """A screen's *rows* — (text, kind) pairs and fields' ``Row``s mixed —
    with the fields' columns lined up over the whole list (a group's title
    between two fields does not reset them)."""
    fields = [r for r in rows if isinstance(r, Row)]
    texts = iter(lay_out(fields))
    return [(next(texts), "body") if isinstance(r, Row) else r for r in rows]


def table(rows: "list[list[str]]", gap: str = "  ") -> "list[str]":
    """Each row's fields, each padded to the longest of its column — on the
    visible text, the colour marks out, the padding outside the colour; the
    last field of a row never padded. For a list drawn one line per row
    (no line of its own for a long value: the screen's width cuts or wraps
    the row as before)."""
    count = max((len(r) for r in rows), default=0)
    widths = [max((len(_names.plain(r[i])) for r in rows if i < len(r) - 1), default=0) for i in range(count)]
    out = []
    for r in rows:
        line = gap.join(f + " " * (widths[i] - len(_names.plain(f))) if i < len(r) - 1 else f
                        for i, f in enumerate(r))
        out.append(line.rstrip())
    return out
