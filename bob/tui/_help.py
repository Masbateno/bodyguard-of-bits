"""v0.45.0 (B-059) — the help of a wizard screen, on h.

Asked by the user (29 November 2026): on every wizard screen, main or below,
an explicit help that goes straight to the point and explains the context of
the screen it is opened from — for example, that the team attribute ``note``
is about the notes on audit reports, not the notepads. Each screen names its
topic; the text lives in the locales (``screen_help.<topic>``), in both
languages. Esc comes back to the screen, as it was.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_KEYS = _keys.NAVIGATION + _keys.NESTED_EXIT


def lines(topic: str, t) -> "list[tuple[str, str]]":
    """The help of *topic*, one row per line, the headings in the title colour."""
    out: "list[tuple[str, str]]" = []
    for raw in t(f"screen_help.{topic}.body").split("\n"):
        if raw.startswith("# "):
            out.append(("  " + raw[2:], "title"))
        else:
            out.append(("  " + raw if raw else "", "body"))
    return out


def show(stdscr, curses, t, has_color: bool, topic: str) -> None:
    """The help screen of *topic*, until Esc."""
    from bob.tui import fixlog as _fl
    title = "  bob    " + t("screen_help.title", screen=t(f"screen_help.{topic}.title"))
    h, w = stdscr.getmaxyx()
    _fl._read(stdscr, curses, t, title, _fl._wrap(lines(topic, t), w), _KEYS, has_color)


def handled(act, stdscr, curses, t, has_color: bool, topic: str) -> bool:
    """True when *act* is help: shown, then the screen goes on as it was."""
    if act != _keys.HELP:
        return False
    show(stdscr, curses, t, has_color, topic)
    return True
