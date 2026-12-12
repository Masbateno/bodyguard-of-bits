"""v0.40.0 — the journal of ``--fix --apply`` in ``--manage-logs`` (B-031).

Decided with the user (20 November 2026): reached from the landing screen's
second choice, kept apart from the audit reports; one line per day, the most
recent first; Enter opens a day — its commands in the order they ran — and a
command — its detail and its notes, added, never edited. The verdict on the
journal (bob/fix_witness.py) heads the list of days, in its own colour: "the
moment the log has been falsified, it must be shown explicitly, or at least be
easy to demonstrate". The lines the system log holds and the journal no longer
does have their own screen, the proof of a cut.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import os

from bob.tui import _keys

#: The list of days: Enter opens one; r shows the lines cut from the journal,
#: announced only when there are some.
_FIXDAYS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT
_FIXDAYS_CUT_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.REMOVED, _keys.HELP) + _keys.NESTED_EXIT
#: One day's commands: Enter opens one.
_FIXDAY_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT
#: One command: a adds a note — root only, announced only to root.
_FIXENTRY_KEYS = _keys.NAVIGATION + (_keys.NOTE_ADD, _keys.HELP) + _keys.NESTED_EXIT
_FIXENTRY_RO_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
#: The lines cut from the journal, as the system log holds them.
_FIXCUT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_NOTE_INPUT_KEYS = (_keys.SUBMIT,) + _keys.NESTED_EXIT


def _is_root() -> bool:
    """Whether this account writes the journal, a note included: the account
    the journal belongs to — root (fix_journal._JOURNAL_UID), and in a test or
    the demonstration the account running it."""
    from bob import _collector
    from bob import fix_journal as FJ
    # v0.46.0 — the child of a split asks root for the note (B-055 step 4)
    return os.geteuid() == FJ._JOURNAL_UID or _collector._IN_CHILD


#: v0.50.0 (decided with the user, 11 December 2026: "la coloration bleu doit
#: apparaître dans les textes informatifs", "pas dans les menus", then "en
#: gros la coloration bleu doit apparaître avec les textes jaunes") — a
#: package's or a tool's name is drawn in blue in a yellow line ("warn"), on a
#: page with no menu. On a menu a colour says an entry's state (the journals'
#: chains, found by the user on --manage-logs) and an entry carries no blue; a
#: menu's own yellow lines mark their tools themselves (bob/_names.tools_marked).
#: Never a command ("verbatim", violet whole), nor what a file holds ("raw").
TOOL_KINDS = frozenset({"warn"})
#: v0.50.0 (the user, 11 December 2026: "une commande doit être entièrement
#: violette", then "sshd -V violet" in the SSH knowledge base) — a command a
#: sentence writes is violet in every line but what a file holds ("raw", no
#: colour at all) and a command line already violet whole ("verbatim").
NO_COMMAND_KINDS = frozenset({"raw", "verbatim"})


def tools_in(kind: str, menu: bool) -> bool:
    """Whether a line of *kind* names its tools in blue, on a screen with a
    menu (a cursor) or without."""
    return kind in TOOL_KINDS and not menu


def commands_in(kind: str) -> bool:
    """Whether a line of *kind* draws the commands it writes in violet."""
    return kind not in NO_COMMAND_KINDS


#: v0.50.0 (the user, 11 December 2026: "Bleu aussi dans la prose", for
#: --explain and the knowledge bases) — the lines of a knowledge base's panel
#: that are its prose: their tools blue. Not a heading ("title"), a command
#: ("verbatim"), a file's text ("raw"), nor an information line ("info", cyan
#: on grey) or a green one ("ok"): only their commands in violet — the user,
#: the same evening, on "CIS (ssh.login_grace_time): …" and "Not measured: …
#: sshd -T -C … asks sshd", then "pareil pour les lignes vertes".
PROSE_KINDS = frozenset({"body", "warn", "alert"})


def prose(body: "list[tuple[str, str]]") -> "list[tuple[str, str]]":
    """A panel's lines, its prose marked (bob/_names.prose_marked)."""
    from bob import _names
    return [(_names.prose_marked(text) if kind in PROSE_KINDS else text, kind) for text, kind in body]


def _attrs(curses, has_color: bool) -> dict:
    from bob.tui._palette import (ACCENT, CONTEXT_ERROR, CONTEXT_INFO, CONTEXT_OK, POSITIVE, PROFILE, VERBATIM,
                                  marked_attr)
    # v0.49.0 (B-074, asked by the user, 5 December 2026) — a row marked by
    # Space ("marked": the marks' red, as --manage-cron and --manage-logs) and a
    # box ticked by Space ("on": the green of what adds or turns on), each
    # beside its ✔ — the colour never carries the state alone.
    if not has_color:
        return {"alert": curses.A_BOLD, "warn": curses.A_BOLD, "ok": curses.A_NORMAL,
                "info": curses.A_NORMAL, "logo": curses.A_BOLD,
                "verbatim": curses.A_NORMAL, "body": curses.A_NORMAL, "raw": curses.A_NORMAL,
                "title": curses.A_BOLD,
                "marked": marked_attr(curses, False), "on": curses.A_BOLD,
                # v0.51.0 — a button that cannot act (--manage-services' sheet), greyed.
                "dim": getattr(curses, "A_DIM", curses.A_NORMAL)}
    return {"alert": curses.color_pair(CONTEXT_ERROR) | curses.A_BOLD,
            "marked": marked_attr(curses, True), "on": curses.color_pair(POSITIVE) | curses.A_BOLD,
            "warn": curses.color_pair(ACCENT) | curses.A_BOLD,
            "ok": curses.color_pair(CONTEXT_OK) | curses.A_BOLD,
            # v0.44.0 (the user, 27 November 2026) — a line that only informs,
            # in the text output's cyan for information.
            "info": curses.color_pair(CONTEXT_INFO),
            "verbatim": curses.color_pair(VERBATIM),
            "body": curses.A_NORMAL,
            "dim": getattr(curses, "A_DIM", curses.A_NORMAL),
            # v0.50.0 (the user, 11 December 2026: "les logs d'audit doivent être
            # entièrement sans couleurs") — what a file holds, shown as it is
            # (a notepad's text, a copy of a configuration file): never coloured.
            "raw": curses.A_NORMAL,
            # v0.45.0 (asked by the user, 29 November 2026) — BOB's ASCII art on
            # the menu of every wizard, in the audit banner's orange.
            "logo": curses.color_pair(PROFILE) | curses.A_BOLD,
            "title": curses.color_pair(ACCENT) | curses.A_BOLD}


#: v0.44.0 (the user, 27 November 2026) — a message's first glyph says what
#: it means, as in the text output: its colour follows (CONVENTIONS.md).
_GLYPH_KIND = {"✔": "ok", "✖": "alert", "⚠": "warn", "ℹ": "info"}


def glyph_kind(text: str) -> str:
    """The kind (see :func:`_attrs`) *text*'s first glyph gives it; "body" for none."""
    from bob import _names
    return _GLYPH_KIND.get(_names.plain(text).lstrip()[:1], "body")


def carry_marks(lines: "list[str]") -> "list[str]":
    """Wrapped *lines* with a marked piece cut by the wrap closed at the end of
    its line and opened again at the start of the next: a command split over
    two lines stays violet on both."""
    from bob import _names
    opens = set(_names._KINDS)
    out, carry = [], ""
    for line in lines:
        # v0.50.0 — opened again after the next line's indent, not before it.
        body = line.lstrip(" ")
        line = line[:len(line) - len(body)] + carry + body
        state = ""
        for ch in line:
            if ch in opens:
                state = ch
            elif ch == _names.CLOSE:
                state = ""
        out.append(line + (_names.CLOSE if state else ""))
        carry = state
    return out


def put_marked(stdscr, curses, row: int, col: int, text: str, attr: int, has_color: bool,
               width: int, tools: bool = False) -> None:
    """Draw *text* at (*row*, *col*), its account names (bob/_names.py) in the
    accounts' colour, the rest in *attr*, never past *width*. v0.43.0 — every
    screen that draws a line goes through here, so no mark ever reaches the
    terminal (one screen that did not, the report preview, showed ^N…^O)."""
    from bob import _names
    from bob.output import _visual_width
    from bob.tui._palette import ACCENT, ACCOUNT, NEGATIVE, POSITIVE, TOOL, VERBATIM
    # v0.50.0 (the user, 11 December 2026: "passe tous les écrans") — with
    # *tools*, every package or tool a message names in the tools' blue
    # (bob/_names.py). Not by default: a menu's entries carry none (the user,
    # the same day: "le cron en bleu au milieu des entrées est étrange").
    if tools:
        text = _names.tools_marked(text)
    pair = {"name": ACCOUNT, "good": POSITIVE, "bad": NEGATIVE, "neutral": ACCENT, "verbatim": VERBATIM,
            "tool": TOOL}
    for piece, kind in _names.segments(text):
        piece = piece[:max(0, width - 1 - col)]
        if not piece:
            break
        if kind is None or kind == "as_is":
            piece_attr = attr
        elif kind == "strong":
            # v0.50.0 — bold, in the line's own colour; underlined too where the
            # line is bold already (a warning), or it would not stand out (the
            # user, 11 December 2026, on the secret notepad's "pass").
            piece_attr = attr | curses.A_BOLD | (curses.A_UNDERLINE if attr & curses.A_BOLD else 0)
        elif has_color:
            piece_attr = curses.color_pair(pair[kind]) | curses.A_BOLD
        elif kind == "tool":
            # Without colours, a tool's name on a bold line is underlined too.
            piece_attr = curses.A_BOLD | (curses.A_UNDERLINE if attr & curses.A_BOLD else 0)
        else:
            piece_attr = curses.A_BOLD
        try:
            stdscr.addstr(row, col, piece, piece_attr)
        except curses.error:
            pass
        # v0.50.0 — the columns the piece takes on the terminal: an emoji takes
        # two, and the next piece, placed one column short, hid the space after
        # it (the notepads' 📓, seen on the user's screen, 11 December 2026).
        col += _visual_width(piece)


def _draw(stdscr, curses, t, title: str, body: "list[tuple[str, str]]", keys, has_color: bool,
          scroll: int, cursor: "int | None", status: str) -> int:
    """One screen: the header, *body* from *scroll* with the row *cursor*
    highlighted, the chrome. Returns the body's height."""
    from bob import _names
    from bob.tui import _chrome
    from bob.tui._palette import SELECTION
    h, w = stdscr.getmaxyx()
    body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
    attrs = _attrs(curses, has_color)
    stdscr.erase()
    _chrome.draw_header(stdscr, curses, title, has_color)
    for row in range(body_h):
        i = scroll + row
        if i >= len(body):
            break
        text, kind = body[i]
        if i == cursor:
            attr = (curses.color_pair(SELECTION) | curses.A_BOLD) if has_color else curses.A_REVERSE
            text = _names.plain(text)[:w - 1].ljust(w - 1)
        else:
            attr = attrs.get(kind, curses.A_NORMAL)
            if commands_in(kind):  # v0.50.0 — a command a sentence writes, violet
                text = _names.commands_marked(text)
            if tools_in(kind, cursor is not None):  # v0.50.0 — the tools' blue: informative text only
                text = _names.tools_marked(text)
        if i != cursor and any(c in text for c in _names.OPENERS):
            # v0.43.0 — account names in their colour (bob/_names.py).
            put_marked(stdscr, curses, row + _chrome.BODY_TOP, 0, text, attr, has_color, w, tools=False)
            continue
        try:
            stdscr.addstr(row + _chrome.BODY_TOP, 0, _names.plain(text)[:w - 1], attr)
        except curses.error:
            pass
    _chrome.draw(stdscr, curses, t, keys, has_color, context=status)
    stdscr.refresh()
    return body_h


def _wrap(lines: "list[tuple[str, str]]", width: int) -> "list[tuple[str, str]]":
    """Long lines wrapped, never cut: a proof cut at the screen's edge proves
    nothing."""
    import re
    import textwrap
    from bob import _names
    out = []
    room = max(20, width - 2)
    # v0.50.0 — a row laid out in columns (bob/_columns.py) holds a "\n"
    # where a value longer than its column sends the rest below: each piece is
    # a line of its own (curses would otherwise draw the "\n" and erase the row).
    lines = [(piece, kind) for text, kind in lines for piece in text.split("\n")]
    for text, kind in lines:
        if commands_in(kind):  # v0.50.0 — marked before the cut, carried after it
            text = _names.commands_marked(text)
        # v0.43.0 (user, 23 November 2026) — a line laid out in columns goes
        # on under its last column (after its last run of two spaces or more)
        # rather than six spaces in, which broke the alignment; plain prose
        # keeps the six. Measured on the visible text, the colour marks out.
        visible = _names.plain(text)
        cols = [m.end() for m in re.finditer(r"\S {2,}", visible[:room])]
        hang = cols[-1] if cols and cols[-1] <= room - 20 else 6
        # v0.50.0 — never broken at a hyphen: a path (20auto-upgrades) or a
        # command (--manage-config) cut there reads as two words.
        pieces = textwrap.wrap(text, room, subsequent_indent=" " * hang, break_on_hyphens=False,
                               replace_whitespace=False, drop_whitespace=False) or [""]
        # v0.45.0 (CI, 29 November 2026) — the space a line was broken at went
        # on at the head of the next one, a column too far: seen only where the
        # break fell after a comma, which the operator's name moves (`runner`
        # on the CI, a shorter login here). The indent alone starts a line.
        pieces = pieces[:1] + [" " * hang + p[hang:].lstrip(" ") for p in pieces[1:]]
        # v0.50.0 — a mark the wrapping cut (a command, a name) closes at the
        # end of its line and opens again on the next: never half violet.
        out.extend((p, kind) for p in carry_marks(pieces))
    return out


def _follow(cursor: int, scroll: int, body_h: int) -> int:
    if cursor - scroll >= body_h:
        scroll = cursor - body_h + 1
    return max(0, min(scroll, cursor))


def _move(curses, act: str, ch: int, cursor: int, rows: "list[int]", body_h: int) -> int:
    """The next selectable row for a navigation key."""
    if not rows:
        return cursor
    pos = rows.index(cursor) if cursor in rows else 0
    if act == _keys.MOVE:
        pos += _keys.direction(curses, ch)
    elif act == _keys.PAGE:
        pos += body_h * _keys.direction(curses, ch)
    elif act == _keys.EDGE:
        pos = 0 if _keys.is_top(ch) else len(rows) - 1
    return rows[max(0, min(len(rows) - 1, pos))]


def read_panel(stdscr, curses, t, title, body, keys, has_color, topic: str):
    """A knowledge base's panel (SSH, Bash, APT, Samba): its prose marked —
    tools blue, commands violet (:func:`prose`) —, wrapped, then read."""
    return _read(stdscr, curses, t, title, _wrap(prose(body), stdscr.getmaxyx()[1]), keys, has_color, topic=topic)


def _read(stdscr, curses, t, title, body, keys, has_color, status: str = "", topic: "str | None" = None):
    """A text screen, scrolled until a key other than navigation; returns
    that key's action. *status* shows on the first draw. v0.45.0 (B-059) —
    with a *topic*, h shows that screen's help and the reading goes on."""
    from bob.tui import _chrome
    scroll = 0
    while True:
        h, w = stdscr.getmaxyx()
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        _draw(stdscr, curses, t, title, body, keys, has_color, scroll, None, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        top = max(0, len(body) - body_h)
        if act == _keys.MOVE:
            scroll = max(0, min(top, scroll + _keys.direction(curses, ch)))
        elif act == _keys.PAGE:
            scroll = max(0, min(top, scroll + body_h * _keys.direction(curses, ch)))
        elif act == _keys.EDGE:
            scroll = 0 if _keys.is_top(ch) else top
        elif act == _keys.HELP and topic:
            from bob.tui import _help
            _help.show(stdscr, curses, t, has_color, topic)
        elif act is not None:
            return act


def _load():
    from bob import fix_witness as W
    return W.load_verified()


def run(stdscr, curses, t, has_color: bool) -> None:
    """The journal's list of days, until Esc."""
    from bob import fix_journal as FJ
    from bob import fixlog as L
    from bob.tui import _chrome
    journal, verdict = _load()
    cursor, scroll, status = None, 0, ""
    while True:
        h, w = stdscr.getmaxyx()
        head = _wrap(L.verdict_lines(verdict, journal, t), w)
        days = FJ.days(journal)
        body = head + [("", "body")] + [L.day_row(day, entries, verdict, t) for day, entries in days]
        rows = list(range(len(head) + 1, len(body)))
        if cursor not in rows:
            cursor = rows[0] if rows else None
        keys = _FIXDAYS_CUT_KEYS if verdict.removed else _FIXDAYS_KEYS
        title = "  bob --manage-logs    " + t("manage_logs.fix_journal_title")
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        scroll = _follow(cursor, scroll, body_h) if cursor is not None else scroll
        if cursor is not None and cursor == rows[0]:
            scroll = 0                       # the verdict stays in view at the top
        _draw(stdscr, curses, t, title, body, keys, has_color, scroll, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'fix_days'):
            continue
        if act == _keys.BACK:
            return
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE) and cursor is not None:
            cursor = _move(curses, act, ch, cursor, rows, body_h)
        elif act == _keys.SELECT and cursor is not None:
            day, entries = days[rows.index(cursor)]
            _day(stdscr, curses, t, has_color, day)
            journal, verdict = _load()
        elif act == _keys.REMOVED and verdict.removed:
            body = _wrap([(t("fixlog.removed_title", count=len(verdict.removed)), "alert"), ("", "body")]
                         + L.removed_lines(verdict, t), w)
            _read(stdscr, curses, t, title + " › " + t("manage_logs.fix_cut_title"), body, _FIXCUT_KEYS,
                  has_color, topic="fix_cut")


def _day(stdscr, curses, t, has_color: bool, day: str) -> None:
    """One day's commands, in the order they ran, until Esc."""
    from bob import fix_journal as FJ
    from bob import fixlog as L
    from bob.tui import _chrome
    cursor, scroll = 0, 0
    while True:
        journal, verdict = _load()
        entries = dict(FJ.days(journal)).get(day, [])
        if not entries:
            return
        h, w = stdscr.getmaxyx()
        body = [L.entry_row(e, verdict, t, w - 1) for e in entries]
        cursor = max(0, min(cursor, len(body) - 1))
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FIXDAY_KEYS, w))
        scroll = _follow(cursor, scroll, body_h)
        title = "  bob --manage-logs    " + t("manage_logs.fix_journal_title") + " › " + L.day_label(day, t)
        _draw(stdscr, curses, t, title, body, _FIXDAY_KEYS, has_color, scroll, cursor, "")
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FIXDAY_KEYS)
        from bob.tui import _help
        if _help.handled(act, stdscr, curses, t, has_color, 'fix_day'):
            continue
        if act == _keys.BACK:
            return
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _move(curses, act, ch, cursor, list(range(len(body))), body_h)
        elif act == _keys.SELECT:
            _entry(stdscr, curses, t, has_color, entries[cursor].id, title)


def _entry(stdscr, curses, t, has_color: bool, entry_id: str, parent_title: str) -> None:
    """One command: its detail, what its witness says, its notes."""
    from bob import fix_journal as FJ
    from bob import fixlog as L
    from bob.tui import _chrome
    keys = _FIXENTRY_KEYS if _is_root() else _FIXENTRY_RO_KEYS
    status = ""
    while True:
        journal, verdict = _load()
        entry = next((e for e in journal.entries if e.id == entry_id), None)
        if entry is None:
            return
        _h, w = stdscr.getmaxyx()
        detail = L.entry_detail(entry, verdict, t)
        if keys is _FIXENTRY_RO_KEYS:
            # The user (20 November 2026): with a not announced, nothing said
            # a note could be added at all — say who can, and how.
            detail.append((t("manage_logs.fix_note_needs_root", cmd="sudo bob --manage-logs"), "warn"))
        body = _wrap(detail, w)
        title = parent_title + " › " + L.clock(entry.at)
        act = _read(stdscr, curses, t, title, body, keys, has_color, status, topic="fix_entry")
        status = ""
        if act == _keys.BACK:
            return
        if act == _keys.NOTE_ADD:
            from bob.manage_logs import _context_input
            text = _context_input(stdscr, t, _NOTE_INPUT_KEYS, t("manage_logs.fix_note_prompt"))
            if text is None or not text.strip():
                status = _chrome.info(t("manage_logs.fix_note_cancelled"))
                continue
            try:
                FJ.add_note(entry.id, text)
                status = _chrome.done(t("manage_logs.fix_note_added"))
            except (FJ.FixJournalError, OSError) as exc:
                from bob.fixes import _journal_reason
                status = _chrome.refused(t("manage_logs.fix_note_failed", reason=_journal_reason(exc, t)))
