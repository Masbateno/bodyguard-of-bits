"""v0.50.0 — what BOB can list is chosen in a list, never typed.

Asked by the user (11 December 2026), on the keys allowed into an account:
"il ne serait pas possible d'afficher la liste des clés disponibles et
permettre de sélectionner dans cette liste ?", then "il faudrait généraliser
ce comportement partout pour chaque situation équivalente". Chosen with the
user the same day: the key to allow (``--manage-config``), the key of a new
account (``--manage-team``), the closed values of the assisted forms (SSH,
Bash, APT, Samba), the line of a file whose panel ``i`` opens, and APT's
``signed-by`` keyring.

One screen for all of them, the way every list of BOB reads
(CONVENTIONS.md, "A list marks the way every list marks"): rows numbered;
where several may be taken, Space marks one (✔ and the marks' colour), ``a``
marks all, ``u`` unmarks; Enter takes the marked ones, else the one under the
cursor; Esc goes back, nothing chosen. A row shown but not to be taken (a key
already allowed) is drawn in the information colour and the cursor skips it.
When something outside the list may still be given, the last row says so
("Paste a line…", "Another path…") and the caller asks for it as before.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

#: What :func:`choose` returns when the last row (something typed) is taken.
OTHER = "other"

_ONE_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.HELP) + _keys.NESTED_EXIT
_MANY_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.TOGGLE, _keys.ALL, _keys.HELP) + _keys.NESTED_EXIT
_MANY_MARKED_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.TOGGLE, _keys.UNMARK, _keys.HELP) + _keys.NESTED_EXIT


def rows(items: "list[str]", marked: "set[int]", unavailable: "set[int]",
         other: str, numbered: bool = True, kinds: "dict[int, str] | None" = None) -> "list[tuple[str, str]]":
    """The list's rows: number, ✔ when marked, the item; *other* last.
    Not *numbered*: the items carry their own (a file's line numbers).
    *kinds*: an item's colour when neither marked nor unavailable."""
    out = []
    for i, text in enumerate(items):
        kind = "marked" if i in marked else ("info" if i in unavailable else (kinds or {}).get(i, "body"))
        number = f"{i + 1:>3}  " if numbered else ""
        out.append((f"{' ✔' if i in marked else '  '}{number}{text}", kind))
    if other:
        out.append(("  " + other, "ok"))
    return out


def choose(stdscr, curses, t, has_color: bool, title: str, head: str, items: "list[str]", *,
           many: bool = False, other: str = "", current: "tuple[int, ...]" = (),
           unavailable: "tuple[int, ...] | set[int]" = (), tail: "list[tuple[str, str]] | None" = None,
           numbered: bool = True, status: str = "", kinds: "dict[int, str] | None" = None,
           topic: str) -> "list[int] | str | None":
    """The indexes of *items* chosen (one unless *many*), :data:`OTHER` for
    the last row, None on Esc. *current*: marked at the start when *many*,
    else the row the cursor starts on."""
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    unavailable = set(unavailable)
    marked = set(current) if many else set()
    first = 2
    selectable = [first + i for i in range(len(items)) if i not in unavailable]
    if other:
        selectable.append(first + len(items))
    if not selectable:
        return None
    start = next((first + i for i in current if first + i in selectable), selectable[0]) if not many \
        else selectable[0]
    cursor, scroll = start, 0
    while True:
        h, w = stdscr.getmaxyx()
        keys = (_MANY_MARKED_KEYS if marked else _MANY_KEYS) if many else _ONE_KEYS
        body = [("  " + head, "body"), ("", "body")] + rows(items, marked, unavailable, other, numbered, kinds)
        if tail:
            body += [("", "body")] + _fl._wrap(tail, w)
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        scroll = _fl._follow(cursor, scroll, body_h)
        if cursor < scroll:
            scroll = cursor
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, scroll, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        if _help.handled(act, stdscr, curses, t, has_color, topic):
            continue
        if act == _keys.BACK:
            return None
        i = cursor - first
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, selectable, body_h)
        elif many and act == _keys.TOGGLE and i < len(items):
            marked.symmetric_difference_update({i})
        elif many and act == _keys.ALL:
            marked = {j for j in range(len(items)) if j not in unavailable}
        elif many and act == _keys.UNMARK:
            marked.clear()
        elif act == _keys.SELECT:
            if marked:
                return sorted(marked)
            return [i] if i < len(items) else OTHER


def value(stdscr, curses, t, has_color: bool, title: str, name: str, values, current: "list[str]", *,
          many: bool = False, topic: str) -> "list[str] | None":
    """A value of a closed set (yes/no, a choice the manual lists), chosen:
    the current one said, and where the cursor starts (*many*: marked). No
    row to type: any other value is refused by the form's own check."""
    values = list(values)
    now = {c.lower() for c in current if c}
    cur = tuple(i for i, v in enumerate(values) if v.lower() in now)
    items = [f"{v}  {t('pick.current')}" if i in cur else v for i, v in enumerate(values)]
    got = choose(stdscr, curses, t, has_color, title, t("pick.value_head", name=name), items,
                 many=many, current=cur, topic=topic)
    if got is None or got == OTHER:
        return None
    return [values[i] for i in got]


def line(stdscr, curses, t, has_color: bool, title: str, text: str, *, comments: str = "#",
         current: int = 0, status: str = "", tones: "dict[int, str] | None" = None,
         topic: str = "pick_line") -> "int | None":
    """The number of a line of *text* chosen among those that say something
    (neither blank nor a comment starting with one of *comments*); None on
    Esc, 0 when there is none. Shown as the file holds it (no colour inside,
    bob/_names.as_is), after its own number.

    v0.51.0 (asked by the user, 12 December 2026: "il serait bien de signaler
    les lignes qui comportent un warning") — *tones* {number: "warn" |
    "alert"}: those lines drawn in that colour, ⚠ or ✖ after the number, as
    in the file's view."""
    from bob import _names
    lines = text.splitlines()
    numbers = [n for n, ln in enumerate(lines, 1) if ln.strip() and ln.strip()[0] not in comments]
    if not numbers:
        return 0
    width = len(str(numbers[-1]))
    tones = tones or {}
    glyph = {"alert": "✖", "warn": "⚠"}
    if tones:
        items = [f"{n:>{width}} {glyph.get(tones.get(n), ' ')} {_names.as_is(lines[n - 1].rstrip())}"
                 for n in numbers]
    else:
        items = [f"{n:>{width}}  {_names.as_is(lines[n - 1].rstrip())}" for n in numbers]
    kinds = {i: tones[n] for i, n in enumerate(numbers) if tones.get(n) in glyph}
    got = choose(stdscr, curses, t, has_color, title, t("pick.line_head"), items, numbered=False,
                 current=tuple(i for i, n in enumerate(numbers) if n == current), status=status, kinds=kinds,
                 topic=topic)
    if got is None or got == OTHER:
        return None
    return numbers[got[0]]


def browse(stdscr, curses, t, has_color: bool, title: str, text, opened, *, comments: str = "#",
           tones=None, topic: str = "pick_line") -> str:
    """``i`` (or ``a``) on a file: the list of its lines, then *opened*
    (number, text) → the panel (or form) of the line chosen. Esc on the panel comes back to the list, its
    cursor on that line, to open another (asked by the user, 11 December
    2026: "il faudrait pouvoir revenir en arrière avec echap et sélectionner
    une autre entrée … sans avoir à invoquer l'option i à chaque fois");
    what *opened* says (a line that sets nothing BOB knows) is shown on the
    list. Esc on the list goes back to the file.

    *text*: the file's text, or a function that reads it again before each
    list — after ``a``'s form has written, the lines offered are the file's
    as it is now, never as it was. *opened* gets (number, that text).
    *tones*: that text → {line number: "warn" | "alert"}, the lines a finding
    of BOB concerns, marked as the file's view marks them (v0.51.0)."""
    from bob.tui import _chrome
    at, status = 0, ""
    while True:
        try:
            now = text() if callable(text) else text
        except Exception as exc:     # the file gone or refused since: said, back to its view
            return _chrome.refused(t("pick.reread_failed", error=getattr(exc, "key", "") or str(exc)))
        number = line(stdscr, curses, t, has_color, title, now, comments=comments, current=at,
                      status=status, tones=tones(now) if tones else None, topic=topic)
        if number is None:
            return ""
        if not number:
            return _chrome.info(t("pick.no_line"))
        at = number
        status = opened(number, now) or ""
