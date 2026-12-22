"""v0.51.0 — the assisted edit of CUPS's directives in bob --manage-config:
``a`` on the directives' screen (the form of the row's file), or in the view
of cupsd.conf or cups-files.conf. The engine is ``bob/cups_knowledge.py``.

Every field shows what this file says; ``i`` opens the directive's panel.
``w`` shows the difference before anything is written. The write goes
through config_files (root, the text checked by ``cupsd -t`` on a copy
first: a text cupsd refuses is never written), then the restart of cupsd is
proposed — ``cups.service`` cannot reload (``CanReload=no``, measured with
cups 2.4.10, 12 December 2026) — and run only when confirmed.
"""

from __future__ import annotations

from bob.tui import _keys

_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.labelled(_keys.KNOWLEDGE, "setting"),
                                 _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

_UNSET = object()


def _title(t, path: str, *more: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, path, t("cups_assist_ui.title"), *more)


def fields(f) -> list:
    """The directives the form of *f* writes."""
    from bob import cups_knowledge as K
    from bob.tui.cups_knowledge import KIND
    return [s for s in K.settings() if KIND[s.file] == f.kind]


def assist(stdscr, curses, t, has_color, f, text: "str | None" = None, start=None) -> str:
    """The form of *f* (cupsd.conf or cups-files.conf). *start* (v0.59.0, B-124
    lot 4): a setting key to open the cursor on — the pont from an audit
    finding."""
    from bob.tui import _chrome
    from bob.tui import cups_knowledge as CK
    if f is None or f.tool != "cups" or f.kind not in CK.KIND.values():
        return _chrome.info(t("cups_assist_ui.not_this_file", path=str(f.path) if f is not None else "—"))
    if text is None:
        text = CK.text_of(f)
    if text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    return form(stdscr, curses, t, has_color, f, text, start=start)


# --------------------------------------------------------------------------
# The form
# --------------------------------------------------------------------------

def pending_text(t, value) -> str:
    if value is None:
        return t("cups_assist_ui.removed")
    return " ".join(value) if isinstance(value, list) else value


def form_rows(t, f, text: str, answers: dict) -> "tuple[list[tuple[str, str]], list]":
    from bob import cups_knowledge as K
    from bob import _columns
    from bob._columns import Cell, Row
    from bob.tui import cups_knowledge as CK
    rows: list = []
    picks = []
    n = 0
    mine = fields(f)
    for group in K.GROUPS:
        here = [s for s in mine if s.group == group]
        if not here:
            continue
        rows.append(("  " + t(f"cups_kb_ui.group.{group}"), "title"))
        for s in here:
            n += 1
            pending = answers.get(s.key, _UNSET)
            tail = "" if pending is _UNSET else "→ " + pending_text(t, pending)
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell(t("cups_assist_ui.here"),
                                                          CK.shown(t, s, K.values(s, text))),), tail))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def ask_value(stdscr, curses, t, has_color, title: str, s, current: "list[str]"):
    """The value chosen or typed for *s* (a list for Listen and Port); None:
    cancelled. Raises ValueError with the refusal's text."""
    from bob import cups_knowledge as K
    from bob import manage_logs as ml
    if s.type in ("bool", "choice"):
        from bob.tui import pick
        choices = ("Yes", "No") if s.type == "bool" else s.values
        now = ["Yes" if K.as_bool(current[-1]) else "No"] if s.type == "bool" and current \
            and K.as_bool(current[-1]) is not None else current[-1:]
        got = pick.value(stdscr, curses, t, has_color, title, s.name, choices, now, topic="pick_value")
        return got[0] if got else None
    hint = t(f"cups_assist_ui.kind.{s.type}")
    typed = ml._context_input(stdscr, t, None, t("cups_assist_ui.value_prompt", name=s.name, hint=hint),
                              " ".join(current) if s.multi else (current[-1] if current else ""))
    if typed is None or not typed.strip():
        return None
    wanted = typed.split() if s.multi else [typed.strip()]
    for v in wanted:
        why = K.check_value(s, v)
        if why:
            raise ValueError(t(f"cups_assist_ui.bad.{why}", name=s.name, value=v))
    return [K.written_value(s, v) for v in wanted] if s.multi else K.written_value(s, wanted[0])


def generate(text: str, answers: dict) -> str:
    """*text* with every answer of the form written, in the base's order."""
    from bob import cups_knowledge as K
    for s in K.settings():
        if s.key in answers:
            text = K.generate(s, text, answers[s.key])
    return text


def form(stdscr, curses, t, has_color, f, text: str, start=None) -> str:
    from bob import cups_knowledge as K
    from bob.tui import _chrome, _help
    from bob.tui import cups_knowledge as CK
    from bob.tui import fixlog as _fl
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    if start is not None:
        cursor_i = next((i for i, s in enumerate(form_rows(t, f, text, answers)[1]) if s.key == start), 0)
    head = [("  " + t("cups_assist_ui.intro", path=str(f.path)), "info"), ("", "body")]
    while True:
        rows, picks = form_rows(t, f, text, answers)
        h, w = stdscr.getmaxyx()
        from bob.tui.ssh_assist import _laid
        body, selectable = _laid(head + rows, w, lambda x, k: k == "body" and bool(x.strip()))
        selectable = [i for i in selectable if i >= len(_fl._wrap(head, w))]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FORM_KEYS, w))
        at = selectable[cursor_i]
        end = selectable[cursor_i + 1] - 1 if cursor_i + 1 < len(selectable) else len(body) - 1
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, end - body_h + 1)
        _fl._draw(stdscr, curses, t, _title(t, str(f.path)), body, _FORM_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "cups_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            pending = answers.get(s.key, _UNSET)
            cur = K.values(s, text) if pending is _UNSET else [] if pending is None \
                else pending if isinstance(pending, list) else [pending]
            try:
                got = ask_value(stdscr, curses, t, has_color, _title(t, str(f.path), s.name), s, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if K.lines_of(s, text) or s.key in answers:
                answers[s.key] = None
            else:
                status = _chrome.info(t("cups_assist_ui.nothing_to_remove", name=s.name))
        elif act == _keys.KNOWLEDGE:
            status = CK.show(stdscr, curses, t, has_color, s, read={f.kind: (f, text)})
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            got = review_and_write(stdscr, curses, t, has_color, f, text, generate(text, answers))
            if got is not None:
                return got


# --------------------------------------------------------------------------
# The review, the write, the restart proposed
# --------------------------------------------------------------------------

def review_lines(t, f, old: str, new: str) -> "list[tuple[str, str]]":
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    body += [("", "body"), ("  " + t("cups_assist_ui.review_foot"), "info")]
    return body


def review_and_write(stdscr, curses, t, has_color, f, base: str, new: str) -> "str | None":
    """The review; y writes (cupsd -t first), then the restart proposed.
    None: back to the form."""
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui.apt_assist import _write
    from bob.tui.bash_assist import _after_write
    from bob.tui.config import propose_reload
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    body = _fl._wrap(review_lines(t, f, base, new), stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("ssh_assist_ui.review")), body, keys,
                        has_color, topic="cups_assist_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return propose_reload(stdscr, curses, t, f, status)
        _help.handled(act, stdscr, curses, t, has_color, "cups_assist_review")
