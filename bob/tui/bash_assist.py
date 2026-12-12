"""v0.50.0 (B-077) — the assisted edit of bash's settings in bob
--manage-config: ``a`` on the settings' screen (then the file: your
``~/.bashrc``, or BOB's file for every account, /etc/profile.d/bob.sh), or
in the view of one of those two files. The engine is ``bob/bash_assist.py``.

Every field shows what this file says and what bash applies for this
account (at a login, in a terminal), measured when the form opens; ``i``
opens the setting's panel. ``w`` shows the difference before anything is
written. Then, decided with the user (6 December 2026): right after the
write, a new login shell and a new terminal shell are started; one that no
longer starts (an error, or no answer within ten seconds) gives the former
text back at once. What bash applies is then measured again, and shown
beside what was asked.

The same new shells are started after any write of a bash file from
--manage-config (e, a copy restored): the screens of bob/tui/config.py
call :func:`after_write`.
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
    return config_title(t, path, t("bash_assist_ui.title"), *more)


def targets(files) -> "list":
    """The two files the assisted edit writes: the account's ~/.bashrc, BOB's
    file for every account."""
    own = next((f for f in files if f.own and f.path.name == ".bashrc"), None)
    bob = next((f for f in files if f.role == "bob"), None)
    return [f for f in (own, bob) if f is not None]


def writable(f) -> bool:
    return f.tool == "bashrc" and ((f.own and f.path.name == ".bashrc") or f.role == "bob")


def choose_and_assist(stdscr, curses, t, has_color, home) -> str:
    """a on the settings' screen: which file, then its form."""
    from bob import config_files as C
    from bob.tui.config import _title as config_title
    from bob.tui.cron import _curses_choice_screen
    found = targets(C.files("bashrc"))
    labels = [t("bash_assist_ui.target.own", path=str(f.path)) if f.own
              else t("bash_assist_ui.target.bob", path=str(f.path)) for f in found]
    choice = _curses_choice_screen(stdscr, t, config_title(t, t("config_files.tool.bashrc"),
                                                           t("bash_assist_ui.title")),
                                   t("bash_assist_ui.target_prompt"), labels, 0)
    if choice is None:
        return ""
    return assist(stdscr, curses, t, has_color, found[choice])


def _text_of(t, f) -> "str | None":
    from bob import config_files as C
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


def assist(stdscr, curses, t, has_color, f, text: "str | None" = None) -> str:
    """The form of *f* (one of :func:`targets`)."""
    from bob.tui import _chrome
    if not writable(f):
        return _chrome.info(t("bash_assist_ui.not_this_file", path=str(f.path)))
    if text is None:
        text = _text_of(t, f)
    if text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    return form(stdscr, curses, t, has_color, f, text)


# --------------------------------------------------------------------------
# The form
# --------------------------------------------------------------------------

def field_row(t, n: int, s, here, ms, pending):
    """One field's row (bob/_columns.py). v0.50.0 — in columns, never
    coloured: the audit judges the system's umask (login.defs, PAM), not the
    value a shell started here measures (CONVENTIONS.md)."""
    from bob.tui import bash_knowledge as BK
    from bob._columns import Cell, Row
    cells = [Cell(t("bash_assist_ui.here"), here if here is not None else "—")]
    for c in ("login", "terminal"):
        m = ms.get(c)
        cells.append(Cell(t("bash_kb_ui.ctx_short." + c),
                          BK.shown(t, s, m.values.get(s.key)) if m is not None and m.ok else "—"))
    tail = "" if pending is _UNSET else "→ " + (t("bash_assist_ui.removed") if pending is None else pending)
    return Row(f"  {n:>2}  {s.name}", tuple(cells), tail)


def form_rows(t, text: str, answers: dict, ms) -> "tuple[list[tuple[str, str]], list]":
    from bob import bash_assist as A
    from bob import bash_knowledge as K
    rows: list = []
    picks = []
    n = 0
    for group in K.GROUPS:
        mine = [s for s in K.settings() if s.group == group and s.editable]
        if not mine:
            continue
        rows.append(("  " + t(f"bash_kb_ui.group.{group}"), "title"))
        for s in mine:
            n += 1
            rows.append(field_row(t, n, s, A.current(s, text), ms, answers.get(s.key, _UNSET)))
            picks.append(s)
        rows.append(("", "body"))
    ro = [s.name for s in K.settings() if not s.editable]
    rows.append(("  " + t("bash_assist_ui.read_only", names=", ".join(ro)), "info"))
    from bob import _columns
    return _columns.laid(rows), picks


def _ask_value(stdscr, curses, t, has_color, title: str, s, current: str) -> "str | None":
    """The value typed for *s*; None: cancelled. Raises ValueError with the
    refusal's text. v0.50.0 — on/off and a list of known words are chosen
    in a list (bob/tui/pick.py), a list's words marked."""
    from bob import bash_assist as A
    from bob import manage_logs as ml
    if s.type == "onoff" or s.values:
        from bob.tui import pick
        many = s.type == "list"
        got = pick.value(stdscr, curses, t, has_color, title, s.name, ("on", "off") if s.type == "onoff" else s.values,
                         current.split(":") if many else [current], many=many, topic="pick_value")
        if not got:
            return None
        typed = ":".join(got)
        why = A.check_value(s, typed)
        if why:
            raise ValueError(t(f"bash_assist_ui.bad.{why}", name=s.name, value=typed))
        return A.written_value(s, typed)
    hint = (":".join(s.values) if s.type == "list" else ", ".join(s.values)) if s.values \
        else t(f"bash_assist_ui.kind.{s.type}")
    typed = ml._context_input(stdscr, t, None, t("bash_assist_ui.value_prompt", name=s.name, hint=hint), current)
    if typed is None or not typed.strip():
        return None
    why = A.check_value(s, typed)
    if why:
        raise ValueError(t(f"bash_assist_ui.bad.{why}", name=s.name, value=typed.strip()))
    return A.written_value(s, typed)


def form(stdscr, curses, t, has_color, f, text: str) -> str:
    from bob import bash_assist as A
    from bob import bash_knowledge as K
    from bob.tui import _chrome, _help
    from bob.tui import bash_knowledge as BK
    from bob.tui import fixlog as _fl
    BK._measuring(stdscr, curses, t, has_color, _title(t, str(f.path)))
    ms = K.measures()
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    note = "bob" if f.role == "bob" else "own"
    head = [("  " + t(f"bash_assist_ui.intro.{note}", path=str(f.path)), "info")] \
        + BK.not_measured_lines(t, ms) + [("", "body")]
    while True:
        rows, picks = form_rows(t, text, answers, ms)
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
        if _help.handled(act, stdscr, curses, t, has_color, "bash_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            cur = answers.get(s.key, A.current(s, text)) or ""
            try:
                got = _ask_value(stdscr, curses, t, has_color, _title(t, str(f.path), s.name), s, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if A.current(s, text) is not None or s.key in answers:
                answers[s.key] = None
            else:
                status = _chrome.info(t("bash_assist_ui.nothing_to_remove", name=s.name))
        elif act == _keys.KNOWLEDGE:
            status = BK.show(stdscr, curses, t, has_color, s, ms=ms)
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            new = A.generate(text, answers, bob_file=f.role == "bob")
            got = review_and_write(stdscr, curses, t, has_color, f, text, new, answers, ms)
            if got is not None:
                return got


# --------------------------------------------------------------------------
# The review, the write, the new shells
# --------------------------------------------------------------------------

def review_lines(t, f, old: str, new: str, answers: dict, ms) -> "list[tuple[str, str]]":
    from bob import bash_knowledge as K
    from bob.tui import bash_knowledge as BK
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    body += [("", "body"), ("  " + t("bash_assist_ui.now_head"), "title")]
    for key, value in answers.items():
        s = K.lookup(key)
        body.append(("    " + t("bash_assist_ui.now_row", name=s.name,
                                  wanted=t("bash_assist_ui.removed") if value is None else value,
                                  values=BK._context_values(t, s, ms)), "body"))
    body += [("", "body"), ("  " + t("bash_assist_ui.who_reads." + ("bob" if f.role == "bob" else "own")), "info"),
             ("  " + t("bash_assist_ui.review_foot"), "info")]
    return body


def _write(stdscr, t, f, base: str, new: str):
    """*new* written on the text the form read (a file changed since is
    never overwritten): the account's own file under that account, BOB's
    file by root through config_files.edit."""
    from bob import config_files as C
    from bob.tui import config as screen

    def editor(argv) -> int:
        with open(argv[-1], "rb") as fh:
            now = fh.read()
        if now != base.encode("utf-8"):
            return 1
        with open(argv[-1], "wb") as fh:
            fh.write(new.encode("utf-8"))
        return 0
    said: "list[str]" = []
    try:
        if f.own:
            return C.write_own(f, base.encode("utf-8"), new.encode("utf-8"), t, say=said.append), said
        return C.edit(f, t, run_editor=editor, ask=screen._asker(stdscr, t), say=said.append), said
    except C.ConfigError as exc:
        return None, [t(f"config_files.err.{exc.key}", **exc.vars)]


def review_and_write(stdscr, curses, t, has_color, f, base: str, new: str, answers: dict, ms) -> "str | None":
    """The review; y writes, then the new shells. None: back to the form."""
    from bob import bash_knowledge as K
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    body = _fl._wrap(review_lines(t, f, base, new, answers, ms), stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("ssh_assist_ui.review")), body, keys,
                        has_color, topic="bash_assist_review")
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            before = K.start_all()
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return after_write(stdscr, curses, t, has_color, f, base, new, before, status, answers)
        _help.handled(act, stdscr, curses, t, has_color, "bash_assist_review")


def _after_write(t, f, out, said) -> str:
    """The write's own outcome, as the status says it."""
    from bob import config_files as C
    from bob.tui import _chrome
    if out is None:
        return _chrome.refused(" ".join(said))
    if out.kind in ("editor", "changed"):
        return _chrome.refused(t("ssh_assist_ui.changed_meanwhile", path=str(f.path)))
    if out.kind == "refused":
        hint = C.refusal_hint(f.tool, out.lines, t)
        return _chrome.refused(t("ssh_assist_ui.refused", path=str(f.path), said="; ".join(out.lines))
                               + (" " + hint if hint else ""))
    if out.kind == "unchanged":
        return _chrome.info(t("config_ui.unchanged", path=str(f.path)))
    if out.kind == "refused_team":
        return _chrome.refused(" ".join(s.strip() for s in said) or t("config_ui.not_written", path=str(f.path)))
    if out.kind != "written":
        return _chrome.refused(t("config_ui.failed", path=str(f.path), reason="; ".join(out.lines)))
    return " ".join([t("config_ui.written", path=str(f.path))] + [x.strip() for x in said])


def give_back(t, f, base: str, new: str) -> "tuple[str, str]":
    """The former text back into *f*: ("done" | "skipped" | "failed", what
    was said)."""
    from bob import config_files as C
    try:
        if f.own:
            out = C.write_own(f, new.encode("utf-8"), base.encode("utf-8"), t)
            return ("done" if out.kind == "written" else "skipped" if out.kind == "changed" else "failed"), \
                "; ".join(out.lines)
        return C.give_back_written("bashrc", str(f.path)), ""
    except C.ConfigError as exc:
        return "failed", t(f"config_files.err.{exc.key}", **exc.vars)
    except (OSError, ValueError) as exc:
        return "failed", str(exc)


def after_write(stdscr, curses, t, has_color, f, base: str, new: str, before: dict, done: str,
                answers: "dict | None" = None) -> str:
    """Right after a bash file was written: a new login shell and a new
    terminal shell. One that started before and no longer does gives the
    former text back at once; new words on bash's error output are shown,
    and the change kept only once confirmed. Then what bash applies, measured
    again (the form's settings beside what was asked)."""
    from bob import bash_knowledge as K
    from bob.tui import _chrome
    from bob.tui import bash_knowledge as BK
    from bob.tui import fixlog as _fl
    title = _title(t, str(f.path), t("bash_assist_ui.result"))
    BK._measuring(stdscr, curses, t, has_color, title)
    after = K.start_all()
    broken = K.broken(before, after)
    if broken:
        got, said = give_back(t, f, base, new)
        body = [("  " + t("bash_assist_ui.broken", path=str(f.path)), "alert"), ("", "body")]
        for c in broken:
            st = after[c]
            why = t("bash_assist_ui.timeout", seconds=K.TIMEOUT) if st.state == "timeout" \
                else t("bash_assist_ui.exit", code=st.code if st.code is not None else "?")
            body.append(("  " + t("bash_assist_ui.broken_ctx", context=t("bash_kb_ui.ctx." + c), why=why), "alert"))
            body += [("      " + ln, "verbatim") for ln in st.said[-8:]]
        body += [("", "body"), ("  " + t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said),
                                "ok" if got == "done" else "alert")]
        _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
                  topic="bash_assist_result")
        text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
        return _chrome.done(text) if got == "done" else _chrome.refused(text)
    fresh = K.new_words(before, after)
    if fresh:
        body = [("  " + t("bash_assist_ui.new_words", path=str(f.path)), "warn"), ("", "body")]
        for c, lines in fresh.items():
            body.append(("  " + t("bash_kb_ui.ctx." + c) + ":", "body"))
            body += [("      " + ln, "verbatim") for ln in lines[-8:]]
        from bob.tui.config import _title as config_title
        _fl._draw(stdscr, curses, t, config_title(t, str(f.path)), _fl._wrap(body, stdscr.getmaxyx()[1]),
                  _chrome.CONFIRM_ACTIONS, has_color, 0, None, "")
        if not _chrome.ask_confirm(stdscr, curses, t, t("bash_assist_ui.keep_ask")):
            got, said = give_back(t, f, base, new)
            text = t(f"bash_assist_ui.given_back.{got}", path=str(f.path), said=said)
            return _chrome.done(text) if got == "done" else _chrome.refused(text)
    done = done + " " + t("bash_assist_ui.started")
    if not answers:
        return _chrome.done(done)
    ms = K.measures()
    body = [("  " + t("bash_assist_ui.started_long"), "ok"), ("", "body"),
            ("  " + t("bash_assist_ui.measured_again"), "title")]
    body += BK.not_measured_lines(t, ms)
    from bob import bash_assist as A
    for key, value in answers.items():
        s = K.lookup(key)
        body.append(("  " + t("bash_assist_ui.now_row", name=s.name,
                              wanted=t("bash_assist_ui.removed") if value is None else value,
                              values=BK._context_values(t, s, ms)), "body"))
        if value is None:
            continue
        for c in K.CONTEXTS:
            m = ms.get(c)
            if m is None or not m.ok:
                continue
            v = m.values.get(s.key)
            got = v.value if v is not None and v.state == "set" else None
            if not K.same(s, A.written_value(s, value) if s.kind != "var" else value, got):
                evs = K.events(s, m)
                where = f"{evs[-1].path}:{evs[-1].number}" if evs else ""
                key_text = "bash_assist_ui.not_applied_line" if where else "bash_assist_ui.not_applied"
                if f.role == "bob" and c == "terminal" and str(f.path) not in m.files:
                    key_text = "bash_assist_ui.not_read_terminal"
                body.append(("      " + t(key_text, context=t("bash_kb_ui.ctx." + c), where=where), "warn"))
    _fl._read(stdscr, curses, t, title, _fl._wrap(body, stdscr.getmaxyx()[1]), _RESULT_KEYS, has_color,
              topic="bash_assist_result")
    return _chrome.done(done)
