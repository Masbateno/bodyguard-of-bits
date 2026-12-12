"""v0.51.0 — GRUB in bob --manage-config (asked by the user, 12 December
2026: "Réglages + mot de passe"): its menu (1 the files, 2 the settings of
/etc/default/grub, 3 the kernel's command line, 4 the superuser password),
each setting beside the lines that give it, each kernel parameter beside the
running kernel's command line; their panels, the assisted edits, and
grub.cfg made again only when proposed and confirmed. The engine is
bob/grub_knowledge.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_MENU_ITEMS = ("files", "settings", "cmdline", "password")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_CMDLINE_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.ASSIST, "param"), _keys.HELP) \
    + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_PASSWORD_KEYS = _keys.NAVIGATION + (_keys.labelled(_keys.ASSIST, "superuser"),
                                     _keys.labelled(_keys.FIELD_REMOVE, "superuser"), _keys.HELP) + _keys.NESTED_EXIT
_FORM_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.FIELD_REMOVE, _keys.labelled(_keys.KNOWLEDGE, "setting"),
                                 _keys.FORM_WRITE, _keys.HELP) + _keys.NESTED_EXIT
_REVIEW_KEYS = (_keys.CONFIRM,) + _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_RESULT_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

_UNSET = object()


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.grub"), *parts)


def _account() -> str:
    import os
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def _findings(t) -> list:
    from bob import config_files as C
    try:
        return list(C.findings("grub", t))
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty
        return []


def file_of(role: str, path: "str | None" = None):
    """A GRUB file as config_files lists it: by *role* (main, bob), or by *path*."""
    from bob import config_files as C
    return next((f for f in C.files("grub") if (str(f.path) == path if path else f.role == role)), None)


def text_of(f) -> "str | None":
    from bob import config_files as C
    if f is None:
        return None
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


def _where(ln) -> str:
    return f"{ln.path}:{ln.number}"


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import grub_knowledge as G
    return [(f"  1  📄 {t('grub_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('grub_ui.menu.settings')} — {t('grub_ui.menu_settings_count', count=len(G.settings()))}",
             "body"),
            (f"  3  🐧 {t('grub_ui.menu.cmdline')} — {t('grub_ui.menu_params_count', count=len(G.params()))}",
             "body"),
            (f"  4  🔑 {t('grub_ui.menu.password')} — {t('grub_ui.menu_password')}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    from bob import config_files as C
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("grub") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "grub_menu"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(_MENU_ITEMS))), len(_MENU_ITEMS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            item = _MENU_ITEMS[cursor]
            if item == "files":
                status = files_screen()
            elif item == "settings":
                status = settings_list(stdscr, curses, t, has_color)
            elif item == "cmdline":
                status = cmdline_list(stdscr, curses, t, has_color)
            else:
                status = password_screen(stdscr, curses, t, has_color)


# --------------------------------------------------------------------------
# What every list says first: what was not read, what BOB does not run,
# whether grub.cfg holds the files' last changes
# --------------------------------------------------------------------------

def boot_lines(t, b, extra: "tuple[str, ...]" = ()) -> "list[tuple[str, str]]":
    from bob import grub_knowledge as G
    out = [("  " + t("grub_ui.unread", path=p, account=_account()), "warn") for p in b.unread]
    if b.reads_d is False and b.ignored:
        out.append(("  " + t("grub_ui.d_not_read", files=", ".join(b.ignored)), "info"))
    if b.commands:
        out.append(("  " + t("grub_ui.commands", count=len(b.commands),
                             where=", ".join(f"{p}:{n}" for p, n, _s in b.commands[:4])), "info"))
    cfg = G.active_cfg()
    if cfg is None:
        out.append(("  " + t("grub_ui.no_cfg"), "info"))
    else:
        newer = G.newer_than_cfg(cfg, list(b.files) + list(extra))
        if newer:
            out.append(("  " + t("grub_ui.cfg_older", cfg=cfg, files=", ".join(newer)), "warn"))
    return out


# --------------------------------------------------------------------------
# The settings
# --------------------------------------------------------------------------

def shown_value(t, lines) -> "tuple[str, str]":
    """(what the files give, the row's kind): the last line's value; one set
    by the shell or under a condition said as such."""
    if not lines:
        return t("grub_ui.absent"), "body"
    last = lines[-1]
    if not last.plain:
        return t("grub_ui.computed", value=last.value), "warn"
    if last.conditional:
        return t("grub_ui.conditional", value=last.value or '""'), "warn"
    return last.value or '""', "body"


def settings_rows(t, b) -> "tuple[list, list]":
    from bob import grub_knowledge as G
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    kinds: "list[str]" = []
    picks = []
    n = 0
    for group in G.GROUPS:
        rows.append(("  " + t(f"grub_ui.group.{group}"), "title"))
        for s in G.settings():
            if s.group != group:
                continue
            n += 1
            lines = G.lines_of(s, b)
            value, kind = shown_value(t, lines)
            kinds.append(kind)
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell(t("grub_ui.col_files"), value),),
                            f"← {_where(lines[-1])}" if lines else ""))
            picks.append(s)
        rows.append(("", "body"))
    laid = iter(kinds)
    return [(text, next(laid)) if kind == "body" and text[2:6].strip().isdigit() else (text, kind)
            for text, kind in _columns.laid(rows)], picks


def settings_list(stdscr, curses, t, has_color) -> str:
    from bob import grub_knowledge as G
    from bob.tui import apt_knowledge as AK
    state: dict = {"b": G.boot()}
    title = _title(t, t("grub_ui.menu.settings"))

    def head():
        return [("  " + t("grub_ui.settings_intro"), "info")] + boot_lines(t, state["b"]) + [("", "body")]

    def rows_of():
        return settings_rows(t, state["b"])

    def on_act(act, s):
        if act == _keys.SELECT and s is not None:
            return setting_show(stdscr, curses, t, has_color, s, state["b"]), False
        if act == _keys.ASSIST:
            got = assist(stdscr, curses, t, has_color, file_of("main"))
            state["b"] = G.boot()
            return got, bool(got)
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _LIST_KEYS, on_act,
                         topic="grub_settings", wait=wait)


def setting_panel(t, s, b, line=None) -> "list[tuple[str, str]]":
    """A setting's panel: GRUB's documentation, then every line that sets it
    in the order grub-mkconfig reads them. *line*: (path, number) opened on."""
    from bob import grub_knowledge as G
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {t('grub_ui.group.' + s.group)}", "title"), ("", "body"),
                                    ("  " + t("grub_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('grub_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values or s.type == "bool":
        out.append((f"  {t('grub_ui.label.values')} {', '.join(s.values or ('true', 'false'))}", "body"))
    out += [("", "body"), ("  " + t("grub_ui.head_measured", account=_account()), "title")]
    lines = G.lines_of(s, b)
    for ln in lines:
        mark = "▶" if line is not None and (ln.path, ln.number) == line else " "
        out.append((f"    {mark} {_where(ln)}  {ln.name}={ln.value}", "verbatim"))
        if not ln.plain:
            out.append(("        " + t("grub_ui.state.computed"), "warn"))
        elif ln.conditional:
            out.append(("        " + t("grub_ui.state.conditional"), "warn"))
        elif ln is lines[-1]:
            out.append(("        " + t("grub_ui.state.wins"), "body"))
        else:
            out.append(("        " + t("grub_ui.state.replaced", where=_where(lines[-1])), "warn"))
    if not lines:
        out.append(("      " + t("grub_ui.set_by_none"), "info"))
    out += boot_lines(t, b)
    if line is not None and not any((ln.path, ln.number) == line for ln in lines):
        out.append(("  " + t("grub_ui.line_not_read", where=f"{line[0]}:{line[1]}"), "warn"))
    return out


def setting_show(stdscr, curses, t, has_color, s, b=None, line=None) -> str:
    from bob import grub_knowledge as G
    from bob.tui import fixlog as _fl
    _fl.read_panel(stdscr, curses, t, _title(t, s.name), setting_panel(t, s, b if b is not None else G.boot(), line),
                   _PANEL_KEYS, has_color, topic="grub_setting")
    return ""


# --------------------------------------------------------------------------
# The assisted edit of /etc/default/grub (or a grub.d file)
# --------------------------------------------------------------------------

def form_rows(t, text: str, answers: dict) -> "tuple[list, list]":
    from bob import grub_knowledge as G
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    picks = []
    n = 0
    for group in G.GROUPS:
        rows.append(("  " + t(f"grub_ui.group.{group}"), "title"))
        for s in G.settings():
            if s.group != group:
                continue
            n += 1
            here = [ln for ln in G.read(text) if ln.name == s.name]
            value, _kind = shown_value(t, here)
            pending = answers.get(s.key, _UNSET)
            tail = "" if pending is _UNSET else "→ " + (t("grub_ui.removed") if pending is None else pending or '""')
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell(t("grub_ui.col_here"), value),), tail))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def _ask(stdscr, curses, t, has_color, title: str, s, current: str) -> "str | None":
    from bob import grub_knowledge as G
    from bob import manage_logs as ml
    if s.type in ("choice", "bool"):
        from bob.tui import pick
        values = s.values or ("true", "false")
        got = pick.value(stdscr, curses, t, has_color, title, s.name, values, [current], topic="pick_value")
        return got[0] if got else None
    typed = ml._context_input(stdscr, t, None, t("grub_ui.value_prompt", name=s.name), current)
    if typed is None or (not typed.strip() and s.type != "cmdline"):
        return None
    why = G.check_value(s, typed)
    if why:
        raise ValueError(t(f"grub_ui.bad.{why}", name=s.name, value=typed.strip()))
    return " ".join(typed.split()) if s.type == "cmdline" else typed.strip()


def generate(text: str, answers: dict) -> str:
    from bob import grub_knowledge as G
    for s in G.settings():
        if s.key in answers:
            text = G.generate(s, text, answers[s.key])
    return text


def assist(stdscr, curses, t, has_color, f, text: "str | None" = None) -> str:
    """The form of *f* (/etc/default/grub or a grub.d file)."""
    from bob import grub_knowledge as G
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    if f is None or f.tool != "grub" or f.kind != "grub_default":
        return _chrome.info(t("grub_ui.not_this_file", path=str(f.path) if f is not None else str(G.DEFAULT)))
    if text is None:
        text = text_of(f)
    if text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(f.path), state=t("config_files.state." + f.state)))
    b = G.boot()
    answers: dict = {}
    cursor_i, scroll, status = 0, 0, ""
    head = [("  " + t("grub_ui.form_intro", path=str(f.path)), "info")]
    later = sorted({ln.path for s in G.settings() for ln in G.after(str(f.path), s.name, b)})
    if later:
        head.append(("  " + t("grub_ui.read_after", files=", ".join(later)), "warn"))
    head.append(("", "body"))
    while True:
        rows, picks = form_rows(t, text, answers)
        h, w = stdscr.getmaxyx()
        from bob.tui.ssh_assist import _laid
        body, selectable = _laid(head + rows, w, lambda x, k: k == "body" and bool(x.strip()))
        selectable = [i for i in selectable if i >= len(_fl._wrap(head, w))]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _FORM_KEYS, w))
        at = selectable[cursor_i]
        end = selectable[cursor_i + 1] - 1 if cursor_i + 1 < len(selectable) else len(body) - 1
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, end - body_h + 1)
        _fl._draw(stdscr, curses, t, _title(t, str(f.path), t("grub_ui.assist_title")), body, _FORM_KEYS,
                  has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _FORM_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "grub_assist_form"):
            continue
        s = picks[cursor_i]
        if act == _keys.BACK:
            if not answers or _chrome.ask_confirm(stdscr, curses, t, t("ssh_assist_ui.drop_ask", count=len(answers))):
                return ""
        elif act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act in (_keys.SELECT, _keys.FIELD_REMOVE) and G.shell_bound(s, text, act == _keys.FIELD_REMOVE):
            held = G.shell_bound(s, text, act == _keys.FIELD_REMOVE)
            status = _chrome.refused(t("grub_ui.set_by_shell", name=s.name, where=f"{f.path}:{held.number}"))
        elif act == _keys.SELECT:
            here = [ln for ln in G.read(text) if ln.name == s.name]
            pending = answers.get(s.key, _UNSET)
            cur = pending if isinstance(pending, str) else here[-1].value if here and here[-1].plain else ""
            try:
                got = _ask(stdscr, curses, t, has_color, _title(t, str(f.path), s.name), s, cur)
            except ValueError as exc:
                status = _chrome.refused(str(exc))
                continue
            if got is not None:
                answers[s.key] = got
        elif act == _keys.FIELD_REMOVE:
            if any(ln.name == s.name for ln in G.read(text)) or s.key in answers:
                answers[s.key] = None
            else:
                status = _chrome.info(t("grub_ui.nothing_to_remove", name=s.name, path=str(f.path)))
        elif act == _keys.KNOWLEDGE:
            status = setting_show(stdscr, curses, t, has_color, s, b)
        elif act == _keys.FORM_WRITE:
            if not answers:
                status = _chrome.info(t("ssh_assist_ui.nothing_changed"))
                continue
            got = review_and_write(stdscr, curses, t, has_color, f, text, generate(text, answers))
            if got is not None:
                return got


def review_lines(t, f, old: str, new: str, notes: "list[tuple[str, str]]" = ()) -> "list[tuple[str, str]]":
    from bob.tui.ssh_assist import diff_lines
    body = [("  " + t("ssh_assist_ui.review_head", path=str(f.path)), "title"), ("", "body")]
    body += diff_lines(old, new, str(f.path)) or [("    " + t("ssh_assist_ui.no_change"), "info")]
    body += [("", "body")] + list(notes) + [("  " + t("grub_ui.review_foot." + f.kind), "info")]
    return body


def review_and_write(stdscr, curses, t, has_color, f, base: str, new: str,
                     notes: "list[tuple[str, str]]" = (), topic: str = "grub_assist_review") -> "str | None":
    """The review; y writes (checked first), then grub.cfg's making
    proposed, never run unasked. None: back to the form."""
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    from bob.tui.apt_assist import _write
    from bob.tui.bash_assist import _after_write
    from bob.tui.config import propose_reload
    keys = _RESULT_KEYS if new == base else _REVIEW_KEYS
    body = _fl._wrap(review_lines(t, f, base, new, notes), stdscr.getmaxyx()[1])
    while True:
        act = _fl._read(stdscr, curses, t, _title(t, str(f.path), t("ssh_assist_ui.review")), body, keys,
                        has_color, topic=topic)
        if act == _keys.BACK:
            return None
        if act == _keys.CONFIRM:
            out, said = _write(stdscr, t, f, base, new)
            status = _after_write(t, f, out, said)
            if out is None or out.kind != "written":
                return status
            return propose_reload(stdscr, curses, t, f, status)
        _help.handled(act, stdscr, curses, t, has_color, topic)


# --------------------------------------------------------------------------
# The kernel's command line
# --------------------------------------------------------------------------

def _winning(name: str, b):
    """The line that gives *name* its value (None: none, or only under a condition)."""
    from bob import grub_knowledge as G
    lines = [ln for ln in G.lines_of(name, b)]
    return lines[-1] if lines else None


def files_tokens(b) -> "dict[str, list[str]]":
    """Each command-line variable's tokens, as the files give it."""
    out = {}
    for name in ("GRUB_CMDLINE_LINUX", "GRUB_CMDLINE_LINUX_DEFAULT"):
        ln = _winning(name, b)
        out[name] = ln.value.split() if ln is not None and ln.plain else []
    return out


def param_rows(t, b, now) -> "tuple[list, list]":
    from bob import grub_knowledge as G
    from bob import _columns
    from bob._columns import Cell, Row
    have = files_tokens(b)
    rows: list = []
    picks = []
    n = 0
    for group in G.PARAM_GROUPS:
        rows.append(("  " + t(f"grub_ui.param_group.{group}"), "title"))
        for p in G.params():
            if p.group != group:
                continue
            n += 1
            where = [f"{x} ({'LINUX' if var == 'GRUB_CMDLINE_LINUX' else 'DEFAULT'})"
                     for var, toks in have.items() for x in G.of_param(p, toks)]
            running = G.of_param(p, now) if now is not None else None
            rows.append(Row(f"  {n:>2}  {p.name}", (
                Cell(t("grub_ui.col_files"), ", ".join(where) or "—", "good" if where else None),
                Cell(t("grub_ui.col_now"), t("grub_ui.now_unread") if running is None
                     else ", ".join(running) or "—", "good" if running else None)), ""))
            picks.append(p)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def cmdline_head(t, b, now) -> "list[tuple[str, str]]":
    from bob import grub_knowledge as G
    out = [("  " + t("grub_ui.cmdline_intro"), "info"), ("", "body")]
    for name in G.CMDLINE_VARS:
        ln = _winning(name, b)
        if ln is None:
            out.append((f"  {name}  " + t("grub_ui.absent"), "body"))
        else:
            value, kind = shown_value(t, [ln])
            out.append((f"  {name}=\"{ln.value}\"  ← {_where(ln)}", kind if kind != "body" else "verbatim"))
    out.append(("  /proc/cmdline  " + (" ".join(now) if now is not None else t("grub_ui.now_unread")),
                "verbatim"))
    weak_files = G.weakening([x for toks in files_tokens(b).values() for x in toks])
    weak_now = G.weakening(now or [])
    if weak_files:
        out.append(("  " + t("grub_ui.weak_files", tokens=" ".join(weak_files)), "alert"))
    if weak_now:
        out.append(("  " + t("grub_ui.weak_now", tokens=" ".join(weak_now)), "alert"))
    return out + boot_lines(t, b) + [("", "body")]


def cmdline_list(stdscr, curses, t, has_color) -> str:
    """Each hardening parameter: in the files (which variable), in the
    running kernel's command line; Enter its panel, a adds or takes it out."""
    from bob import grub_knowledge as G
    from bob.tui import apt_knowledge as AK
    state: dict = {"b": G.boot(), "now": G.proc_cmdline()}
    title = _title(t, t("grub_ui.menu.cmdline"))

    def head():
        return cmdline_head(t, state["b"], state["now"])

    def rows_of():
        return param_rows(t, state["b"], state["now"])

    def on_act(act, p):
        if p is None:
            return "", False
        if act == _keys.SELECT:
            return param_show(stdscr, curses, t, has_color, p, state["b"], state["now"]), False
        if act == _keys.ASSIST:
            got = param_toggle(stdscr, curses, t, has_color, p, state["b"])
            state["b"] = G.boot()
            return got, bool(got)
        return "", False

    def wait(*_a):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _CMDLINE_KEYS, on_act,
                         topic="grub_cmdline", wait=wait)


def param_panel(t, p, b, now) -> "list[tuple[str, str]]":
    from bob import grub_knowledge as G
    out: "list[tuple[str, str]]" = [(f"  {p.name} — {t('grub_ui.param_group.' + p.group)}", "title"), ("", "body"),
                                    ("  " + t("grub_ui.head_doc_param"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('grub_ui.label.' + part)} {t(p.text_key(part))}", kind))
    out.append((f"  {t('grub_ui.label.written')} {', '.join(p.values or (p.token,))}", "body"))
    out += [("", "body"), ("  " + t("grub_ui.head_measured", account=_account()), "title")]
    for name, toks in files_tokens(b).items():
        found = G.of_param(p, toks)
        ln = _winning(name, b)
        where = f"  ← {_where(ln)}" if ln is not None else ""
        out.append((f"    {name}: {', '.join(found) or '—'}{where}", "verbatim"))
    running = G.of_param(p, now) if now is not None else None
    out.append(("    /proc/cmdline: " + (t("grub_ui.now_unread") if running is None else ", ".join(running) or "—"),
                "verbatim"))
    in_files = any(G.of_param(p, toks) for toks in files_tokens(b).values())
    if running is not None and in_files and not running:
        out.append(("  " + t("grub_ui.param_not_booted"), "warn"))
    elif running and not in_files:
        out.append(("  " + t("grub_ui.param_not_in_files"), "warn"))
    return out


def param_show(stdscr, curses, t, has_color, p, b=None, now=_UNSET) -> str:
    from bob import grub_knowledge as G
    from bob.tui import fixlog as _fl
    body = param_panel(t, p, b if b is not None else G.boot(), G.proc_cmdline() if now is _UNSET else now)
    _fl.read_panel(stdscr, curses, t, _title(t, p.name), body, _PANEL_KEYS, has_color, topic="grub_param")
    return ""


def _target(b):
    """The file the command line is edited in: the one whose line gives
    GRUB_CMDLINE_LINUX (a later file's would win), else /etc/default/grub."""
    ln = _winning("GRUB_CMDLINE_LINUX", b)
    f = file_of("", ln.path) if ln is not None else None
    return f if f is not None and f.kind == "grub_default" else file_of("main")


def param_toggle(stdscr, curses, t, has_color, p, b) -> str:
    """*p* in the files: taken out of both variables (in the file edited);
    not there: added to GRUB_CMDLINE_LINUX — every entry, recovery included."""
    from bob import grub_knowledge as G
    from bob.tui import _chrome
    f = _target(b)
    text = text_of(f)
    if f is None or text is None:
        return _chrome.refused(t("grub_ui.no_default", path=str(G.DEFAULT)))
    mine = {ln.name: ln for ln in G.read(text, str(f.path)) if ln.name in G.CMDLINE_VARS}
    for ln in mine.values():
        if not ln.plain or ln.conditional:
            return _chrome.refused(t("grub_ui.cmdline_computed", where=_where(ln)))
    present = any(G.of_param(p, toks) for toks in files_tokens(b).values())
    notes: "list[tuple[str, str]]" = []
    new = text
    if present:
        for name, ln in mine.items():
            if G.of_param(p, ln.value.split()):
                new = G.generate(name, new, G.with_param(ln.value, p, None))
        for name in G.CMDLINE_VARS:
            elsewhere = _winning(name, b)
            if elsewhere is not None and elsewhere.path != str(f.path) and G.of_param(p, elsewhere.value.split()):
                notes.append(("  " + t("grub_ui.still_elsewhere", name=name, where=_where(elsewhere)), "warn"))
    else:
        token = p.token
        if p.values:
            from bob.tui import pick
            got = pick.value(stdscr, curses, t, has_color, _title(t, p.name), p.name, p.values, [p.token],
                             topic="pick_value")
            if not got:
                return ""
            token = got[0]
        ln = mine.get("GRUB_CMDLINE_LINUX")
        new = G.generate("GRUB_CMDLINE_LINUX", new, G.with_param(ln.value if ln else "", p, token))
        notes.append((f"  {t('grub_ui.label.danger')} {t(p.text_key('danger'))}", "warn"))
    got = review_and_write(stdscr, curses, t, has_color, f, text, new, notes)
    return got or ""


# --------------------------------------------------------------------------
# The superuser password
# --------------------------------------------------------------------------

def password_lines(t) -> "list[tuple[str, str]]":
    """BOB's script, grub.cfg, and what each entry script does once a
    superuser is set — all measured here."""
    from bob import grub_knowledge as G
    from bob.checks import grub as GC
    f = file_of("bob")
    out = [("  " + t("grub_ui.password_intro"), "info"), ("", "body"),
           ("  " + t("grub_ui.head_script"), "title")]
    text = text_of(f)
    if f is None or f.state == "absent":
        out.append(("  " + t("grub_ui.script_absent", path=str(G.SCRIPT)), "body"))
    elif text is None:
        out.append(("  " + t("grub_ui.script_unread", path=str(f.path), account=_account()), "warn"))
    else:
        su = G.superuser_of(text)
        if su.users:
            out.append(("  " + t("grub_ui.script_user", path=str(f.path), user=", ".join(su.users)), "ok"))
        else:
            out.append(("  " + t("grub_ui.script_none", path=str(f.path)), "body"))
        if G.executable(f.path) is False:
            out.append(("  " + t("grub_ui.script_not_executable"), "alert"))
    out += [("", "body"), ("  " + t("grub_ui.head_cfg"), "title")]
    snap = GC.GrubSnapshot.from_system()
    if not snap.cfg_path:
        out.append(("  " + t("grub_ui.no_cfg"), "info"))
    elif not snap.readable:
        out.append(("  " + t("grub_ui.cfg_unread", path=snap.cfg_path, account=_account()), "info"))
    else:
        out.append(("  " + t("grub_ui.cfg_password" if snap.password_set else "grub_ui.cfg_no_password",
                             path=snap.cfg_path), "ok" if snap.password_set else "body"))
    if snap.cfg_path and f is not None and f.state != "absent" and G.newer_than_cfg(snap.cfg_path, [str(f.path)]):
        out.append(("  " + t("grub_ui.cfg_older", cfg=snap.cfg_path, files=str(f.path)), "warn"))
    out += [("", "body"), ("  " + t("grub_ui.head_entries"), "title")]
    scripts = G.entry_scripts()
    for e in scripts:
        key = "grub_ui.entry_unread" if e.unrestricted is None else \
            "grub_ui.entry_free" if e.unrestricted else "grub_ui.entry_asks"
        out.append(("  " + t(key, script=e.name), "warn" if e.unrestricted is False else "body"))
    if not scripts:
        out.append(("  " + t("grub_ui.entries_none", path=str(G.GRUB_D)), "info"))
    return out


def password_screen(stdscr, curses, t, has_color) -> str:
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    status = ""
    while True:
        body = _fl._wrap(password_lines(t), stdscr.getmaxyx()[1])
        act = _fl._read(stdscr, curses, t, _title(t, t("grub_ui.menu.password")), body, _PASSWORD_KEYS,
                        has_color, status, topic="grub_password")
        status = ""
        if act == _keys.BACK:
            return ""
        if act == _keys.ASSIST:
            status = set_password(stdscr, curses, t, has_color)
        elif act == _keys.FIELD_REMOVE:
            status = remove_password(stdscr, curses, t, has_color)
        else:
            _help.handled(act, stdscr, curses, t, has_color, "grub_password")


def _restricted_notes(t) -> "list[tuple[str, str]]":
    from bob import grub_knowledge as G
    asks = [e.name for e in G.entry_scripts() if e.unrestricted is False]
    out = []
    if asks:
        out.append(("  " + t("grub_ui.review_asks", scripts=", ".join(asks)), "alert"))
    out.append(("  " + t("grub_ui.review_keep_it"), "warn"))
    return out


def set_password(stdscr, curses, t, has_color) -> str:
    """The superuser's name, the password twice (never shown, never on a
    command line), its pbkdf2 digest by grub-mkpasswd-pbkdf2, then BOB's
    script reviewed and written."""
    from bob import grub_knowledge as G
    from bob import manage_logs as ml
    from bob.tui import _chrome
    f = file_of("bob")
    text = text_of(f)
    if f is None or text is None:
        return _chrome.refused(t("config_ui.cannot_edit", path=str(G.SCRIPT),
                                 state=t("config_files.state." + f.state) if f else "—"))
    if not G.mkpasswd():
        return _chrome.refused(t("grub_ui.no_mkpasswd"))
    current = G.superuser_of(text).users
    name = ml._context_input(stdscr, t, None, t("grub_ui.user_prompt"), current[0] if current else "root")
    if name is None or not name.strip():
        return ""
    name = name.strip()
    if not G.good_user(name):
        return _chrome.refused(t("grub_ui.bad_user", name=name))
    first = ml._context_input(stdscr, t, None, t("grub_ui.password_prompt", name=name), masked=True)
    if not first:
        return ""
    again = ml._context_input(stdscr, t, None, t("grub_ui.password_again"), masked=True)
    if again is None:
        return ""
    if again != first:
        return _chrome.refused(t("grub_ui.password_differ"))
    try:
        digest = G.hash_password(first)
    except ValueError as exc:
        return _chrome.refused(t("grub_ui.hash_failed", said=str(exc)))
    finally:
        first = again = ""
    new = G.script_text(name, digest)
    got = review_and_write(stdscr, curses, t, has_color, f, text, new, _restricted_notes(t),
                           topic="grub_password_review")
    return got or ""


def remove_password(stdscr, curses, t, has_color) -> str:
    from bob import grub_knowledge as G
    from bob.tui import _chrome
    f = file_of("bob")
    text = text_of(f)
    if f is None or text is None or f.state == "absent" or not G.superuser_of(text).users:
        return _chrome.info(t("grub_ui.no_superuser"))
    got = review_and_write(stdscr, curses, t, has_color, f, text, G.script_text(), topic="grub_password_review")
    return got or ""


# --------------------------------------------------------------------------
# i and a in a GRUB file's view
# --------------------------------------------------------------------------

def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """i in a GRUB file's view: a line chosen, then the panel of the setting
    it assigns."""
    from bob import grub_knowledge as G
    from bob.tui import _chrome, pick
    from bob.tui.config import _title as config_title
    from bob.tui.config import line_tones

    def opened(number: int, text: str) -> str:
        ln = next((x for x in G.read(text, str(f.path)) if x.number == number), None)
        if ln is None:
            return _chrome.refused(t("grub_ui.line_unknown", number=number))
        s = G.lookup(ln.name)
        if s is None:
            return _chrome.refused(t("grub_ui.line_not_in_base", number=number, name=ln.name))
        return setting_show(stdscr, curses, t, has_color, s, line=(str(f.path), number))
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)),
                       text, opened, comments="#", tones=line_tones(t, f))


def assist_file(stdscr, curses, t, has_color, f, text: str) -> str:
    """a in a GRUB file's view: a settings file — its form; BOB's script —
    the password's screen; another file is edited with e."""
    from bob.tui import _chrome
    if f.kind == "grub_default":
        return assist(stdscr, curses, t, has_color, f, text)
    if f.role == "bob":
        return password_screen(stdscr, curses, t, has_color)
    return _chrome.info(t("grub_ui.not_this_file", path=str(f.path)))
