"""v0.51.0 — CUPS in bob --manage-config: its menu (1 the files, 2 the
directives), each directive beside what its file says, and its panel (the
documentation, then what the file says, never mixed). In a CUPS file's view,
i opens the panel of a line (bob/tui/config.py). What each line rests on is
in bob/cups_knowledge.py; the assisted edit is in bob/tui/cups_assist.py.

cupsd has no command that prints what it applies (measured with cups 2.4.10,
12 December 2026): the screens say the files' words, read as cupsd reads
them, and say a directive absent as absent — cupsd's own default then
applies, which BOB does not claim to know.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_MENU_ITEMS = ("files", "directives")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT

#: A setting's file (bob/data/cups_settings.json) → the kind config_files gives it.
KIND = {"cupsd": "cupsd", "files": "cups_files"}


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.cups"), *parts)


def file_of(kind: str):
    """The CUPS file of *kind* (cupsd, cups_files) as config_files lists it."""
    from bob import config_files as C
    return next((f for f in C.files("cups") if f.kind == kind), None)


def text_of(f) -> "str | None":
    """*f*'s text: "" when absent, None when it cannot be read."""
    from bob import config_files as C
    if f is None:
        return None
    if f.state == "absent":
        return ""
    try:
        return C.read_text(f)
    except C.ConfigError:
        return None


def texts() -> "dict[str, tuple]":
    """{kind: (file, text)} of both files, read once."""
    out = {}
    for kind in KIND.values():
        f = file_of(kind)
        out[kind] = (f, text_of(f))
    return out


def shown(t, s, found: "list[str]") -> str:
    if not found:
        return t("cups_kb_ui.value_absent")
    return ", ".join(found)


def unread_lines(t, read: dict) -> "list[tuple[str, str]]":
    """The files that could not be read, said above the values."""
    out = []
    for f, text in read.values():
        if f is not None and text is None:
            out.append(("  " + t("cups_kb_ui.unread", path=str(f.path),
                                 state=t("config_files.state." + f.state)), "warn"))
    return out


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import cups_knowledge as K
    return [(f"  1  📄 {t('cups_kb_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('cups_kb_ui.menu.directives')} — "
             f"{t('cups_kb_ui.menu_directives_count', count=len(K.settings()))}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The CUPS entry: 1 its files (the screen of every tool), 2 its directives."""
    from bob import config_files as C
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("cups") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "cups_menu"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(_MENU_ITEMS))), len(_MENU_ITEMS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            status = files_screen() if _MENU_ITEMS[cursor] == "files" \
                else directives_list(stdscr, curses, t, has_color)


# --------------------------------------------------------------------------
# The directives
# --------------------------------------------------------------------------

def _where(t, s, f, text) -> str:
    """Where the value comes from: the line that gives it (every line, for
    Listen and Port), or nowhere — cupsd's own default."""
    from bob import cups_knowledge as K
    if text is None:
        return ""
    mine = K.lines_of(s, text)
    if not mine:
        return t("cups_kb_ui.default_short")
    if s.multi:
        return f"← {f.path}:" + ",".join(str(ln.number) for ln in mine)
    return f"← {f.path}:{mine[-1].number}"


def list_rows(t, read: dict, tones: "dict | None" = None) -> "tuple[list[tuple[str, str]], list]":
    """(rows, the directive behind each selectable row), by group, in
    columns; the file's value in the colour of the audit's verdict (*tones*)."""
    from bob import cups_knowledge as K
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    picks = []
    n = 0
    for group in K.GROUPS:
        here = [s for s in K.settings() if s.group == group]
        if not here:
            continue
        rows.append(("  " + t(f"cups_kb_ui.group.{group}"), "title"))
        for s in here:
            n += 1
            f, text = read.get(KIND[s.file], (None, None))
            found = K.values(s, text) if text is not None else None
            value = "—" if found is None else shown(t, s, found)
            tone = (tones or {}).get(s.key) if found else None
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell("", value, tone),), _where(t, s, f, text)))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def _findings(t) -> list:
    """BOB's findings on CUPS, from the audit's own check."""
    from bob import config_files as C
    try:
        return list(C.findings("cups", t))
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty, said by no finding
        return []


def verdicts(t, found: "list | None" = None) -> "dict[str, str | None]":
    """Each directive's tone from the audit's findings now
    (config_files.verdict), the check run once."""
    from bob import config_files as C
    from bob import cups_knowledge as K
    if found is None:
        found = _findings(t)
    return {s.key: C.verdict(found, s.findings) if s.findings else None for s in K.settings()}


def directives_list(stdscr, curses, t, has_color) -> str:
    """Every directive of the base, with what its file says; Enter its
    panel, a the assisted edit of its file."""
    from bob.tui import apt_knowledge as AK
    state: dict = {}

    def load():
        state["read"] = texts()
        state["found"] = _findings(t)
        state["tones"] = verdicts(t, state["found"])

    title = _title(t, t("cups_kb_ui.menu.directives"))
    load()

    def head():
        return [("  " + t("cups_kb_ui.list_intro"), "info")] + unread_lines(t, state["read"]) + [("", "body")]

    def rows_of():
        return list_rows(t, state["read"], state["tones"])

    def on_act(act, s):
        if act == _keys.SELECT and s is not None:
            return show(stdscr, curses, t, has_color, s, read=state["read"], found=state["found"]), False
        if act == _keys.ASSIST and s is not None:
            from bob.tui import cups_assist as CA
            f, text = state["read"][KIND[s.file]]
            got = CA.assist(stdscr, curses, t, has_color, f, text)
            if got:
                load()
            return got, bool(got)
        return "", False

    def wait(stdscr, curses, t, has_color, title):
        return None
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _LIST_KEYS, on_act,
                         topic="cups_directives", wait=wait)


# --------------------------------------------------------------------------
# A directive's panel
# --------------------------------------------------------------------------

def panel_lines(t, s, f, text: "str | None", line: "int | None" = None,
                findings: "list" = ()) -> "list[tuple[str, str]]":
    """A directive's panel: cupsd's manual, then what its file says. *line*:
    the number of the line the panel was opened on."""
    from bob import cups_knowledge as K
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {t('cups_kb_ui.group.' + s.group)}", "title"), ("", "body"),
                                    ("  " + t("cups_kb_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('cups_kb_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values:
        out.append((f"  {t('cups_kb_ui.label.values')} {', '.join(s.values)}", "body"))
    out.append(("  " + t("cups_kb_ui.multi" if s.multi else "cups_kb_ui.last_wins"), "info"))
    path = str(f.path) if f is not None else ("cupsd.conf" if s.file == "cupsd" else "cups-files.conf")
    out += [("", "body"), ("  " + t("cups_kb_ui.head_file", path=path), "title")]
    if text is None:
        state = t("config_files.state." + f.state) if f is not None else "—"
        out.append(("  " + t("cups_kb_ui.unread", path=path, state=state), "warn"))
    else:
        mine = K.lines_of(s, text)
        raw = text.splitlines()
        for ln in mine:
            mark = "▶" if line == ln.number else " "
            out.append((f"    {mark} {path}:{ln.number}  {raw[ln.number - 1].strip()}", "verbatim"))
            if s.multi:
                out.append(("        " + t("cups_kb_ui.state.each"), "body"))
            elif ln is mine[-1]:
                out.append(("        " + t("cups_kb_ui.state.wins"), "body"))
            else:
                out.append(("        " + t("cups_kb_ui.state.replaced", where=f"{path}:{mine[-1].number}"), "warn"))
        if not mine:
            out.append(("      " + t("cups_kb_ui.set_by_none"), "info"))
        if line is not None and not any(ln.number == line for ln in mine):
            out.append(("  " + t("cups_kb_ui.line_not_read", where=f"{path}:{line}"), "warn"))
    if s.findings:
        from bob.cis_refs import host_cis
        found = [h for h in findings if any(getattr(h, "key", "") == k or getattr(h, "key", "").startswith(k + "_")
                                            for k in s.findings)]
        out += [("", "body"), ("  " + t("cups_kb_ui.head_bob"), "title")]
        if not found:
            out.append(("  " + t("cups_kb_ui.no_finding"), "info"))
        for h in found:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in s.findings:
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("cups_kb_ui.cis", finding=k, ref=ref), "info"))
    out += [("", "body"), ("  " + t("cups_kb_ui.never_measured"), "info")]
    return out


def show(stdscr, curses, t, has_color, s, read: "dict | None" = None, found: "list | None" = None,
         line: "int | None" = None) -> str:
    """The panel of *s* (opened on *line* of its file, when given)."""
    from bob.tui import fixlog as _fl
    if read is None:
        read = texts()
    f, text = read.get(KIND[s.file], (None, None))
    body = panel_lines(t, s, f, text, line, _findings(t) if found is None else found)
    _fl.read_panel(stdscr, curses, t, _title(t, s.name), body, _PANEL_KEYS, has_color, topic="cups_knowledge")
    return ""


# --------------------------------------------------------------------------
# i in a CUPS file's view
# --------------------------------------------------------------------------

def line_at(text: str, number: int):
    """("directive", Line) for a top-level line, ("block", None) for a line
    inside a ``<…>`` block, None for a line that says nothing."""
    from bob import cups_knowledge as K
    here = next((ln for ln in K.read(text) if ln.number == number), None)
    if here is not None:
        return "directive", here
    depth = 0
    for n, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("</"):
            if n == number:
                return "block", None
            depth = max(0, depth - 1)
        elif stripped.startswith("<"):
            if n == number:
                return "block", None
            depth += 1
        elif n == number:
            return ("block", None) if depth and stripped and not stripped.startswith("#") else None
    return None


def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """i in a CUPS file's view: a line chosen, then the panel of the
    directive it sets."""
    from bob import cups_knowledge as K
    from bob.tui import _chrome, pick
    from bob.tui.config import _title as config_title

    def opened(number: int, text: str) -> str:
        found = line_at(text, number)
        if found is None:
            return _chrome.refused(t("cups_kb_ui.line_unknown", number=number))
        what, ln = found
        if what == "block":
            return _chrome.info(t("cups_kb_ui.line_in_block", number=number))
        s = K.lookup(ln.name)
        if s is None or KIND[s.file] != f.kind:
            return _chrome.refused(t("cups_kb_ui.line_not_in_base", number=number, name=ln.name))
        return show(stdscr, curses, t, has_color, s, read={f.kind: (f, text)}, line=number)
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)),
                       text, opened, comments="#", tones=line_tones(t, f))
