"""v0.50.0 (B-077) — Bash in bob --manage-config: its menu (1 the files,
2 the settings), the settings measured for this account, a setting's panel
(the documentation, then what is measured here, never mixed). In a bash
file's view, i opens the panel of one line (bob/tui/config.py). What each
line rests on is in bob/bash_knowledge.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_MENU_ITEMS = ("files", "settings")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.bashrc"), *parts)


def _texts(t):
    """The files' texts as the files screen reads them."""
    from bob import config_files as C

    def text_of(f):
        try:
            return C.read_text(f)
        except C.ConfigError:
            return None
    return text_of


def _measuring(stdscr, curses, t, has_color, title: str) -> None:
    """A frame said while bash runs (up to twice ten seconds)."""
    from bob.tui import fixlog as _fl
    _fl._draw(stdscr, curses, t, title, [("  " + t("bash_kb_ui.measuring"), "info")], _PANEL_KEYS,
              has_color, 0, None, "")
    stdscr.refresh()


def shown(t, s, v) -> str:
    """A measured value as the screens say it."""
    if v is None or v.state == "unknown":
        return t("bash_kb_ui.value_unknown")
    if v.state == "unset" or (s.kind == "var" and v.value == "" and s.key != "path"):
        return t("bash_kb_ui.value_unset")
    text = v.value
    if s.kind == "core" and v.hard and v.hard != v.value:
        text = t("bash_kb_ui.core_hard", soft=v.value, hard=v.hard)
    if "r" in v.attrs.replace("--", ""):
        text += " " + t("bash_kb_ui.read_only_mark")
    return text


def default_text(t, s) -> str:
    """bash's own default, from its manual, said as such."""
    if s.default_note == "inherited":
        return t(f"bash_kb_ui.default_inherited.{s.key}") if s.key in ("umask", "core", "path") \
            else t("bash_kb_ui.default_none")
    if s.default is None:
        return t("bash_kb_ui.default_none")
    if s.default_note == "after_files":
        value = t("bash_kb_ui.histsize_value") if s.default == "HISTSIZE" else s.default
        return t("bash_kb_ui.default_after_files", value=value)
    return s.default


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import bash_knowledge as K
    return [(f"  1  📄 {t('bash_kb_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('bash_kb_ui.menu.settings')} — "
             f"{t('bash_kb_ui.menu_settings_count', count=len(K.settings()))}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The bash entry: 1 its files (the screen of every tool), 2 its settings."""
    from bob import config_files as C
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("bashrc") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "bash_menu"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(_MENU_ITEMS))), len(_MENU_ITEMS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            status = files_screen() if _MENU_ITEMS[cursor] == "files" else settings_list(stdscr, curses, t, has_color)


# --------------------------------------------------------------------------
# The settings, measured
# --------------------------------------------------------------------------

def _context_values(t, s, ms) -> str:
    """The value in each context, as words in a sentence."""
    return " · ".join(f"{c.label} {c.value}" for c in _context_cells(t, s, ms))


def _context_cells(t, s, ms) -> list:
    """The value in each context, as cells (bob/_columns.py)."""
    from bob._columns import Cell
    out = []
    for c in ("login", "terminal"):
        m = ms.get(c)
        out.append(Cell(t("bash_kb_ui.ctx_short." + c),
                        "—" if m is None or not m.ok else shown(t, s, m.values.get(s.key))))
    return out


def not_measured_lines(t, ms) -> "list[tuple[str, str]]":
    """What could not be measured, said above the values."""
    out = []
    for c, m in ms.items():
        if not m.ok:
            out.append(("  " + t(f"bash_kb_ui.not_measured.{m.reason}", context=t("bash_kb_ui.ctx." + c),
                                 said=m.said or "?"), "warn"))
        elif not m.traced:
            out.append(("  " + t("bash_kb_ui.not_traced", context=t("bash_kb_ui.ctx." + c)), "info"))
    return out


def list_rows(t, ms) -> "tuple[list[tuple[str, str]], list]":
    """(rows, the setting behind each selectable row), by group."""
    from bob import bash_knowledge as K
    from bob import _columns
    from bob._columns import Row
    rows: list = []
    picks = []
    n = 0
    for group in K.GROUPS:
        rows.append(("  " + t(f"bash_kb_ui.group.{group}"), "title"))
        for s in K.settings():
            if s.group != group:
                continue
            n += 1
            # v0.50.0 — in columns, never coloured: the audit judges the
            # system's files, not the value a shell measures (CONVENTIONS.md).
            rows.append(Row(f"  {n:>2}  {s.name}", tuple(_context_cells(t, s, ms))))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def settings_list(stdscr, curses, t, has_color) -> str:
    """Every setting of the base, its value at a login and in a terminal;
    Enter opens its panel, a the assisted edit."""
    from bob import bash_knowledge as K
    from bob.sysinfo import get_user_home
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    title = _title(t, t("bash_kb_ui.menu.settings"))
    _measuring(stdscr, curses, t, has_color, title)
    ms = K.measures()
    name = K._account()[0]
    head = [("  " + t("bash_kb_ui.list_intro", account=name), "info")] + not_measured_lines(t, ms) + [("", "body")]
    cursor_i, status, scroll = 0, "", 0
    while True:
        rows, picks = list_rows(t, ms)
        h, w = stdscr.getmaxyx()
        # v0.50.0 — wrapped, never cut; a row is picked on its numbered line.
        top = _fl._wrap(head, w)
        body = top + _fl._wrap(rows, w)
        selectable = [i for i, (text, kind) in enumerate(body) if kind == "body" and text[2:6].strip().isdigit()
                      and i >= len(top)]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, _LIST_KEYS, w))
        at = selectable[cursor_i]
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, at - body_h + 1)
        _fl._draw(stdscr, curses, t, title, body, _LIST_KEYS, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _LIST_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "bash_settings"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act == _keys.SELECT:
            status = show(stdscr, curses, t, has_color, picks[cursor_i], ms=ms)
        elif act == _keys.ASSIST:
            from bob.tui import bash_assist as BA
            status = BA.choose_and_assist(stdscr, curses, t, has_color, get_user_home())
            if status:
                _measuring(stdscr, curses, t, has_color, title)
                ms = K.measures()


# --------------------------------------------------------------------------
# A setting's panel
# --------------------------------------------------------------------------

def _recorded_lines(t, s) -> "list[tuple[str, str]]":
    from bob import bash_knowledge as K
    out = []
    for c in ("login", "terminal"):
        rows = K.recorded(s.key, c)
        if not rows:
            continue
        groups: "dict[str, list[str]]" = {}
        for where, _ver, value in rows:
            groups.setdefault(value if value is not None else "", []).append(where)
        if c == "terminal" and all(K.recorded(s.key, "login")[i][2] == rows[i][2] for i in range(len(rows))
                                   if i < len(K.recorded(s.key, "login"))):
            continue
        out.append(("  " + t(f"bash_kb_ui.recorded_head.{c}"), "info"))
        for value, where in sorted(groups.items()):
            shown_value = value if value else t("bash_kb_ui.value_unset")
            out.append((f"    {shown_value} — {', '.join(where)}", "info"))
    return out


def panel_lines(t, f, line=None, findings: "list" = ()) -> "list[tuple[str, str]]":
    """A setting's panel: bash's manual, then what is measured for this
    account at the moment, then what is not. *line*: (path, number) the
    panel was opened on."""
    from bob import bash_knowledge as K
    s = f.setting
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {t('bash_kb_ui.group.' + s.group)}", "title"), ("", "body"),
                                    ("  " + t("bash_kb_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('bash_kb_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values:
        out.append((f"  {t('bash_kb_ui.label.values')} {', '.join(s.values)}", "body"))
    out.append((f"  {t('bash_kb_ui.label.default')} {default_text(t, s)}", "body"))
    out += _recorded_lines(t, s)
    if not s.editable:
        out.append(("  " + t("bash_kb_ui.read_only_setting"), "info"))
    out += [("", "body"), ("  " + t("bash_kb_ui.head_measured", account=K._account()[0]), "title")]
    out += not_measured_lines(t, f.measures)
    for c in K.CONTEXTS:
        m = f.measures.get(c)
        if m is None or not m.ok:
            continue
        v = m.values.get(s.key)
        out.append((f"  {t('bash_kb_ui.ctx.' + c)}: {shown(t, s, v)}", "body"))
        evs = f.events.get(c, [])
        if m.traced:
            if not evs:
                out.append(("      " + t("bash_kb_ui.set_by_none"), "info"))
            for i, e in enumerate(evs):
                last = i == len(evs) - 1
                mark = "▶" if line is not None and (e.path, e.number) == line else " "
                out.append((f"    {mark} {e.path}:{e.number}  {e.text.strip()}", "verbatim"))
                out.append(("        " + (t("bash_kb_ui.state.wins") if last
                                          else t("bash_kb_ui.state.replaced", where=f"{evs[-1].path}:{evs[-1].number}")),
                            "body" if last else "warn"))
            if evs and v is not None and v.state == "set" and evs[-1].value is not None \
                    and not K.same(s, evs[-1].value, v.value) and s.kind != "var":
                out.append(("      " + t("bash_kb_ui.disagree", value=v.value, line=evs[-1].value), "alert"))
        if s.key == "path" and v is not None and v.state == "set":
            for risk in K.path_risks(v.value):
                out.append(("      " + t(f"bash_kb_ui.path_risk.{risk}"), "alert"))
    if line is not None and not any((e.path, e.number) == line for es in f.events.values() for e in es):
        out.append(("  " + t("bash_kb_ui.line_not_run", where=f"{line[0]}:{line[1]}"), "warn"))
    if f.not_run:
        out += [("", "body"), ("  " + t("bash_kb_ui.head_not_run"), "title")]
        for path, number, text in f.not_run:
            mark = "▶" if line is not None and (path, number) == line else " "
            out.append((f"    {mark} {path}:{number}  {text.strip()}", "verbatim"))
    for path in f.unread:
        out.append(("  " + t("bash_kb_ui.unread", path=path), "warn"))
    if s.findings:
        from bob.cis_refs import host_cis
        mine = [h for h in findings if getattr(h, "key", "") in s.findings]
        out += [("", "body"), ("  " + t("bash_kb_ui.head_bob"), "title")]
        if not mine:
            out.append(("  " + t("bash_kb_ui.no_finding"), "info"))
        for h in mine:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in s.findings:
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("bash_kb_ui.cis", finding=k, ref=ref), "info"))
    out += [("", "body"), ("  " + t("bash_kb_ui.never_measured"), "info")]
    return out


def _findings(t, s) -> list:
    """BOB's findings the setting is about, from the audit's own checks."""
    if not s.findings:
        return []
    found = []
    try:
        if any(k.startswith("umask.") for k in s.findings):
            from bob.checks.umask import UmaskSnapshot, check_umask
            found += check_umask(UmaskSnapshot.from_system(), t).findings
        if any(k.startswith("core_dumps.") for k in s.findings):
            from bob.checks.core_dumps import CoreDumpsSnapshot, check_core_dumps
            found += check_core_dumps(CoreDumpsSnapshot.from_system(), t).findings
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty, said by no finding
        return []
    return found


def show(stdscr, curses, t, has_color, s, ms=None, line=None) -> str:
    """The panel of *s* (opened on *line*, (path, number), when given)."""
    from bob import bash_knowledge as K
    from bob import config_files as C
    from bob.tui import fixlog as _fl
    title = _title(t, t("bash_kb_ui.menu.settings"), s.name)
    if ms is None:
        _measuring(stdscr, curses, t, has_color, title)
        ms = K.measures()
    f = K.facts(s, ms, C.files("bashrc"), _texts(t))
    body = panel_lines(t, f, line, _findings(t, s))
    _fl.read_panel(stdscr, curses, t, title, body, _PANEL_KEYS, has_color, topic="bash_knowledge")
    return ""


def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """i in a bash file's view: the number of a line, then the panel of the
    setting it sets."""
    from bob import bash_knowledge as K
    from bob.tui import _chrome
    lines = text.splitlines()
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py).
    from bob.tui import pick
    from bob.tui.config import _title as config_title
    # v0.50.0 — Esc on the panel comes back to the list (pick.browse).
    def opened(number: int, text: str) -> str:
        raw = lines[number - 1]
        s = next((s for s in K.settings() if K.written(s, raw)), None)
        if s is None:
            return _chrome.refused(t("bash_kb_ui.line_unknown", number=number))
        return show(stdscr, curses, t, has_color, s, line=(str(f.path), number))
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)), text, opened,
                       comments="#", tones=line_tones(t, f))
