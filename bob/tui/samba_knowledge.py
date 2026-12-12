"""v0.50.0 (B-079) — Samba in bob --manage-config: its menu (1 the files, 2
the parameters of [global], 3 the shares), each parameter beside what Samba
applies on this host (``testparm -s -v``, as the calling account), and its
panel (the documentation, then what is measured here, never mixed). In a
Samba file's view, i opens the panel of a line (bob/tui/config.py). What
each line rests on is in bob/samba_knowledge.py; the assisted edits are in
bob/tui/samba_assist.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

from bob.tui import _keys

_MENU_ITEMS = ("files", "global", "shares")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_SHARES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "share"),
                                   _keys.labelled(_keys.DELETE, "share"), _keys.HELP) + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.samba"), *parts)


def measuring(stdscr, curses, t, has_color, title: str) -> None:
    from bob.tui import fixlog as _fl
    _fl._draw(stdscr, curses, t, title, [("  " + t("samba_kb_ui.measuring"), "info")], _PANEL_KEYS,
              has_color, 0, None, "")
    stdscr.refresh()


def _account() -> str:
    import os
    import pwd
    return pwd.getpwuid(os.getuid()).pw_name


def main_file():
    """smb.conf as config_files lists it (the file smbd is told, else the
    usual one); None: none listed."""
    from bob import config_files as C
    return next((f for f in C.files("samba") if f.role == "main"), None)


def _line_text(path: str, number: int) -> str:
    from bob import samba_knowledge as K
    try:
        text = K._read_text(path)
    except OSError:
        text = None
    lines = text.splitlines() if text is not None else []
    return lines[number - 1].strip() if 0 < number <= len(lines) else ""


def shown(t, value) -> str:
    return t("samba_kb_ui.value_unset") if value is None else (value if value.strip() else t("samba_kb_ui.value_empty"))


def section_label(t, section: str, reading=None) -> str:
    if section == "global":
        return "[global]"
    name = reading.shown.get(section, section) if reading is not None else section
    return f"[{name}]"


def measure_lines(t, m, reading) -> "list[tuple[str, str]]":
    """What could not be measured, and the files the account could not read."""
    out = []
    if not m.ok:
        key = {"absent": "samba_kb_ui.not_measured.absent", "timeout": "samba_kb_ui.not_measured.timeout"}.get(
            m.reason, "samba_kb_ui.not_measured.failed")
        out.append(("  " + t(key, said="; ".join(m.said) or "?"), "warn"))
    for path in reading.unread:
        out.append(("  " + t("samba_kb_ui.unread", path=path, account=_account()), "warn"))
    for where in reading.per_client:
        out.append(("  " + t("samba_kb_ui.per_client", where=where), "info"))
    return out


def _state(main_path: str):
    from bob import samba_knowledge as K
    return K.measure(main_path), K.read(main_path)


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import samba_knowledge as K
    return [(f"  1  📄 {t('samba_kb_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('samba_kb_ui.menu.global')} — "
             f"{t('samba_kb_ui.menu_global_count', count=len(K.for_section('global')))}", "body"),
            (f"  3  🗂 {t('samba_kb_ui.menu.shares')} — {t('samba_kb_ui.menu_shares')}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The samba entry: 1 its files (the screen of every tool), 2 the
    parameters of [global], 3 the shares."""
    from bob import config_files as C
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("samba") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "samba_menu"):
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
                continue
            f = main_file()
            if f is None or f.state != "readable":
                status = _chrome.refused(t("samba_kb_ui.no_main", path=str(f.path) if f else "smb.conf",
                                           state=t("config_files.state." + f.state) if f else "—"))
            elif item == "global":
                status = section_list(stdscr, curses, t, has_color, "global")
            else:
                status = shares_list(stdscr, curses, t, has_color)


# --------------------------------------------------------------------------
# The parameters of a section
# --------------------------------------------------------------------------

def _where(t, f) -> str:
    """Where the value comes from: the line that wins, [global]'s line, or
    Samba's default."""
    if f.lines:
        last = f.lines[-1]
        return f"← {last.path}:{last.number}"
    if f.inherited:
        last = f.inherited[-1]
        return "← " + t("samba_kb_ui.from_global", where=f"{last.path}:{last.number}")
    if f.section != "global" and f.setting.scope == "share":
        return t("samba_kb_ui.as_global")
    return t("samba_kb_ui.default_short")


def section_rows(t, section: str, m, reading, tones: "dict | None" = None) -> "tuple[list[tuple[str, str]], list]":
    """(rows, the parameter behind each selectable row); v0.50.0 — in
    columns, Samba's value in the colour of the audit's verdict (*tones*,
    ``verdicts``)."""
    from bob import samba_knowledge as K
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    kinds: "list[str]" = []
    picks = []
    n = 0
    mine = K.for_section(section)
    for group in K.GROUPS:
        here = [s for s in mine if s.group == group]
        if not here:
            continue
        rows.append(("  " + t(f"samba_kb_ui.group.{group}"), "title"))
        for s in here:
            n += 1
            f = K.facts(s, section, m, reading)
            value = shown(t, f.applied) if m.ok else "—"
            tone = (tones or {}).get(s.key) if m.ok and f.applied is not None else None
            # A row whose file disagrees with Samba stays in the warning's
            # colour: its laid text is put back with that kind below.
            kinds.append("body" if f.agree else "warn")
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell("", value, tone),), _where(t, f)))
            picks.append(s)
        rows.append(("", "body"))
    laid = iter(kinds)
    return [(text, next(laid)) if kind == "body" and text[2:6].strip().isdigit() else (text, kind)
            for text, kind in _columns.laid(rows)], picks


def section_list(stdscr, curses, t, has_color, section: str) -> str:
    """Every parameter of the base a section may set, with what Samba
    applies there; Enter its panel, a the assisted edit."""
    from bob.tui import apt_knowledge as AK
    f = main_file()
    reading_now = {}

    def load():
        reading_now["m"], reading_now["r"] = _state(str(f.path))
        from bob import samba_knowledge as K
        reading_now["tones"] = verdicts(t, K.for_section(section), section)

    title = _title(t, section_label(t, section))
    measuring(stdscr, curses, t, has_color, title)
    load()

    def head():
        intro = "samba_kb_ui.global_intro" if section == "global" else "samba_kb_ui.share_intro"
        return [("  " + t(intro, account=_account()), "info")] \
            + measure_lines(t, reading_now["m"], reading_now["r"]) + [("", "body")]

    def rows_of():
        return section_rows(t, section, reading_now["m"], reading_now["r"], reading_now["tones"])

    def on_act(act, s):
        if act == _keys.SELECT and s is not None:
            return show(stdscr, curses, t, has_color, s, section, m=reading_now["m"], reading=reading_now["r"]), False
        if act == _keys.ASSIST:
            from bob.tui import samba_assist as SBA
            got = SBA.form(stdscr, curses, t, has_color, section)
            if got:
                load()
            return got, bool(got)
        return "", False
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _LIST_KEYS, on_act,
                         topic="samba_section", wait=measuring)


def _state_of(t, ln, last) -> "tuple[str, str]":
    if ln is last:
        return t("samba_kb_ui.state.wins"), "body"
    return t("samba_kb_ui.state.replaced", where=f"{last.path}:{last.number}"), "warn"


def panel_lines(t, f, reading, line=None, findings: "list" = ()) -> "list[tuple[str, str]]":
    """A parameter's panel in a section: the documentation, then what Samba
    applies there now."""
    s = f.setting
    where = section_label(t, f.section, reading)
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {where} — {t('samba_kb_ui.group.' + s.group)}", "title"),
                                    ("", "body"), ("  " + t("samba_kb_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('samba_kb_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values:
        out.append((f"  {t('samba_kb_ui.label.values')} {', '.join(s.values)}", "body"))
    if s.aliases:
        out.append((f"  {t('samba_kb_ui.label.aliases')} {', '.join(s.aliases)}", "body"))
    out.append(("  " + t("samba_kb_ui.scope." + s.scope), "info"))
    out += [("", "body"), ("  " + t("samba_kb_ui.head_measured", account=_account()), "title")]
    out += measure_lines(t, f.measure, reading)
    if f.measure.ok:
        out.append(("  " + t("samba_kb_ui.applied", where=where, value=shown(t, f.applied)), "body"))
    if f.lines:
        for ln in f.lines:
            mark = "▶" if line is not None and (ln.path, ln.number) == line else " "
            out.append((f"    {mark} {ln.path}:{ln.number}  {_line_text(ln.path, ln.number)}", "verbatim"))
            state, kind = _state_of(t, ln, f.lines[-1])
            out.append(("        " + state, kind))
    elif f.inherited:
        out.append(("  " + t("samba_kb_ui.inherited_head"), "body"))
        for ln in f.inherited:
            mark = "▶" if line is not None and (ln.path, ln.number) == line else " "
            out.append((f"    {mark} {ln.path}:{ln.number}  {_line_text(ln.path, ln.number)}", "verbatim"))
            state, kind = _state_of(t, ln, f.inherited[-1])
            out.append(("        " + state, kind))
    elif f.measure.ok:
        key = "samba_kb_ui.as_global_long" if f.section != "global" and s.scope == "share" \
            else "samba_kb_ui.set_by_none"
        out.append(("      " + t(key), "info"))
    if f.section != "global" and s.scope == "global" and f.lines:
        # Measured: testparm ignores it there and still exits 0.
        out.append(("      " + t("samba_kb_ui.global_in_share", where=where), "alert"))
    elif not f.agree:
        out.append(("      " + t("samba_kb_ui.disagree", read=shown(t, f.read), applied=shown(t, f.applied)), "alert"))
    if line is not None and not any((ln.path, ln.number) == line for ln in f.lines + f.inherited):
        out.append(("  " + t("samba_kb_ui.line_not_read", where=f"{line[0]}:{line[1]}"), "warn"))
    if s.findings:
        from bob.cis_refs import host_cis
        mine = [h for h in findings if getattr(h, "key", "") in s.findings]
        out += [("", "body"), ("  " + t("samba_kb_ui.head_bob"), "title")]
        if not mine:
            out.append(("  " + t("samba_kb_ui.no_finding"), "info"))
        for h in mine:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in s.findings:
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("samba_kb_ui.cis", finding=k, ref=ref), "info"))
    return out


def _findings(t, s) -> list:
    """BOB's findings the parameter is about, from the audit's own check."""
    if not s.findings:
        return []
    from bob import config_files as C
    try:
        return list(C.findings("samba", t))
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty, said by no finding
        return []


def verdicts(t, settings, section: "str | None") -> "dict[str, str | None]":
    """v0.50.0 — each parameter's tone in *section* from the audit's
    findings now (config_files.verdict), its check run once. A share's
    parameter takes only the findings naming that share (the check names it
    in its message); in [global], or in a share not yet written (*section*
    None), a share's parameter has none — the audit judges shares."""
    from bob import config_files as C
    found: "list | None" = None
    out: "dict[str, str | None]" = {}
    for s in settings:
        if not s.findings or (s.scope == "share" and section in (None, "global")):
            out[s.key] = None
            continue
        if found is None:
            found = _findings(t, s)
        match = None
        if s.scope == "share":
            def match(f, share=section):
                return f.message == t(f.key, share=share)
        out[s.key] = C.verdict(found, s.findings, match)
    return out


def show(stdscr, curses, t, has_color, s, section: str, m=None, reading=None, line=None) -> str:
    from bob import samba_knowledge as K
    from bob.tui import _chrome
    from bob.tui import fixlog as _fl
    f = main_file()
    if f is None:
        return _chrome.refused(t("samba_kb_ui.no_main", path="smb.conf", state="—"))
    title = _title(t, section_label(t, section, reading), s.name)
    measuring(stdscr, curses, t, has_color, title)
    if m is None or reading is None:
        m, reading = _state(str(f.path))
    body = panel_lines(t, K.facts(s, section, m, reading), reading, line, _findings(t, s))
    _fl.read_panel(stdscr, curses, t, title, body, _PANEL_KEYS, has_color, topic="samba_knowledge")
    return ""


# --------------------------------------------------------------------------
# The shares
# --------------------------------------------------------------------------

def share_rows(t, m, reading) -> "tuple[list[tuple[str, str]], list]":
    """A row per share: its path, whether a guest enters and may write, who
    may enter; where it is declared."""
    from bob import samba_knowledge as K
    from bob import _columns
    rows: "list[tuple[str, str]]" = []
    picks = []
    names = K.shares(m) if m.ok else [reading.shown[x] for x in reading.declared if x != "global"]
    # v0.50.0 — in columns: the share, its path, what a guest may do.
    entries = []
    for n, name in enumerate(names, 1):
        sec = K.section_name(name)
        extra: "list[tuple[str, str]]" = []
        if m.ok:
            def get(key, sec=sec):
                return K.applied(K.lookup(key), m, sec)
            guest = K.as_bool(get("guest_ok"))
            writable = K.as_bool(get("read_only")) is False
            if guest and writable:
                state, kind = t("samba_kb_ui.share.guest_writable"), "alert"
            elif guest:
                state, kind = t("samba_kb_ui.share.guest"), "warn"
            else:
                state = t("samba_kb_ui.share.writable" if writable else "samba_kb_ui.share.read_only")
                kind = "body"
            fields = [f"{n:>2}", f"[{name}]", get("path") or "—", state]
            users = get("valid_users")
            extra.append(("        " + (t("samba_kb_ui.share.valid_users", value=users) if users
                                         else t("samba_kb_ui.share.any_account")), "info"))
        else:
            fields, kind = [f"{n:>2}", f"[{name}]", "—"], "body"
        if sec in reading.where:
            extra.append(("        " + t("samba_kb_ui.share.declared", where=reading.where[sec]), "info"))
        entries.append((fields, kind, extra))
        picks.append(sec)
    for line, (_f, kind, extra) in zip(_columns.table([e[0] for e in entries]), entries, strict=True):
        rows.append(("  " + line, kind))
        rows += extra
    return rows, picks


def shares_list(stdscr, curses, t, has_color) -> str:
    """Every share Samba loads: Enter its parameters, n a new share, d the
    share removed."""
    from bob.tui import apt_knowledge as AK
    f = main_file()
    state = {}

    def load():
        state["m"], state["r"] = _state(str(f.path))

    title = _title(t, t("samba_kb_ui.menu.shares"))
    measuring(stdscr, curses, t, has_color, title)
    load()

    def head():
        out = [("  " + t("samba_kb_ui.shares_intro", account=_account()), "info")] \
            + measure_lines(t, state["m"], state["r"])
        rows, _picks = share_rows(t, state["m"], state["r"])
        if not rows:
            out.append(("  " + t("samba_kb_ui.no_share"), "info"))
        return out + [("", "body")]

    def rows_of():
        return share_rows(t, state["m"], state["r"])

    def on_act(act, sec):
        from bob.tui import samba_assist as SBA
        if act == _keys.NEW:
            got = SBA.share_new(stdscr, curses, t, has_color)
        elif sec is None:
            return "", False
        elif act == _keys.SELECT:
            got = section_list(stdscr, curses, t, has_color, sec)
        elif act == _keys.DELETE:
            got = SBA.share_remove(stdscr, curses, t, has_color, sec)
        else:
            return "", False
        if got:
            load()
        return got, bool(got)
    return AK._list_loop(stdscr, curses, t, has_color, title, head, rows_of, _SHARES_KEYS, on_act,
                         topic="samba_shares", wait=measuring)


# --------------------------------------------------------------------------
# i in a Samba file's view
# --------------------------------------------------------------------------

def line_at(f, text: str, number: int):
    """(section, the assignment on line *number* or None) of a Samba file;
    None: the line is in no section."""
    from bob import samba_knowledge as K
    path = str(f.path)
    main = main_file()
    r = K.read(str(main.path) if main is not None else path,
               text_of=lambda p: text if p == path else K._read_text(p))
    here = next((ln for ln in r.lines if ln.path == path and ln.number <= number <= ln.end), None)
    if here is not None:
        return here.section, here
    from bob import samba_assist as A
    if f.role == "main":
        b = next((b for b in A.blocks(text) if b.start <= number <= b.end), None)
        if b is not None:
            return b.section, None
    return None


def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """The number of a line, then the panel of the parameter it sets (a
    header: the parameters of its section)."""
    from bob import samba_knowledge as K
    from bob.tui import _chrome
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py).
    from bob.tui import pick
    from bob.tui.config import _title as config_title
    # v0.50.0 — Esc on the panel comes back to the list (pick.browse).
    def opened(number: int, text: str) -> str:
        found = line_at(f, text, number)
        if found is None:
            return _chrome.refused(t("samba_kb_ui.line_unknown", number=number))
        section, ln = found
        if ln is None:
            return section_list(stdscr, curses, t, has_color, section)
        s = K.lookup(ln.name)
        if s is None:
            return _chrome.refused(t("samba_kb_ui.line_not_in_base", number=number, name=ln.name))
        return show(stdscr, curses, t, has_color, s, section, line=(str(f.path), ln.number))
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)), text, opened,
                       comments="#;", tones=line_tones(t, f))
