"""v0.50.0 (B-078) — APT in bob --manage-config: its menu (1 the files, 2 the
settings of apt.conf, 3 the sources, 4 the pins), each beside what apt
applies on this host, and their panels (the documentation, then what is
measured here, never mixed). In an apt file's view, i opens the panel of a
line (bob/tui/config.py). What each line rests on is in
bob/apt_knowledge.py; the assisted edits are in bob/tui/apt_assist.py.

Like every module under bob/tui, this one never imports curses at top level.
"""

from __future__ import annotations

import re

from bob.tui import _keys

_MENU_ITEMS = ("files", "settings", "sources", "pins")
_MENU_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.pick(len(_MENU_ITEMS)), _keys.HELP) + _keys.NESTED_EXIT
_LIST_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.ASSIST, _keys.HELP) + _keys.NESTED_EXIT
_SOURCES_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.ASSIST, "entry"),
                                    _keys.labelled(_keys.DELETE, "file"), _keys.HELP) + _keys.NESTED_EXIT
_PINS_KEYS = _keys.NAVIGATION + (_keys.SELECT, _keys.labelled(_keys.NEW, "pin"), _keys.labelled(_keys.CHANGE, "priority"),
                                 _keys.labelled(_keys.DELETE, "pin"), _keys.HELP) + _keys.NESTED_EXIT
_PANEL_KEYS = _keys.NAVIGATION + (_keys.HELP,) + _keys.NESTED_EXIT
_CREDENTIALS = re.compile(r"//[^/@\s]+@")


def _title(t, *parts: str) -> str:
    from bob.tui.config import _title as config_title
    return config_title(t, t("config_files.tool.sources"), *parts)


def _measuring(stdscr, curses, t, has_color, title: str) -> None:
    from bob.tui import fixlog as _fl
    _fl._draw(stdscr, curses, t, title, [("  " + t("apt_kb_ui.measuring"), "info")], _PANEL_KEYS,
              has_color, 0, None, "")
    stdscr.refresh()


def _account() -> str:
    import pwd
    import os
    return pwd.getpwuid(os.getuid()).pw_name


def _line_text(path: str, number: int) -> str:
    from bob import apt_knowledge as K
    text = K._read_text(path)
    lines = text.splitlines() if text is not None else []
    return lines[number - 1].strip() if 0 < number <= len(lines) else ""


def shown(t, s, value) -> str:
    """A value as the screens say it; a proxy's account and password hidden."""
    if value is None:
        return t("apt_kb_ui.value_unset")
    if isinstance(value, list):
        return t("apt_kb_ui.value_list", count=len(value))
    return _CREDENTIALS.sub("//•••@", value)


def default_text(t, s) -> str:
    if s.default is None:
        return t("apt_kb_ui.default_none")
    key = {"periodic": "apt_kb_ui.default_periodic",
           "unattended": "apt_kb_ui.default_unattended"}.get(s.default_note, "apt_kb_ui.default_apt")
    return t(key, value=s.default)


def _not_measured(t, what: str, reason: str, said: "list[str]") -> "tuple[str, str]":
    return ("  " + t(f"apt_kb_ui.not_measured.{reason or 'failed'}", what=what, said="; ".join(said) or "?"), "warn")


# --------------------------------------------------------------------------
# The menu
# --------------------------------------------------------------------------

def menu_rows(t, readable: int) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    return [(f"  1  📄 {t('apt_kb_ui.menu.files')} — {t('config_ui.home_files', count=readable)}", "body"),
            (f"  2  ⚙ {t('apt_kb_ui.menu.settings')} — {t('apt_kb_ui.menu_settings_count', count=len(K.settings()))}",
             "body"),
            (f"  3  📦 {t('apt_kb_ui.menu.sources')} — {t('apt_kb_ui.menu_sources')}", "body"),
            (f"  4  📌 {t('apt_kb_ui.menu.pins')} — {t('apt_kb_ui.menu_pins')}", "body")]


def menu(stdscr, curses, t, has_color, files_screen) -> str:
    """The apt entry: 1 its files (the screen of every tool), 2 apt.conf's
    settings, 3 the sources, 4 the pins."""
    from bob import config_files as C
    from bob.tui import _help
    from bob.tui import fixlog as _fl
    cursor, status = 0, ""
    while True:
        readable = sum(1 for f in C.files("sources") if f.state == "readable")
        _fl._draw(stdscr, curses, t, _title(t), menu_rows(t, readable), _MENU_KEYS, has_color, 0, cursor, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, _MENU_KEYS)
        if _help.handled(act, stdscr, curses, t, has_color, "apt_menu"):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor = _fl._move(curses, act, ch, cursor, list(range(len(_MENU_ITEMS))), len(_MENU_ITEMS))
        elif act == _keys.SELECT or (act and act.startswith("pick:")):
            cursor = cursor if act == _keys.SELECT else ch - ord("1")
            item = _MENU_ITEMS[cursor]
            status = files_screen() if item == "files" else settings_list(stdscr, curses, t, has_color) \
                if item == "settings" else sources_list(stdscr, curses, t, has_color) if item == "sources" \
                else pins_list(stdscr, curses, t, has_color)


def _list_loop(stdscr, curses, t, has_color, title, head, rows_of, keys, on_act, *, topic: str,
               wait=None) -> str:
    """A list of numbered rows: *rows_of()* → (rows, picks); *on_act(act,
    pick)* → (status, measure again?); *wait* draws the measuring screen
    (apt's by default)."""
    from bob.tui import _chrome, _help
    from bob.tui import fixlog as _fl
    cursor_i, status, scroll = 0, "", 0
    rows, picks = rows_of()
    while True:
        h, w = stdscr.getmaxyx()
        # v0.50.0 — wrapped, never cut (a row in columns holds a "\n" where a
        # long value sends the rest below): a row is picked on its numbered line.
        top = _fl._wrap(head(), w)
        body = top + _fl._wrap(rows, w)
        start = len(top)
        selectable = [i for i, (text, kind) in enumerate(body) if kind in ("body", "warn", "alert") and i >= start
                      and text.startswith("  ") and text[2:6].strip().isdigit()]
        body_h = max(1, h - _chrome.BODY_TOP - _chrome.chrome_height(t, keys, w))
        if not selectable:
            act = _fl._read(stdscr, curses, t, title, body, keys, has_color, status, topic=topic)
            status = ""
            if act == _keys.BACK:
                return ""
            got, again = on_act(act, None)
            status = got or status
            if again:
                rows, picks = rows_of()
            continue
        cursor_i = min(cursor_i, len(selectable) - 1)
        at = selectable[cursor_i]
        scroll = 0 if cursor_i == 0 else min(scroll, at)
        scroll = max(scroll, at - body_h + 1)
        _fl._draw(stdscr, curses, t, title, body, keys, has_color, scroll, at, status)
        status = ""
        ch = _keys.complete_escape(stdscr, curses, stdscr.getch())
        act = _keys.resolve(curses, ch, keys)
        if _help.handled(act, stdscr, curses, t, has_color, topic):
            continue
        if act == _keys.BACK:
            return ""
        if act in (_keys.MOVE, _keys.PAGE, _keys.EDGE):
            cursor_i = selectable.index(_fl._move(curses, act, ch, at, selectable, body_h))
        elif act:
            got, again = on_act(act, picks[cursor_i])
            status = got or ""
            if again:
                (wait or _measuring)(stdscr, curses, t, has_color, title)
                rows, picks = rows_of()


# --------------------------------------------------------------------------
# apt.conf's settings
# --------------------------------------------------------------------------

def _where(lines) -> str:
    sets = [ln for ln in lines if ln.op in ("set", "append", "clear")]
    if not sets:
        return ""
    last = sets[-1]
    return f"{last.path}:{last.number}"


def list_rows(t, m, tones: "dict | None" = None) -> "tuple[list[tuple[str, str]], list]":
    """(rows, the setting behind each selectable row); v0.50.0 — in
    columns, apt's value in the colour of the audit's verdict (*tones*,
    ``verdicts``)."""
    from bob import apt_knowledge as K
    from bob import _columns
    from bob._columns import Cell, Row
    rows: list = []
    picks = []
    lines, _unread = K.file_lines(K._read_text)
    n = 0
    for group in K.GROUPS:
        rows.append(("  " + t(f"apt_kb_ui.group.{group}"), "title"))
        for s in K.settings():
            if s.group != group:
                continue
            n += 1
            value = K.applied(s, m) if m.ok else None
            where = _where(K.events(s, lines))
            tail = ""
            if where:
                tail = f"← {where}"
            elif value is not None:
                tail = t("apt_kb_ui.from_apt")
            elif m.ok and s.default is not None:
                tail = t("apt_kb_ui.default_short", value=s.default)
            tone = (tones or {}).get(s.key) if value is not None else None
            rows.append(Row(f"  {n:>2}  {s.name}", (Cell("", shown(t, s, value) if m.ok else "—", tone),), tail))
            picks.append(s)
        rows.append(("", "body"))
    return _columns.laid(rows), picks


def _measure_lines(t, m) -> "list[tuple[str, str]]":
    out = []
    if not m.ok:
        out.append(_not_measured(t, "apt-config dump", m.reason, m.said))
    for path in m.unread:
        out.append(("  " + t("apt_kb_ui.unread", path=path, account=_account()), "warn"))
    return out


def settings_list(stdscr, curses, t, has_color) -> str:
    """Every setting of the base with apt's value; Enter its panel, a the
    assisted edit (BOB's file)."""
    from bob import apt_knowledge as K
    title = _title(t, t("apt_kb_ui.menu.settings"))
    _measuring(stdscr, curses, t, has_color, title)
    state = {"m": K.measure(), "tones": verdicts(t, K.settings())}

    def head():
        return [("  " + t("apt_kb_ui.list_intro", account=_account()), "info")] + _measure_lines(t, state["m"]) \
            + [("", "body")]

    def rows_of():
        return list_rows(t, state["m"], state["tones"])

    def on_act(act, s):
        if act == _keys.SELECT and s is not None:
            return show(stdscr, curses, t, has_color, s, m=state["m"]), False
        if act == _keys.ASSIST:
            from bob.tui import apt_assist as AA
            got = AA.settings_form(stdscr, curses, t, has_color)
            if got:
                state["m"], state["tones"] = K.measure(), verdicts(t, K.settings())
            return got, bool(got)
        return "", False
    return _list_loop(stdscr, curses, t, has_color, title, head, rows_of, _LIST_KEYS, on_act, topic="apt_settings")


def _state_of(t, ln, last_set) -> "tuple[str, str]":
    if ln.op == "clear":
        return t("apt_kb_ui.state.clear"), "info"
    if ln.op == "append":
        return t("apt_kb_ui.state.append"), "body"
    if ln is last_set:
        return t("apt_kb_ui.state.wins"), "body"
    return t("apt_kb_ui.state.replaced", where=f"{last_set.path}:{last_set.number}" if last_set else "?"), "warn"


def panel_lines(t, f, line=None, findings: "list" = ()) -> "list[tuple[str, str]]":
    """A setting's panel: the documentation, then what apt applies now."""
    s = f.setting
    out: "list[tuple[str, str]]" = [(f"  {s.name} — {t('apt_kb_ui.group.' + s.group)}", "title"), ("", "body"),
                                    ("  " + t("apt_kb_ui.head_doc"), "title")]
    for part, kind in (("what", "body"), ("why", "body"), ("danger", "warn")):
        out.append((f"  {t('apt_kb_ui.label.' + part)} {t(s.text_key(part))}", kind))
    if s.values:
        out.append((f"  {t('apt_kb_ui.label.values')} {', '.join(s.values)}", "body"))
    out.append((f"  {t('apt_kb_ui.label.default')} {default_text(t, s)}", "body"))
    if not s.editable:
        out.append(("  " + t("apt_kb_ui.read_only_setting"), "info"))
    out += [("", "body"), ("  " + t("apt_kb_ui.head_measured", account=_account()), "title")]
    out += _measure_lines(t, f.measure)
    if f.measure.ok:
        out.append(("  " + t("apt_kb_ui.applied", value=shown(t, s, f.applied)), "body"))
        if isinstance(f.applied, list):
            out += [("      " + _CREDENTIALS.sub("//•••@", v), "verbatim") for v in f.applied]
    sets = [ln for ln in f.lines if ln.op == "set"]
    last_set = sets[-1] if sets else None
    if not f.lines and f.measure.ok:
        out.append(("      " + (t("apt_kb_ui.set_by_none") if f.applied is not None
                                 else t("apt_kb_ui.not_in_dump", default=default_text(t, s))), "info"))
    for ln in f.lines:
        mark = "▶" if line is not None and (ln.path, ln.number) == line else " "
        out.append((f"    {mark} {ln.path}:{ln.number}  {_line_text(ln.path, ln.number)}", "verbatim"))
        state, kind = _state_of(t, ln, last_set)
        out.append(("        " + state, kind))
    if not f.agree:
        out.append(("      " + t("apt_kb_ui.disagree", read=shown(t, s, f.read), applied=shown(t, s, f.applied)),
                    "alert"))
    if line is not None and not any((ln.path, ln.number) == line for ln in f.lines):
        out.append(("  " + t("apt_kb_ui.line_not_read", where=f"{line[0]}:{line[1]}"), "warn"))
    if s.findings:
        from bob.cis_refs import host_cis
        mine = [h for h in findings if getattr(h, "key", "") in s.findings]
        out += [("", "body"), ("  " + t("apt_kb_ui.head_bob"), "title")]
        if not mine:
            out.append(("  " + t("apt_kb_ui.no_finding"), "info"))
        for h in mine:
            out.append((f"  [{h.level.value}] {h.message}", "warn"))
            out.append((f"      bob -e {h.key}", "verbatim"))
        for k in s.findings:
            ref, _code = host_cis(k)
            if ref:
                out.append(("  " + t("apt_kb_ui.cis", finding=k, ref=ref), "info"))
    return out


def _findings(t, s) -> list:
    """BOB's findings the setting is about, from the audit's own checks."""
    if not s.findings:
        return []
    found = []
    try:
        if any(k.startswith("package_authenticity.") for k in s.findings):
            from bob.checks.package_authenticity import PackageAuthenticitySnapshot, check_package_authenticity
            found += check_package_authenticity(PackageAuthenticitySnapshot.from_system(), t).findings
        if any(k.startswith("updates.") for k in s.findings):
            from bob.checks.updates import UpdatesSnapshot, check_updates
            found += check_updates(UpdatesSnapshot.from_system(), t=t).findings
    except Exception:       # noqa: BLE001 — a check that fails here leaves its part empty, said by no finding
        return []
    return found


def verdicts(t, settings) -> "dict[str, str | None]":
    """v0.50.0 — each setting's tone from the audit's findings now
    (config_files.verdict), each check run once for the whole list."""
    from bob import config_files as C
    runs: dict = {}
    out: "dict[str, str | None]" = {}
    for s in settings:
        checks = frozenset(k.split(".", 1)[0] for k in s.findings)
        if checks and checks not in runs:
            runs[checks] = _findings(t, s)
        out[s.key] = C.verdict(runs.get(checks), s.findings)
    return out


def show(stdscr, curses, t, has_color, s, m=None, line=None) -> str:
    from bob import apt_knowledge as K
    from bob.tui import fixlog as _fl
    title = _title(t, t("apt_kb_ui.menu.settings"), s.name)
    _measuring(stdscr, curses, t, has_color, title)
    if m is None:
        m = K.measure()
    body = panel_lines(t, K.facts(s, m), line, _findings(t, s))
    _fl.read_panel(stdscr, curses, t, title, body, _PANEL_KEYS, has_color, topic="apt_knowledge")
    return ""


# --------------------------------------------------------------------------
# The sources
# --------------------------------------------------------------------------

def _entry_state(e, read) -> str:
    if not e.enabled:
        return "off"
    if read is None:
        return "unknown"
    return "read" if e.id in read else "not_read"


def source_rows(t, ents, read, pol) -> "tuple[list[tuple[str, str]], list]":
    from bob import apt_knowledge as K
    from bob import _columns
    rows: "list[tuple[str, str]]" = []
    mark = {"read": "✔", "off": "·", "not_read": "✗", "unknown": "?"}
    fields = []
    for n, e in enumerate(ents, 1):
        prios = sorted({x.priority for x in K.priorities(e, pol.indexes)}) if pol.ok else []
        fields.append([f"{n:>2}", f"{mark[_entry_state(e, read)]} {e.path}:{e.index}", " ".join(e.types),
                       " ".join(e.uris), " ".join(e.suites), " ".join(e.components),
                       t("apt_kb_ui.priorities", values=", ".join(map(str, prios))) if prios else ""])
    # v0.50.0 — in columns: the file, the types, the addresses, the suites,
    # the components, the priorities.
    laid = iter(_columns.table(fields))
    for e in ents:
        state = _entry_state(e, read)
        text = "  " + next(laid)
        kind = "alert" if e.unsafe() and e.enabled else "warn" if state == "not_read" else "body"
        rows.append((text, kind))
        for opt in e.unsafe():
            rows.append(("        ⚠ " + t("apt_kb_ui.unsafe_option", option=f"{opt}={e.option(opt)}"), "alert"))
    return rows, list(ents)


def sources_list(stdscr, curses, t, has_color) -> str:
    """Every source entry, switched off ones too: whether apt reads it, the
    priorities of its indexes, the options that switch the signature check
    off. Enter its panel, a its assisted edit."""
    from bob import apt_knowledge as K
    title = _title(t, t("apt_kb_ui.menu.sources"))
    _measuring(stdscr, curses, t, has_color, title)
    state: dict = {}

    def measure_all():
        state["ents"], state["unread"] = K.entries()
        state["read"], state["said"] = K.read_entries()
        state["pol"] = K.policy()

    measure_all()

    def head():
        out = [("  " + t("apt_kb_ui.sources_intro"), "info")]
        if state["read"] is None:
            out.append(_not_measured(t, "apt-get indextargets", "failed", state["said"]))
        if not state["pol"].ok:
            out.append(_not_measured(t, "apt-cache policy", state["pol"].reason, state["pol"].said))
        out += [("  " + t("apt_kb_ui.file_unread", path=p, account=_account()), "warn") for p in state["unread"]]
        if not state["ents"]:
            out.append(("  " + t("apt_kb_ui.no_entry"), "info"))
        return out + [("", "body")]

    def rows_of():
        return source_rows(t, state["ents"], state["read"], state["pol"])

    def on_act(act, e):
        if act == _keys.DELETE:
            # v0.58.0 (user, 21 December 2026) — delete source drop-ins from the
            # entries view too (the same multi-select, the same backend as the
            # files screen): the distinct drop-in files, never the main list.
            from bob import config_files as C
            from bob.tui import config as CFG
            got = CFG._delete_files(stdscr, curses, t, has_color, "sources", C.files("sources"))
            if got:
                measure_all()
            return got, bool(got)
        if e is None:
            return "", False
        if act == _keys.SELECT:
            return entry_panel(stdscr, curses, t, has_color, e, state["read"], state["pol"]), False
        if act == _keys.ASSIST:
            from bob.tui import apt_assist as AA
            got = AA.entry_form(stdscr, curses, t, has_color, e)
            if got:
                measure_all()
            return got, bool(got)
        return "", False
    return _list_loop(stdscr, curses, t, has_color, title, head, rows_of, _SOURCES_KEYS, on_act, topic="apt_sources")


_ENTRY_STATE = {"read": "apt_kb_ui.entry.state_read", "not_read": "apt_kb_ui.entry.state_not_read",
                "off": "apt_kb_ui.entry.state_off", "unknown": "apt_kb_ui.entry.state_unknown"}


def entry_lines(t, e, read, pol, line=None) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    out: "list[tuple[str, str]]" = [(f"  {e.path}:{e.index}", "title"), ("", "body"),
                                    ("  " + t("apt_kb_ui.head_doc"), "title"),
                                    ("  " + t("apt_kb_ui.entry.form_deb822" if e.form == "deb822"
                                              else "apt_kb_ui.entry.form_list"), "body"),
                                    ("  " + t("apt_kb_ui.entry.fields"), "body")]
    text = K._read_text(e.path) or ""
    lines = text.splitlines()
    last = e.end or e.number
    for n in range(e.number, min(last, len(lines)) + 1):
        mark = "▶" if line is not None and n == line[1] else " "
        out.append((f"    {mark} {n:>4}  {lines[n - 1]}", "verbatim"))
    if e.options:
        out += [("", "body"), ("  " + t("apt_kb_ui.entry.options"), "title")]
        for k, v in e.options:
            kind = "alert" if k in K.UNSAFE and K.as_bool(v) else "body"
            doc = t(f"apt_kb_ui.option.{k}") if k in dict(K.OPTIONS) else t("apt_kb_ui.option.other")
            out.append((f"    {k}={v} — {doc}", kind))
    if not e.option("signed-by"):
        out.append(("  " + t("apt_kb_ui.entry.no_signed_by"), "info"))
    out += [("", "body"), ("  " + t("apt_kb_ui.head_measured", account=_account()), "title")]
    state = _entry_state(e, read)
    out.append(("  " + t(_ENTRY_STATE[state], id=e.id), "warn" if state == "not_read" else "body"))
    if e.enabled and pol.ok:
        idx = K.priorities(e, pol.indexes)
        if not idx:
            out.append(("  " + t("apt_kb_ui.entry.no_index"), "info"))
        seen = set()
        for x in idx:
            key = (x.priority, x.dist)
            if key in seen:
                continue
            seen.add(key)
            out.append((f"    {x.priority:>5}  {x.uri} {x.dist}", "verbatim"))
        if idx:
            out.append(("  " + t("apt_kb_ui.priority_scale"), "info"))
    elif e.enabled:
        out.append(_not_measured(t, "apt-cache policy", pol.reason, pol.said))
    return out


def entry_panel(stdscr, curses, t, has_color, e, read, pol, line=None) -> str:
    from bob.tui import fixlog as _fl
    title = _title(t, t("apt_kb_ui.menu.sources"), f"{e.path}:{e.index}")
    _fl.read_panel(stdscr, curses, t, title, entry_lines(t, e, read, pol, line), _PANEL_KEYS, has_color,
                   topic="apt_entry")
    return ""


# --------------------------------------------------------------------------
# The pins
# --------------------------------------------------------------------------

def pin_effect_lines(t, p, pol) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    if not pol.ok:
        return [_not_measured(t, "apt-cache policy", pol.reason, pol.said)]
    selected, versions, evaluated = K.pin_effect(p, pol)
    out = []
    for pkg, version, prio in versions:
        kind = "body" if str(prio) == p.priority.strip() else "warn"
        out.append(("      " + t("apt_kb_ui.pin.version", package=pkg, version=version, priority=prio), kind))
    if p.specific and not versions:
        out.append(("      " + t("apt_kb_ui.pin.no_version"), "info"))
    if p.package.strip() == "*":
        if not evaluated:
            out.append(("      " + t("apt_kb_ui.pin.not_evaluated"), "info"))
        elif not selected:
            out.append(("      " + t("apt_kb_ui.pin.selects_none"), "info"))
        else:
            other = sorted({x.priority for x in selected if str(x.priority) != p.priority.strip()})
            out.append(("      " + t("apt_kb_ui.pin.selects", count=len(selected)), "body"))
            if other:
                out.append(("      " + t("apt_kb_ui.pin.other_priority", values=", ".join(map(str, other))), "warn"))
    elif not p.specific:
        out.append(("      " + t("apt_kb_ui.pin.not_evaluated"), "info"))
    return out


def pin_rows(t, ps, pol) -> "tuple[list[tuple[str, str]], list]":
    from bob import apt_knowledge as K
    from bob import _columns
    rows: "list[tuple[str, str]]" = []
    bob = str(K.bob_prefs())
    # v0.50.0 — in columns: the file, the package, the pin, the priority.
    laid = _columns.table([[f"{n:>2}", f"{p.path}:{p.number}", p.package, p.pin, str(p.priority),
                            t("apt_kb_ui.pin.bob") if p.path == bob else ""] for n, p in enumerate(ps, 1)])
    for line, p in zip(laid, ps, strict=True):
        rows.append(("  " + line, "body"))
        rows += pin_effect_lines(t, p, pol)
    return rows, list(ps)


def pins_list(stdscr, curses, t, has_color) -> str:
    """Every pin, in apt's order (a pin naming packages wins over the
    ``Package: *`` ones; among one kind, the first that matches — for
    ``Package: *``, per index, a version taking its indexes' highest): what apt
    gives the indexes and versions it selects. n adds a pin to BOB's file;
    c and d change or take out one of BOB's pins."""
    from bob import apt_knowledge as K
    from bob.tui import _chrome
    title = _title(t, t("apt_kb_ui.menu.pins"))
    _measuring(stdscr, curses, t, has_color, title)
    state: dict = {}

    def measure_all():
        state["pins"], state["unread"] = K.pins()
        state["pol"] = K.policy()

    measure_all()

    def head():
        out = [("  " + t("apt_kb_ui.pins_intro", path=str(K.bob_prefs())), "info")]
        out += [("  " + t("apt_kb_ui.file_unread", path=p, account=_account()), "warn") for p in state["unread"]]
        if not state["pins"]:
            out.append(("  " + t("apt_kb_ui.no_pin"), "info"))
        return out + [("", "body")]

    def rows_of():
        return pin_rows(t, state["pins"], state["pol"])

    def on_act(act, p):
        from bob.tui import apt_assist as AA
        if act == _keys.NEW:
            got = AA.pin_add(stdscr, curses, t, has_color)
        elif p is None:
            return "", False
        elif act == _keys.SELECT:
            return pin_panel(stdscr, curses, t, has_color, p, state["pol"]), False
        elif act in (_keys.CHANGE, _keys.DELETE):
            if p.path != str(K.bob_prefs()):
                return _chrome.info(t("apt_assist_ui.pin_not_bob", path=str(K.bob_prefs()))), False
            got = AA.pin_change(stdscr, curses, t, has_color, p) if act == _keys.CHANGE \
                else AA.pin_remove(stdscr, curses, t, has_color, p)
        else:
            return "", False
        if got:
            measure_all()
        return got, bool(got)
    return _list_loop(stdscr, curses, t, has_color, title, head, rows_of, _PINS_KEYS, on_act, topic="apt_pins")


def pin_lines(t, p, pol, line=None) -> "list[tuple[str, str]]":
    from bob import apt_knowledge as K
    out: "list[tuple[str, str]]" = [(f"  {p.path}:{p.number}", "title"), ("", "body"),
                                    ("  " + t("apt_kb_ui.head_doc"), "title"),
                                    ("  " + t("apt_kb_ui.pin.doc_package"), "body"),
                                    ("  " + t("apt_kb_ui.pin.doc_pin"), "body"),
                                    ("  " + t("apt_kb_ui.pin.doc_order"), "body"),
                                    ("  " + t("apt_kb_ui.priority_scale"), "info"), ("", "body")]
    text = K._read_text(p.path) or ""
    lines = text.splitlines()
    for n in range(p.number, min(p.end, len(lines)) + 1):
        mark = "▶" if line is not None and n == line[1] else " "
        out.append((f"    {mark} {n:>4}  {lines[n - 1]}", "verbatim"))
    out += [("", "body"), ("  " + t("apt_kb_ui.head_measured", account=_account()), "title")]
    out += pin_effect_lines(t, p, pol)
    return out


def pin_panel(stdscr, curses, t, has_color, p, pol, line=None) -> str:
    from bob.tui import fixlog as _fl
    title = _title(t, t("apt_kb_ui.menu.pins"), f"{p.path}:{p.number}")
    _fl.read_panel(stdscr, curses, t, title, pin_lines(t, p, pol, line), _PANEL_KEYS, has_color, topic="apt_pin")
    return ""


# --------------------------------------------------------------------------
# i in an apt file's view
# --------------------------------------------------------------------------

def for_line(stdscr, curses, t, has_color, f, text: str) -> str:
    """The number of a line, then the panel of what it is: a setting of the
    base (apt.conf), an entry (sources), a pin (preferences)."""
    from bob import apt_knowledge as K
    from bob.tui import _chrome
    # v0.50.0 (asked by the user, 11 December 2026) — the line chosen among
    # those that say something, never its number typed (bob/tui/pick.py).
    from bob.tui import pick
    from bob.tui.config import _title as config_title
    # v0.50.0 — Esc on the panel comes back to the list (pick.browse).
    def opened(number: int, text: str) -> str:
        path = str(f.path)
        if f.kind == "apt_conf":
            here = [ln for ln in K.parse_conf(path, text) if ln.number == number]
            s = next((s for s in K.settings() for ln in here
                      if ln.low == s.low or (ln.op == "clear" and s.low.startswith(ln.low))), None)
            if s is None:
                return _chrome.refused(t("apt_kb_ui.line_unknown", number=number))
            return show(stdscr, curses, t, has_color, s, line=(path, number))
        if f.kind == "apt_sources":
            ents = K.parse_deb822(path, text) if path.endswith(".sources") else K.parse_list(path, text)
            e = next((e for e in ents if e.number <= number <= max(e.end, e.number)), None)
            if e is None:
                return _chrome.refused(t("apt_kb_ui.line_no_entry", number=number))
            read, _said = K.read_entries()
            return entry_panel(stdscr, curses, t, has_color, e, read, K.policy(), line=(path, number))
        p = next((p for p in K.parse_prefs(path, text) if p.number <= number <= p.end), None)
        if p is None:
            return _chrome.refused(t("apt_kb_ui.line_no_pin", number=number))
        return pin_panel(stdscr, curses, t, has_color, p, K.policy(), line=(path, number))
    from bob.tui.config import line_tones
    return pick.browse(stdscr, curses, t, has_color, config_title(t, t(f"config_files.tool.{f.tool}"), str(f.path)), text, opened,
                       comments="#", tones=line_tones(t, f))
